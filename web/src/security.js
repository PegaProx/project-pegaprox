        // ═══════════════════════════════════════════════
        // PegaProx - Security & Compliance
        // SecuritySettings, Compliance, IPWhitelist, Backup, UpdateManager
        // ═══════════════════════════════════════════════
        // Security Settings Section Component (for PegaProx Settings)
        // LW: The locked IPs table was AI-generated (Claude), I just styled it - Oct 2025
        function SecuritySettingsSection({ addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, haStandby, haReadOnly, haServing } = useAuth();
            const { isCorporate } = useLayout();
            const [settings, setSettings] = useState({
                login_max_attempts: 5,
                login_lockout_time: 300,
                login_attempt_window: 600,
                password_min_length: 8,
                password_require_uppercase: true,
                password_require_lowercase: true,
                password_require_numbers: true,
                password_require_special: false,
                session_timeout: 86400,  // MK: frontend says 86400 but backend default is 28800 (the server wins)
                // LW: Password expiry - Dec 2025
                password_expiry_enabled: false,
                password_expiry_days: 90,
                password_expiry_warning_days: 14,
                password_expiry_email_enabled: true,
                password_expiry_include_admins: false,  // NS: opt-in for admins
                // NS: Feb 2026 - Force 2FA
                force_2fa: false,
                force_2fa_exclude_admins: false,
                // NS 2026-04-24 — strict session IP binding (audit #6)
                strict_session_ip: false,
            });
            const [lockedIps, setLockedIps] = useState([]);
            const [lockedUsers, setLockedUsers] = useState([]);  // NS: Username lockout support
            const [loading, setLoading] = useState(true);
            const [resetAllLoading, setResetAllLoading] = useState(false);
            const [showResetConfirm, setShowResetConfirm] = useState(false);
            const [includeAdmins, setIncludeAdmins] = useState(false);

            useEffect(() => {
                fetchSettings();
                fetchLockedIps();
            }, []);

            const fetchSettings = async () => {
                try {
                    const res = await fetch(`${API_URL}/settings/server`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        const data = await res.json();
                        setSettings(prev => ({
                            ...prev,
                            login_max_attempts: data.login_max_attempts || 5,
                            login_lockout_time: data.login_lockout_time || 300,
                            login_attempt_window: data.login_attempt_window || 600,
                            password_min_length: data.password_min_length || 8,
                            password_require_uppercase: data.password_require_uppercase !== false,
                            password_require_lowercase: data.password_require_lowercase !== false,
                            password_require_numbers: data.password_require_numbers !== false,
                            password_require_special: data.password_require_special || false,
                            session_timeout: data.session_timeout || 86400,
                            // LW: Password expiry
                            password_expiry_enabled: data.password_expiry_enabled || false,
                            password_expiry_days: data.password_expiry_days || 90,
                            password_expiry_warning_days: data.password_expiry_warning_days || 14,
                            password_expiry_email_enabled: data.password_expiry_email_enabled !== false,
                            password_expiry_include_admins: data.password_expiry_include_admins || false,
                            force_2fa: data.force_2fa || false,
                            force_2fa_exclude_admins: data.force_2fa_exclude_admins || false,
                            strict_session_ip: data.strict_session_ip || false,
                        }));
                    }
                } catch(e) {
                    console.error('to fetch security settings:', e);
                } finally {
                    setLoading(false);
                }
            };

            const fetchLockedIps = async () => {
                try {
                    const res = await fetch(`${API_URL}/security/locked-ips`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        const data = await res.json();
                        setLockedIps(data.locked_ips || []);
                        setLockedUsers(data.locked_users || []);  // NS: Also get locked users
                    }
                } catch(e) {
                    console.error('to fetch locked IPs:', e);
                }
            };
            
            // LW: Reset all user passwords - for security incidents
            // NS: This was scary to implement lol, triple-confirmed it works right
            const resetAllPasswords = async () => {
                setResetAllLoading(true);
                try {
                    const res = await fetch(`${API_URL}/security/password-expiry/reset-all`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ include_admins: includeAdmins })
                    });
                    if(res.ok) {
                        const data = await res.json();
                        addToast(data.message || `${data.reset_count} users will need to change their password`, 'success');
                        setShowResetConfirm(false);
                        setIncludeAdmins(false);  // reset checkbox
                    } else {
                        const err = await res.json();
                        addToast(err.error || 'Failed to reset passwords', 'error');
                    }
                } catch(e) {
                    console.error('reset all passwords failed:', e);
                    addToast('Connection error', 'error');
                } finally {
                    setResetAllLoading(false);
                }
            };

            const saveSettings = async (newSettings) => {
                try {
                    const res = await fetch(`${API_URL}/settings/server`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify(newSettings)
                    });
                    if(res.ok) {
                        setSettings(newSettings);
                        addToast(t('settingsSaved'), 'success');
                    } else {
                        // JB Nov 2026 - a refusal said nothing and the form kept showing the refused value
                        const err = await res.json().catch(() => ({}));
                        const why = err.code === 'HA_STANDBY' ? (haServing ? t('pgHaServingRefused') : t('pgHaStandbyRefused')) : err.error;
                        addToast(why || t('failedToSaveSettings'), 'error');
                        fetchSettings();
                    }
                } catch(e) {
                    addToast(t('failedToSaveSettings'), 'error');
                }
            };

            const unlockIp = async (ip) => {
                try {
                    const res = await fetch(`${API_URL}/security/locked-ips/${encodeURIComponent(ip)}`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        setLockedIps(prev => prev.filter(l => l.ip !== ip));
                        addToast(`IP ${ip} ${t('unlocked')}`, 'success');
                    }
                } catch(e) {
                    addToast(t('failedToUnlockIp'), 'error');
                }
            };

            // NS: Unlock a specific username
            const unlockUser = async (username) => {
                try {
                    const res = await fetch(`${API_URL}/security/locked-users/${encodeURIComponent(username)}`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        setLockedUsers(prev => prev.filter(l => l.username !== username));
                        addToast(`${t('user')} ${username} ${t('unlocked')}`, 'success');
                    }
                } catch(e) {
                    addToast(t('failedToUnlockUser') || 'Failed to unlock user', 'error');
                }
            };

            const unlockAll = async () => {
                if(!confirm(t('unlockAllConfirm'))) return;
                try {
                    const res = await fetch(`${API_URL}/security/locked-ips`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        setLockedIps([]);
                        addToast(t('allIpsUnlocked'), 'success');
                    }
                } catch(e) {
                    addToast(t('failedToUnlockAllIps'), 'error');
                }
            };

            // NS: Unlock all usernames
            const unlockAllUsers = async () => {
                if(!confirm(t('unlockAllUsersConfirm') || 'Unlock all users?')) return;
                try {
                    const res = await fetch(`${API_URL}/security/locked-users`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if(res.ok) {
                        setLockedUsers([]);
                        addToast(t('allUsersUnlocked') || 'All users unlocked', 'success');
                    }
                } catch(e) {
                    addToast(t('failedToUnlockAllUsers') || 'Failed to unlock all users', 'error');
                }
            };

            if(!isAdmin) return null;

            return (
                <div className="space-y-6">
                    {/* Header with badge */}
                    <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                            <div className="p-2 bg-red-500/10 rounded-lg">
                                <Icons.Shield />
                            </div>
                            <div>
                                <h3 className="text-lg font-semibold text-white">{t('bruteForceProtection')}</h3>
                                <p className="text-xs text-gray-500">{t('bruteForceProtectionDesc') || 'Configure login attempt limits and lockout settings'}</p>
                            </div>
                        </div>
                        {(lockedIps.length > 0 || lockedUsers.length > 0) && (
                            <div className="flex gap-2">
                                {lockedIps.length > 0 && (
                                    <span className="px-3 py-1.5 bg-red-500/20 text-red-400 rounded-full text-sm font-medium">
                                        {lockedIps.length} IP{lockedIps.length !== 1 ? 's' : ''}
                                    </span>
                                )}
                                {lockedUsers.length > 0 && (
                                    <span className="px-3 py-1.5 bg-orange-500/20 text-orange-400 rounded-full text-sm font-medium">
                                        {lockedUsers.length} {t('user')}{lockedUsers.length !== 1 ? 's' : ''}
                                    </span>
                                )}
                            </div>
                        )}
                    </div>

                    {/* every field here saves on change, and a standby refuses that save,
                        forwarding or not (#625). The lockouts below are its own. */}
                    {haStandby && <HaSettingsOnActive />}
                    <fieldset disabled={haStandby} className="space-y-6 min-w-0">
                    {/* Settings */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <h4 className="font-medium text-white mb-4">{t('loginProtection') || 'Login Protection'}</h4>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                            <div>
                                <label className="block text-sm text-gray-400 mb-2">{t('maxLoginAttempts')}</label>
                                <input
                                    type="number"
                                    value={settings.login_max_attempts}
                                    onChange={e => setSettings(prev => ({...prev, login_max_attempts: parseInt(e.target.value) || 5}))}
                                    onBlur={() => saveSettings(settings)}
                                    min={1}
                                    max={20}
                                    className="w-full bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                />
                                <p className="text-xs text-gray-500 mt-1">{t('maxLoginAttemptsDesc')}</p>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-2">{t('lockoutTime')}</label>
                                <div className="flex gap-2">
                                    <input
                                        type="number"
                                        value={settings.login_lockout_time}
                                        onChange={e => setSettings(prev => ({...prev, login_lockout_time: parseInt(e.target.value) || 300}))}
                                        onBlur={() => saveSettings(settings)}
                                        min={60}
                                        max={3600}
                                        step={60}
                                        className="flex-1 bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                    />
                                    <span className="flex items-center text-gray-500 text-sm">sec</span>
                                </div>
                                <p className="text-xs text-gray-500 mt-1">{Math.round(settings.login_lockout_time / 60)} {t('minutes')}</p>
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-2">{t('attemptWindow')}</label>
                                <div className="flex gap-2">
                                    <input
                                        type="number"
                                        value={settings.login_attempt_window}
                                        onChange={e => setSettings(prev => ({...prev, login_attempt_window: parseInt(e.target.value) || 600}))}
                                        onBlur={() => saveSettings(settings)}
                                        min={60}
                                        max={3600}
                                        step={60}
                                        className="flex-1 bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                    />
                                    <span className="flex items-center text-gray-500 text-sm">sec</span>
                                </div>
                                <p className="text-xs text-gray-500 mt-1">{Math.round(settings.login_attempt_window / 60)} {t('minutes')}</p>
                            </div>
                        </div>
                    </div>

                    {/* Password Policy */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <h4 className="font-medium text-white mb-4 flex items-center gap-2">
                            <Icons.Key />
                            {t('passwordPolicy') || 'Password Policy'}
                        </h4>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                                <label className="block text-sm text-gray-400 mb-2">{t('minPasswordLength') || 'Minimum Length'}</label>
                                <input
                                    type="number"
                                    value={settings.password_min_length || 8}
                                    onChange={e => setSettings(prev => ({...prev, password_min_length: parseInt(e.target.value) || 8}))}
                                    onBlur={() => saveSettings(settings)}
                                    min={4}
                                    max={32}
                                    className="w-full bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                />
                            </div>
                            <div>
                                <label className="block text-sm text-gray-400 mb-2">{t('sessionTimeout') || 'Session Timeout'}</label>
                                <div className="flex gap-2">
                                    <input
                                        type="number"
                                        value={Math.round((settings.session_timeout || 86400) / 3600)}
                                        onChange={e => setSettings(prev => ({...prev, session_timeout: (parseInt(e.target.value) || 24) * 3600}))}
                                        onBlur={() => saveSettings(settings)}
                                        min={1}
                                        max={168}
                                        className="flex-1 bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                    />
                                    <span className="flex items-center text-gray-500 text-sm">{t('hours') || 'hours'}</span>
                                </div>
                            </div>
                        </div>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.password_require_uppercase !== false}
                                    onChange={e => {
                                        const newSettings = {...settings, password_require_uppercase: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('requireUppercase') || 'Uppercase'}</span>
                            </label>
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.password_require_lowercase !== false}
                                    onChange={e => {
                                        const newSettings = {...settings, password_require_lowercase: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('requireLowercase') || 'Lowercase'}</span>
                            </label>
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.password_require_numbers !== false}
                                    onChange={e => {
                                        const newSettings = {...settings, password_require_numbers: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('requireNumbers') || 'Numbers'}</span>
                            </label>
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.password_require_special || false}
                                    onChange={e => {
                                        const newSettings = {...settings, password_require_special: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('requireSpecial') || 'Special chars'}</span>
                            </label>
                        </div>
                    </div>
                    </fieldset>

                    {/* LW: Password Expiry Settings - Dec 2025
                        NS: Good feature request from IT-Sec team. They wanted this for compliance.
                        MK: Admins exempt because otherwise you could lock yourself out lol */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <fieldset disabled={haStandby} className="min-w-0">
                        <div className="flex items-center justify-between mb-4">
                            <h4 className="font-medium text-white flex items-center gap-2">
                                <Icons.Clock />
                                {t('passwordExpiry') || 'Password Expiry'}
                            </h4>
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.password_expiry_enabled || false}
                                    onChange={e => {
                                        const newSettings = {...settings, password_expiry_enabled: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('enabled')}</span>
                            </label>
                        </div>
                        
                        <p className="text-sm text-gray-400 mb-4">
                            {t('passwordExpiryDesc') || 'Force users to change their password after a specified number of days.'}
                        </p>
                        
                        {/* only show options when enabled - saves screen space */}
                        {settings.password_expiry_enabled && (
                            <div className="space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-2">{t('expiryDays') || 'Password expires after'}</label>
                                        <div className="flex gap-2">
                                            <input
                                                type="number"
                                                value={settings.password_expiry_days || 90}
                                                onChange={e => setSettings(prev => ({...prev, password_expiry_days: parseInt(e.target.value) || 90}))}
                                                onBlur={() => saveSettings(settings)}
                                                min={7}
                                                max={365}
                                                className="flex-1 bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                            />
                                            <span className="flex items-center text-gray-500 text-sm">{t('days') || 'days'}</span>
                                        </div>
                                        {/* NS: 90 days is a common default, but some orgs want 30 or 60 */}
                                    </div>
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-2">{t('warningDays') || 'Warn users before'}</label>
                                        <div className="flex gap-2">
                                            <input
                                                type="number"
                                                value={settings.password_expiry_warning_days || 14}
                                                onChange={e => setSettings(prev => ({...prev, password_expiry_warning_days: parseInt(e.target.value) || 14}))}
                                                onBlur={() => saveSettings(settings)}
                                                min={1}
                                                max={30}
                                                className="flex-1 bg-proxmox-darker border border-proxmox-border rounded-lg p-2 text-white"
                                            />
                                            <span className="flex items-center text-gray-500 text-sm">{t('days') || 'days'}</span>
                                        </div>
                                    </div>
                                </div>
                                
                                <label className="flex items-center gap-2 cursor-pointer">
                                    <input
                                        type="checkbox"
                                        checked={settings.password_expiry_email_enabled !== false}
                                        onChange={e => {
                                            const newSettings = {...settings, password_expiry_email_enabled: e.target.checked};
                                            setSettings(newSettings);
                                            saveSettings(newSettings);
                                        }}
                                        className="rounded"
                                    />
                                    <span className="text-sm text-gray-300">{t('sendExpiryEmails') || 'Send email notifications when password is about to expire'}</span>
                                </label>
                                
                                {/* NS: Include admins checkbox - requested by IT-Sec team */}
                                <label className="flex items-center gap-2 cursor-pointer p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                    <input
                                        type="checkbox"
                                        checked={settings.password_expiry_include_admins || false}
                                        onChange={e => {
                                            const newSettings = {...settings, password_expiry_include_admins: e.target.checked};
                                            setSettings(newSettings);
                                            saveSettings(newSettings);
                                        }}
                                        className="rounded"
                                    />
                                    <div>
                                        <span className="text-sm text-yellow-400 font-medium">{t('includeAdminsInExpiry') || 'Include admin accounts'}</span>
                                        <p className="text-xs text-gray-500">{t('includeAdminsInExpiryDesc') || 'Admins will also need to change their passwords regularly'}</p>
                                    </div>
                                </label>
                                
                                <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg">
                                    <p className="text-sm text-blue-400">
                                        💡 {t('passwordExpiryHint') || 'Users receive email reminders at 14, 7, 3, and 1 day(s) before expiry. A warning banner is shown in the UI. SMTP must be configured for emails.'}
                                    </p>
                                </div>
                            </div>
                        )}
                        </fieldset>

                        {/* LW: Emergency reset button - NS wanted this after a security scare.
                            A write of its own, not a setting: a standby hands it to the leader
                            while it forwards (#625), like every other change */}
                        {settings.password_expiry_enabled && (
                            <fieldset disabled={haReadOnly} className="min-w-0 mt-4 pt-4 border-t border-proxmox-border">
                                <div className="flex items-center justify-between">
                                    <div>
                                        <h5 className="text-sm font-medium text-white">{t('forcePasswordReset') || 'Force Password Reset'}</h5>
                                        <p className="text-xs text-gray-500 mt-1">{t('forcePasswordResetDesc') || 'Expire all user passwords immediately. Use after security incidents.'}</p>
                                    </div>
                                    <button
                                        onClick={() => setShowResetConfirm(true)}
                                        className="px-4 py-2 bg-red-500/20 text-red-400 hover:bg-red-500/30 rounded-lg text-sm font-medium transition-colors disabled:opacity-50"
                                    >
                                        {t('resetAllPasswords') || 'Reset All'}
                                    </button>
                                </div>
                            </fieldset>
                        )}
                    </div>
                    
                    {/* Reset All Passwords Confirmation Modal */}
                    {showResetConfirm && (
                        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70">
                            <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-6 max-w-md w-full mx-4 shadow-2xl">
                                <div className="flex items-center gap-3 mb-4">
                                    <div className="p-2 bg-red-500/20 rounded-lg">
                                        <Icons.AlertTriangle className="w-6 h-6 text-red-400" />
                                    </div>
                                    <h3 className="text-lg font-semibold text-white">{t('confirmPasswordReset') || 'Confirm Password Reset'}</h3>
                                </div>
                                
                                <p className="text-gray-400 mb-4">
                                    {t('resetAllWarning') || 'This will force ALL users to change their passwords on next login. This action cannot be undone.'}
                                </p>
                                
                                <label className="flex items-center gap-2 cursor-pointer mb-6 p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                    <input
                                        type="checkbox"
                                        checked={includeAdmins}
                                        onChange={e => setIncludeAdmins(e.target.checked)}
                                        className="rounded"
                                    />
                                    <div>
                                        <span className="text-sm text-yellow-400 font-medium">{t('includeAdmins') || 'Include admin accounts'}</span>
                                        <p className="text-xs text-gray-500">{t('includeAdminsWarning') || 'Warning: You will also need to change your password!'}</p>
                                    </div>
                                </label>
                                
                                <div className="flex gap-3">
                                    <button
                                        onClick={() => {
                                            setShowResetConfirm(false);
                                            setIncludeAdmins(false);
                                        }}
                                        className="flex-1 px-4 py-2 bg-proxmox-hover hover:bg-proxmox-border rounded-lg text-white transition-colors"
                                        disabled={resetAllLoading}
                                    >
                                        {t('cancel')}
                                    </button>
                                    <button
                                        onClick={resetAllPasswords}
                                        disabled={resetAllLoading}
                                        className="flex-1 px-4 py-2 bg-red-500 hover:bg-red-600 rounded-lg text-white font-medium transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
                                    >
                                        {resetAllLoading ? (
                                            <>
                                                <Icons.RotateCw className="w-4 h-4 animate-spin" />
                                                {t('processing') || 'Processing...'}
                                            </>
                                        ) : (
                                            t('resetAllPasswords') || 'Reset All Passwords'
                                        )}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}

                    <fieldset disabled={haStandby} className="space-y-6 min-w-0">
                    {/* NS: Feb 2026 - Force 2FA Settings */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <div className="flex items-center justify-between mb-4">
                            <h4 className="font-medium text-white flex items-center gap-2">
                                <Icons.Shield />
                                {t('force2FA') || 'Enforce 2FA'}
                            </h4>
                            <label className="flex items-center gap-2 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={settings.force_2fa || false}
                                    onChange={e => {
                                        const newSettings = {...settings, force_2fa: e.target.checked};
                                        setSettings(newSettings);
                                        saveSettings(newSettings);
                                    }}
                                    className="rounded"
                                />
                                <span className="text-sm text-gray-300">{t('enabled')}</span>
                            </label>
                        </div>
                        
                        <p className="text-sm text-gray-400 mb-4">
                            {t('force2FADesc') || 'Require all users to set up Two-Factor Authentication before they can use PegaProx.'}
                        </p>
                        
                        {settings.force_2fa && (
                            <div className="space-y-4">
                                <label className="flex items-center gap-2 cursor-pointer p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                    <input
                                        type="checkbox"
                                        checked={settings.force_2fa_exclude_admins || false}
                                        onChange={e => {
                                            const newSettings = {...settings, force_2fa_exclude_admins: e.target.checked};
                                            setSettings(newSettings);
                                            saveSettings(newSettings);
                                        }}
                                        className="rounded"
                                    />
                                    <div>
                                        <span className="text-sm text-yellow-400 font-medium">{t('force2FAExcludeAdmins') || 'Exclude admin accounts'}</span>
                                        <p className="text-xs text-gray-500">{t('force2FAExcludeAdminsDesc') || 'Admins can use PegaProx without 2FA'}</p>
                                    </div>
                                </label>
                                
                                <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg">
                                    <p className="text-sm text-blue-400">
                                        💡 {t('force2FAHint') || 'OIDC/Entra users are exempt (they use their Identity Provider\'s MFA). Users without 2FA will see a setup dialog on login.'}
                                    </p>
                                </div>
                            </div>
                        )}
                    </div>

                    {/* NS Apr 2026 — session IP-binding (audit #6) */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <h4 className="font-medium text-white mb-3 flex items-center gap-2">
                            <Icons.Shield className="w-4 h-4" />
                            {t('strictSessionIp') || 'Strict Session IP Binding'}
                        </h4>
                        <label className="flex items-start gap-3 cursor-pointer p-3 rounded-lg hover:bg-proxmox-hover/50">
                            <input type="checkbox"
                                checked={settings.strict_session_ip || false}
                                onChange={e => {
                                    const ns = {...settings, strict_session_ip: e.target.checked};
                                    saveSettings(ns);
                                }}
                                className="mt-0.5 w-4 h-4 rounded accent-proxmox-orange"
                            />
                            <div>
                                <span className="text-sm text-white font-medium">{t('strictSessionIpLabel') || 'Invalidate sessions when source IP changes'}</span>
                                <p className="text-xs text-gray-500 mt-0.5">
                                    {t('strictSessionIpDesc') || 'Stops session cookies from being used from a different network (hijacking via stolen cookie). Warning: mobile users on carrier NAT or VPN-toggling users may be logged out when their IP shifts.'}
                                </p>
                            </div>
                        </label>
                    </div>
                    </fieldset>

                    {/* Locked IPs */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <div className="flex items-center justify-between mb-4">
                            <h4 className="font-medium text-white flex items-center gap-2">
                                <Icons.Shield />
                                {t('lockedIps')}
                            </h4>
                            <div className="flex items-center gap-2">
                                <button
                                    onClick={fetchLockedIps}
                                    className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white transition-colors"
                                    title="Refresh"
                                >
                                    <Icons.RefreshCw />
                                </button>
                                {lockedIps.length > 0 && (
                                    <button
                                        onClick={unlockAll}
                                        className="px-3 py-1.5 bg-red-500/20 text-red-400 hover:bg-red-500/30 rounded-lg text-sm transition-colors"
                                    >
                                        {t('unlockAll')}
                                    </button>
                                )}
                            </div>
                        </div>
                        {lockedIps.length === 0 ? (
                            <div className="text-center py-8 text-gray-500">
                                <Icons.CheckCircle className="w-12 h-12 mx-auto mb-3 text-green-500/50" />
                                <p>{t('noLockedIps')}</p>
                                <p className="text-xs mt-1">{t('allClear') || 'All systems operational'}</p>
                            </div>
                        ) : (
                            <div className="space-y-2">
                                {lockedIps.map(item => (
                                    <div key={item.ip} className="flex items-center justify-between p-3 bg-proxmox-darker rounded-lg border border-red-500/20">
                                        <div className="flex items-center gap-3">
                                            <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                                            <div>
                                                <span className="font-mono text-white">{item.ip}</span>
                                                <div className="text-xs text-gray-500">
                                                    {item.attempt_count} {t('attempts')} • {item.remaining_seconds}s {t('remaining')}
                                                </div>
                                            </div>
                                        </div>
                                        <button
                                            onClick={() => unlockIp(item.ip)}
                                            className="px-4 py-2 bg-green-500/20 text-green-400 hover:bg-green-500/30 rounded-lg text-sm font-medium transition-colors"
                                        >
                                            {t('unlock')}
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* MK: Locked Users - username-based lockout protection */}
                    <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-4">
                        <div className="flex items-center justify-between mb-4">
                            <h4 className="font-medium text-white flex items-center gap-2">
                                <Icons.User />
                                {t('lockedUsers') || 'Locked Users'}
                            </h4>
                            <div className="flex items-center gap-2">
                                <button
                                    onClick={fetchLockedIps}
                                    className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white transition-colors"
                                    title="Refresh"
                                >
                                    <Icons.RefreshCw />
                                </button>
                                {lockedUsers.length > 0 && (
                                    <button
                                        onClick={unlockAllUsers}
                                        className="px-3 py-1.5 bg-orange-500/20 text-orange-400 hover:bg-orange-500/30 rounded-lg text-sm transition-colors"
                                    >
                                        {t('unlockAll')}
                                    </button>
                                )}
                            </div>
                        </div>
                        <p className="text-xs text-gray-500 mb-3">
                            {t('lockedUsersDesc') || 'Accounts locked due to too many failed login attempts from any IP address.'}
                        </p>
                        {lockedUsers.length === 0 ? (
                            <div className="text-center py-6 text-gray-500">
                                <Icons.CheckCircle className="w-10 h-10 mx-auto mb-2 text-green-500/50" />
                                <p className="text-sm">{t('noLockedUsers') || 'No locked accounts'}</p>
                            </div>
                        ) : (
                            <div className="space-y-2">
                                {lockedUsers.map(item => (
                                    <div key={item.username} className="flex items-center justify-between p-3 bg-proxmox-darker rounded-lg border border-orange-500/20">
                                        <div className="flex items-center gap-3">
                                            <div className="w-2 h-2 rounded-full bg-orange-500 animate-pulse" />
                                            <div>
                                                <span className="font-medium text-white">{item.username}</span>
                                                <div className="text-xs text-gray-500">
                                                    {item.attempt_count} {t('attempts')} • {item.remaining_seconds}s {t('remaining')}
                                                </div>
                                            </div>
                                        </div>
                                        <button
                                            onClick={() => unlockUser(item.username)}
                                            className="px-4 py-2 bg-green-500/20 text-green-400 hover:bg-green-500/30 rounded-lg text-sm font-medium transition-colors"
                                        >
                                            {t('unlock')}
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* IP Whitelisting */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                            <Icons.Shield className="w-5 h-5 text-blue-400" />
                            {t('ipWhitelisting') || 'IP Whitelisting'}
                        </h3>
                        <IPWhitelistSection addToast={addToast} />
                    </div>

                    {/* Config Backup/Restore */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <h3 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                            <Icons.Database className="w-5 h-5 text-green-400" />
                            {t('configBackupRestore') || 'Configuration Backup & Restore'}
                        </h3>
                        <ConfigBackupSection addToast={addToast} />
                    </div>
                </div>
            );
        }

        // Compliance & Key Management Section (HIPAA/ISO 27001)
        // LW Oct 2026 - what the hash chain found, in sentences. Edited, missing and out of
        // order entries are the findings; pruning and the entries since the last checkpoint
        // are context; the entries from before the chain are reported on their own.
        function AuditChainFindings({ result }) {
            const { t } = useTranslation();
            const ch = result.chain || {};
            const lg = result.legacy;
            const fmt = (key, fb, vals) => Object.entries(vals).reduce(
                (str, [k, v]) => str.split(`{${k}}`).join(String(v)), t(key) || fb);
            const when = (iso) => { try { return iso ? new Date(iso).toLocaleString() : ''; } catch (_) { return iso || ''; } };
            const named = (list) => (list || []).reduce((n, x) => n + (Array.isArray(x) ? x[1] - x[0] + 1 : 1), 0);
            const seqs = (list, total) => (list || []).map(x => Array.isArray(x) ? (x[0] === x[1] ? `${x[0]}` : `${x[0]}-${x[1]}`) : `${x}`).join(', ')
                + (total > named(list) ? ', ...' : '');
            const bad = [];
            if (ch.edited > 0) bad.push(fmt('auditChainEdited', '{n} entries were changed after they were written (entries {list}).', { n: ch.edited, list: seqs(ch.edited_seqs, ch.edited) }));
            if (ch.missing > 0) bad.push(fmt('auditChainMissing', '{n} entries are missing, deleted from the log (entries {list}).', { n: ch.missing, list: seqs(ch.missing_ranges, ch.missing) }));
            if (ch.broken_links > 0) bad.push(fmt('auditChainBroken', '{n} entries do not follow the entry before them (entries {list}).', { n: ch.broken_links, list: seqs(ch.broken_link_seqs, ch.broken_links) }));
            if (ch.truncated) bad.push(t('auditChainTruncated') || 'The log ends before its last signed checkpoint: the newest entries were removed.');
            if (ch.bad_checkpoints > 0) bad.push(fmt('auditChainBadCheckpoints', '{n} checkpoints fail their signature and were not trusted.', { n: ch.bad_checkpoints }));
            // LW Oct 2026 - the checkpoints are a chain of their own, and the newest one is kept
            // beside the key as well; a hole there or a chain started over are findings too
            if (ch.checkpoints_missing > 0) bad.push(fmt('auditChainCheckpointsMissing', '{n} signed checkpoints are missing from the database.', { n: ch.checkpoints_missing }));
            if (ch.checkpoints_broken > 0) bad.push(fmt('auditChainCheckpointsBroken', '{n} signed checkpoints do not follow the one before them.', { n: ch.checkpoints_broken }));
            if (ch.no_start) bad.push(t('auditChainNoStart') || 'The signed start of the chain is missing: the oldest entries and those from before the chain cannot be vouched for.');
            if (ch.restarted) bad.push(fmt('auditChainRestarted', 'The chain was started over. The one this server kept a copy of reached entry {n} and is no longer in the database.', { n: ch.restarted_after || 0 }));
            if (ch.anchor === 'bad') bad.push(t('auditChainAnchorBad') || 'The copy of the last checkpoint kept beside the encryption key fails its signature.');
            if (lg && lg.changed_since_chain_start) bad.push(t('auditLegacyChanged') || 'Entries from before the chain were removed or changed since it started.');
            const info = [];
            if (ch.anchor === 'missing') info.push(t('auditChainAnchorMissing') || 'No copy of the last checkpoint is kept beside the encryption key yet, so an end removed together with its checkpoints would not show.');
            if (ch.pruned_through > 0) info.push(fmt('auditChainPruned', 'Retention removed entries up to number {n} ({time}). That is recorded and signed, not counted as missing.', { n: ch.pruned_through, time: when(ch.pruned_at) }));
            if (ch.after_checkpoint > 0) info.push(fmt('auditChainAfterCheckpoint', '{n} entries were written since the last signed checkpoint ({time}). Checkpoints are signed hourly.', { n: ch.after_checkpoint, time: when(ch.last_checkpoint && ch.last_checkpoint.created_at) }));
            return (
                <div className="mt-4 space-y-3" data-testid="audit-chain-findings">
                    <div className={`p-3 rounded-lg border ${bad.length ? 'bg-red-500/10 border-red-500/30' : 'bg-green-500/10 border-green-500/30'}`}>
                        <div className="text-sm font-medium text-white mb-1">{t('auditChainTitle') || 'Hash chain'}</div>
                        {bad.length ? (
                            <ul className="text-sm text-red-300 space-y-1">{bad.map((b, i) => <li key={i}>{b}</li>)}</ul>
                        ) : (
                            <p className="text-sm text-green-300">{t('auditChainIntact') || 'Nothing was changed, removed or reordered since the chain started.'}</p>
                        )}
                        {info.length > 0 && (
                            <ul className="text-xs text-gray-400 space-y-1 mt-2">{info.map((b, i) => <li key={i}>{b}</li>)}</ul>
                        )}
                    </div>
                    {lg && lg.rows > 0 && (
                        <div className="p-3 rounded-lg border bg-proxmox-card border-proxmox-border text-xs text-gray-400" data-testid="audit-legacy">
                            {fmt('auditLegacyRows', '{n} entries are from before the chain: {verified} signed, {unsigned} unsigned, {tampered} changed.', { n: lg.rows, verified: lg.verified, unsigned: lg.unsigned, tampered: lg.tampered })}
                            {lg.changed_since_chain_start === false && <> {t('auditLegacyUnchanged') || 'None of them was removed or changed since the chain started.'}</>}
                        </div>
                    )}
                </div>
            );
        }

        function ComplianceSection({ addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, haStandby } = useAuth();
            const [compliance, setCompliance] = useState(null);
            const [auditIntegrity, setAuditIntegrity] = useState(null);
            const [keyInfo, setKeyInfo] = useState(null);
            const [corsInfo, setCorsInfo] = useState(null);
            const [loading, setLoading] = useState(true);
            const [rotating, setRotating] = useState(false);
            const [checking, setChecking] = useState(false);
            // NS Apr 2026 — local mirror of two server settings we expose here:
            // audit retention days + air-gap mode. Loaded from /api/settings/server,
            // saved via the same endpoint (POST JSON branch).
            const [hardening, setHardening] = useState({ audit_retention_days: 90, air_gap_mode: false });
            const [hardeningSaving, setHardeningSaving] = useState(false);

            useEffect(() => {
                fetchComplianceStatus();
                fetchHardeningSettings();
            }, []);

            const fetchHardeningSettings = async () => {
                try {
                    const r = await fetch(`${API_URL}/settings/server`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) {
                        const d = await r.json();
                        setHardening({
                            audit_retention_days: d.audit_retention_days || 90,
                            air_gap_mode: !!d.air_gap_mode,
                        });
                    }
                } catch (_) {}
            };

            const saveHardeningSettings = async (patch) => {
                setHardeningSaving(true);
                try {
                    const next = { ...hardening, ...patch };
                    setHardening(next);
                    const r = await fetch(`${API_URL}/settings/server`, {
                        method: 'POST', credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify(patch)
                    });
                    if (r.ok) addToast(t('settingsSaved') || 'Saved', 'success');
                    else addToast('Save failed', 'error');
                } catch (e) {
                    addToast('Save failed: ' + e, 'error');
                } finally {
                    setHardeningSaving(false);
                }
            };

            const fetchComplianceStatus = async () => {
                setLoading(true);
                try {
                    const [compRes, keyRes, corsRes] = await Promise.all([
                        fetch(`${API_URL}/security/compliance`, { credentials: 'include', headers: getAuthHeaders() }),
                        fetch(`${API_URL}/security/key-info`, { credentials: 'include', headers: getAuthHeaders() }),
                        fetch(`${API_URL}/security/cors`, { credentials: 'include', headers: getAuthHeaders() })
                    ]);
                    
                    if (compRes.ok) setCompliance(await compRes.json());
                    if (keyRes.ok) setKeyInfo(await keyRes.json());
                    if (corsRes.ok) setCorsInfo(await corsRes.json());
                } catch (e) {
                    console.error('Failed to fetch compliance status:', e);
                } finally {
                    setLoading(false);
                }
            };

            const checkAuditIntegrity = async () => {
                setChecking(true);
                try {
                    const res = await fetch(`${API_URL}/audit/integrity`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        const data = await res.json();
                        setAuditIntegrity(data);
                        // LW Oct 2026 - a deleted entry leaves every other one verifying, so the
                        // chain findings decide the toast too, not only the edited count
                        const chain = data.chain || {};
                        if (data.potentially_tampered > 0 || chain.missing > 0 || chain.broken_links > 0 || data.intact === false) {
                            addToast(`⚠️ WARNING: ${data.potentially_tampered} changed, ${chain.missing || 0} missing, ${chain.broken_links || 0} out of order`, 'error');
                        } else {
                            addToast(`✓ Audit log integrity verified: ${data.verified}/${data.total_entries} entries`, 'success');
                        }
                    }
                } catch (e) {
                    addToast('Failed to check audit integrity', 'error');
                } finally {
                    setChecking(false);
                }
            };

            const rotateKey = async () => {
                if (!confirm('Are you sure you want to rotate the encryption key?\n\nThis will re-encrypt all sensitive data with a new key.\nThe old key will be backed up.')) {
                    return;
                }
                
                setRotating(true);
                try {
                    const res = await fetch(`${API_URL}/security/key-rotate`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ confirm: true })
                    });
                    const data = await res.json();
                    
                    if (data.success) {
                        addToast(`Key rotation completed: ${data.users_rotated} users, ${data.clusters_rotated} clusters re-encrypted`, 'success');
                        fetchComplianceStatus();
                    } else {
                        addToast(`Key rotation failed: ${data.error}`, 'error');
                    }
                } catch (e) {
                    addToast('Key rotation failed', 'error');
                } finally {
                    setRotating(false);
                }
            };

            if (loading) {
                return (
                    <div className="flex justify-center py-8">
                        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-proxmox-orange"></div>
                    </div>
                );
            }

            const getScoreColor = (score) => {
                if (score >= 90) return 'text-green-400';
                if (score >= 70) return 'text-yellow-400';
                return 'text-red-400';
            };

            return (
                <div className="space-y-6">
                    {/* NS Apr 2026 — Hardening / Compliance settings (audit retention + air-gap).
                        BSI Grundschutz / VS-NfD / NIS2 customers want these front-and-center
                        in the Compliance tab, not buried under Server settings. */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border space-y-5">
                        <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                            <Icons.Lock /> {t('complianceSettings') || 'Compliance & Hardening'}
                        </h3>

                        {/* both save through /settings/server, which no standby carries out (#625) */}
                        {haStandby && <HaSettingsOnActive />}
                        <fieldset disabled={haStandby} className="space-y-5 min-w-0">
                        {/* Audit retention */}
                        <div>
                            <label className="block text-sm font-medium text-gray-200 mb-1">
                                {t('auditRetention') || 'Audit log retention (days)'}
                            </label>
                            <div className="flex items-center gap-3">
                                <input type="number" min="30" max="3650"
                                    value={hardening.audit_retention_days}
                                    onChange={e => setHardening({...hardening, audit_retention_days: parseInt(e.target.value) || 90})}
                                    className="w-32 px-3 py-2 bg-proxmox-darker border border-proxmox-border rounded text-white text-sm" />
                                <button
                                    onClick={() => saveHardeningSettings({ audit_retention_days: hardening.audit_retention_days })}
                                    disabled={hardeningSaving}
                                    className="px-3 py-2 bg-proxmox-orange/80 hover:bg-proxmox-orange text-white rounded text-sm disabled:opacity-50">
                                    {hardeningSaving ? '...' : (t('save') || 'Save')}
                                </button>
                            </div>
                            <p className="text-xs text-gray-500 mt-1">
                                {t('auditRetentionHint') || 'BSI IT-Grundschutz recommends ≥ 180 days. NIS2 / KRITIS often require 365+. Default: 90.'}
                            </p>
                        </div>

                        {/* Air-gap mode */}
                        <div className="pt-4 border-t border-proxmox-border">
                            <div className="flex items-center justify-between gap-4">
                                <div className="flex-1 min-w-0">
                                    <p className="text-sm font-medium text-white">{t('airGapMode') || 'Air-gap mode'}</p>
                                    <p className="text-xs text-gray-500 mt-1">
                                        {t('airGapModeDesc') || 'Disables update checks, OpenCollective links, sponsor logos and external CVE lookups. For VS-NfD / classified networks where outbound HTTP is forbidden.'}
                                    </p>
                                </div>
                                <button
                                    onClick={() => saveHardeningSettings({ air_gap_mode: !hardening.air_gap_mode })}
                                    disabled={hardeningSaving}
                                    className={`relative w-12 h-6 rounded-full transition-colors shrink-0 ${
                                        hardening.air_gap_mode ? 'bg-emerald-500' : 'bg-proxmox-darker border border-proxmox-border'
                                    } disabled:opacity-50`}>
                                    <div className={`absolute top-0.5 w-5 h-5 rounded-full bg-white transition-transform ${
                                        hardening.air_gap_mode ? 'left-7' : 'left-1'
                                    }`} />
                                </button>
                            </div>
                            {hardening.air_gap_mode && (
                                <div className="mt-3 p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30">
                                    <p className="text-xs text-yellow-300">
                                        ⚠ {t('airGapModeActive') || 'Active — PegaProx will not contact external services. OIDC auto-discovery against public IdPs may break; pin discovery URLs to internal endpoints.'}
                                    </p>
                                </div>
                            )}
                        </div>
                        </fieldset>
                    </div>

                    {/* Compliance Score */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <div className="flex items-center justify-between mb-4">
                            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                                <Icons.Check /> {t('securitySelfCheck') || 'Security Self-Check'}
                            </h3>
                            {compliance && (
                                <div className="text-right">
                                    <div className={`text-3xl font-bold ${compliance.compliance_score == null ? 'text-gray-500' : getScoreColor(compliance.compliance_score)}`}>
                                        {compliance.compliance_score == null ? '-' : `${compliance.compliance_score}%`}
                                    </div>
                                    {compliance.total != null && (
                                        <div className="text-xs text-gray-400" data-testid="compliance-checked-of">
                                            {(t('complianceCheckedOf') || '{checked} of {total} controls checked')
                                                .replace('{checked}', compliance.checked).replace('{total}', compliance.total)}
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                        
                        <p className="text-xs text-gray-500 mb-4">
                            {t('securitySelfCheckDisclaimer') || 'Internal self-check across PegaProx security settings — not a formal HIPAA or ISO 27001 assessment, attestation, or certification.'}
                        </p>

                        {compliance && (
                            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                                {/* LW Oct 2026 - a control that could not be judged here says so and why,
                                    and stays out of the score; older servers only send `checks` */}
                                {(compliance.controls || Object.entries(compliance.checks || {}).map(([id, v]) => ({ id, status: v ? 'passed' : 'failed' }))).map(c => (
                                    <div key={c.id} title={c.reason || c.detail || ''} data-testid={`compliance-control-${c.id}`}
                                        className={`p-3 rounded-lg border ${c.status === 'passed' ? 'bg-green-500/10 border-green-500/30' : c.status === 'failed' ? 'bg-red-500/10 border-red-500/30' : 'bg-proxmox-card border-proxmox-border'}`}>
                                        <div className="flex items-center gap-2">
                                            {c.status === 'passed' ? <span className="text-green-400">✓</span> : c.status === 'failed' ? <span className="text-red-400">✗</span> : <span className="text-gray-500">-</span>}
                                            <span className="text-sm text-gray-300">{c.id.replace(/_/g, ' ')}</span>
                                        </div>
                                        {c.status === 'not_checked' ? (
                                            <p className="text-xs text-gray-500 mt-1">{t('complianceNotChecked') || 'Not checked'}{c.reason ? `: ${c.reason}` : ''}</p>
                                        ) : c.detail ? (
                                            <p className="text-xs text-gray-500 mt-1">{c.detail}</p>
                                        ) : null}
                                    </div>
                                ))}
                            </div>
                        )}
                        
                        {compliance?.recommendations?.length > 0 && (
                            <div className="mt-4 p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                <h4 className="text-yellow-400 font-medium mb-2">{t('recommendations') || 'Recommendations'}</h4>
                                <ul className="text-sm text-gray-300 space-y-1">
                                    {compliance.recommendations.map((rec, i) => (
                                        <li key={i}>• {rec}</li>
                                    ))}
                                </ul>
                            </div>
                        )}
                    </div>

                    {/* Audit Log Integrity */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <div className="flex items-center justify-between mb-4">
                            <h3 className="text-lg font-semibold text-white">{t('auditLogIntegrity') || 'Audit Log Integrity'} (HMAC-SHA256)</h3>
                            <button
                                onClick={checkAuditIntegrity}
                                disabled={checking}
                                className="px-4 py-2 bg-blue-500/20 text-blue-400 hover:bg-blue-500/30 rounded-lg text-sm font-medium transition-colors disabled:opacity-50"
                            >
                                {checking ? t('checking') || 'Checking...' : t('verifyIntegrity') || 'Verify Integrity'}
                            </button>
                        </div>
                        
                        {auditIntegrity && (
                            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                                <div className="p-4 bg-proxmox-card rounded-lg border border-proxmox-border">
                                    <div className="text-2xl font-bold text-white">{auditIntegrity.total_entries}</div>
                                    <div className="text-sm text-gray-400">{t('totalEntries') || 'Total Entries'}</div>
                                </div>
                                <div className="p-4 bg-green-500/10 rounded-lg border border-green-500/30">
                                    <div className="text-2xl font-bold text-green-400">{auditIntegrity.verified}</div>
                                    <div className="text-sm text-gray-400">{t('verified') || 'Verified'}</div>
                                </div>
                                <div className="p-4 bg-yellow-500/10 rounded-lg border border-yellow-500/30">
                                    <div className="text-2xl font-bold text-yellow-400">{auditIntegrity.unsigned}</div>
                                    <div className="text-sm text-gray-400">{t('unsigned') || 'Unsigned (old)'}</div>
                                </div>
                                <div className={`p-4 rounded-lg border ${auditIntegrity.potentially_tampered > 0 ? 'bg-red-500/20 border-red-500' : 'bg-proxmox-card border-proxmox-border'}`}>
                                    <div className={`text-2xl font-bold ${auditIntegrity.potentially_tampered > 0 ? 'text-red-400' : 'text-gray-400'}`}>
                                        {auditIntegrity.potentially_tampered}
                                    </div>
                                    <div className="text-sm text-gray-400">{t('tampered') || 'Potentially Tampered'}</div>
                                </div>
                            </div>
                        )}
                        {auditIntegrity && auditIntegrity.chain && <AuditChainFindings result={auditIntegrity} />}
                    </div>

                    {/* Encryption Key Management */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <div className="flex items-center justify-between mb-4">
                            <h3 className="text-lg font-semibold text-white">{t('encryptionKey') || 'Encryption Key'} (AES-256-GCM)</h3>
                            <button
                                onClick={rotateKey}
                                disabled={rotating}
                                className="px-4 py-2 bg-orange-500/20 text-orange-400 hover:bg-orange-500/30 rounded-lg text-sm font-medium transition-colors disabled:opacity-50"
                            >
                                {rotating ? t('rotating') || 'Rotating...' : t('rotateKey') || 'Rotate Key'}
                            </button>
                        </div>
                        
                        {keyInfo && (
                            <div className="space-y-3">
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('algorithm') || 'Algorithm'}:</span>
                                    <span className="text-white font-mono">{keyInfo.algorithm || 'AES-256-GCM'}</span>
                                </div>
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('keySize') || 'Key Size'}:</span>
                                    <span className="text-white">{keyInfo.key_size_bits || 256} bits</span>
                                </div>
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('created') || 'Created'}:</span>
                                    <span className="text-white">{keyInfo.created ? new Date(keyInfo.created).toLocaleString() : 'Unknown'}</span>
                                </div>
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('lastRotation') || 'Last Rotation'}:</span>
                                    <span className="text-white">{keyInfo.last_modified ? new Date(keyInfo.last_modified).toLocaleString() : 'Never'}</span>
                                </div>
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('backups') || 'Backups'}:</span>
                                    <span className="text-white">{keyInfo.backups?.length || 0}</span>
                                </div>
                            </div>
                        )}
                    </div>

                    {/* CORS Configuration */}
                    <div className="bg-proxmox-dark rounded-xl p-6 border border-proxmox-border">
                        <h3 className="text-lg font-semibold text-white mb-4">{t('corsConfiguration') || 'CORS Configuration'}</h3>
                        
                        {corsInfo && (
                            <div className="space-y-3">
                                <div className="flex justify-between text-sm">
                                    <span className="text-gray-400">{t('mode') || 'Mode'}:</span>
                                    <span className={`font-medium ${corsInfo.mode === 'same-origin' ? 'text-green-400' : 'text-yellow-400'}`}>
                                        {corsInfo.mode === 'same-origin' ? '🔒 Same-Origin Only (Most Secure)' : '⚙️ Configured Origins'}
                                    </span>
                                </div>
                                
                                {corsInfo.all_allowed?.length > 0 && (
                                    <div>
                                        <span className="text-gray-400 text-sm">{t('allowedOrigins') || 'Allowed Origins'}:</span>
                                        <div className="mt-2 space-y-1">
                                            {corsInfo.all_allowed.map((origin, i) => (
                                                <div key={i} className="text-sm font-mono bg-proxmox-card px-3 py-1 rounded border border-proxmox-border">
                                                    {origin}
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                )}
                                
                                <div className="mt-4 p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg text-sm text-gray-300">
                                    <strong className="text-blue-400">Tip:</strong> For permanent CORS configuration, set the environment variable:
                                    <code className="block mt-1 bg-proxmox-card px-2 py-1 rounded font-mono text-xs">
                                        export PEGAPROX_ALLOWED_ORIGINS="https://your-domain.com"
                                    </code>
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            );
        }

        // IP Whitelist Management Component
        // LW: Jan 2026 - Enterprise feature, be careful with this
        // NS: Make sure you add your own IP before enabling lol
        function IPWhitelistSection({ addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [config, setConfig] = useState(null);
            const [loading, setLoading] = useState(true);
            const [saving, setSaving] = useState(false);
            const [newWhitelistIP, setNewWhitelistIP] = useState('');
            const [newBlacklistIP, setNewBlacklistIP] = useState('');
            const [testIP, setTestIP] = useState('');
            const [testResult, setTestResult] = useState(null);

            useEffect(() => {
                fetchConfig();
            }, []);

            const fetchConfig = async () => {
                try {
                    const res = await fetch(`${API_URL}/security/ip-whitelist`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        setConfig(await res.json());
                    }
                } catch (e) {
                    console.error('Failed to fetch IP whitelist:', e);
                } finally {
                    setLoading(false);
                }
            };

            const saveConfig = async (newConfig) => {
                setSaving(true);
                try {
                    const res = await fetch(`${API_URL}/security/ip-whitelist`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify(newConfig)
                    });
                    const data = await res.json();
                    
                    if (res.ok) {
                        addToast(t('saved') || 'Saved successfully', 'success');
                        fetchConfig();
                    } else {
                        addToast(data.error || 'Failed to save', 'error');
                    }
                } catch (e) {
                    addToast('Failed to save', 'error');
                } finally {
                    setSaving(false);
                }
            };

            const addToWhitelist = () => {
                if (!newWhitelistIP.trim()) return;
                const updated = [...(config?.whitelist || []), newWhitelistIP.trim()];
                saveConfig({ ...config, whitelist: updated });
                setNewWhitelistIP('');
            };

            const removeFromWhitelist = (ip) => {
                const updated = (config?.whitelist || []).filter(i => i !== ip);
                saveConfig({ ...config, whitelist: updated });
            };

            const addToBlacklist = () => {
                if (!newBlacklistIP.trim()) return;
                const updated = [...(config?.blacklist || []), newBlacklistIP.trim()];
                saveConfig({ ...config, blacklist: updated });
                setNewBlacklistIP('');
            };

            const removeFromBlacklist = (ip) => {
                const updated = (config?.blacklist || []).filter(i => i !== ip);
                saveConfig({ ...config, blacklist: updated });
            };

            const testIPAccess = async () => {
                if (!testIP.trim()) return;
                try {
                    const res = await fetch(`${API_URL}/security/ip-whitelist/test`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ ip: testIP.trim() })
                    });
                    if (res.ok) {
                        setTestResult(await res.json());
                    }
                } catch (e) {
                    console.error('Test failed:', e);
                }
            };

            if (loading) {
                return <div className="animate-pulse h-20 bg-proxmox-card rounded"></div>;
            }

            // Show error state if config failed to load
            if (!config) {
                return (
                    <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-400">
                        <p>{t('failedToLoad') || 'Failed to load IP whitelist configuration.'}</p>
                        <button 
                            onClick={fetchConfig}
                            className="mt-2 px-3 py-1 bg-red-500/20 hover:bg-red-500/30 rounded text-sm"
                        >
                            {t('retry') || 'Retry'}
                        </button>
                    </div>
                );
            }

            return (
                <div className="space-y-4">
                    {/* Enable/Disable Toggle */}
                    <div className="flex items-center justify-between p-4 bg-proxmox-card rounded-lg border border-proxmox-border">
                        <div>
                            <div className="font-medium text-white">{t('enableIPWhitelist') || 'Enable IP Whitelist'}</div>
                            <div className="text-sm text-gray-400">{t('ipWhitelistDesc') || 'Only allow access from specific IP addresses'}</div>
                        </div>
                        <button
                            onClick={() => saveConfig({ ...config, enabled: !config?.enabled })}
                            disabled={saving}
                            className={`relative w-12 h-6 rounded-full transition-colors ${
                                config?.enabled ? 'bg-green-500' : 'bg-gray-600'
                            }`}
                        >
                            <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full transition-transform shadow ${
                                config?.enabled ? 'translate-x-6' : 'translate-x-0'
                            }`}></span>
                        </button>
                    </div>

                    {/* Your IP */}
                    <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg text-sm">
                        <span className="text-gray-400">{t('yourIP') || 'Your current IP'}:</span>
                        <span className="ml-2 font-mono text-white">{config?.your_ip}</span>
                    </div>

                    {/* Whitelist */}
                    <div className="space-y-2">
                        <label className="text-sm font-medium text-gray-300">{t('whitelist') || 'Whitelist'} ({t('allowedIPs') || 'Allowed IPs'})</label>
                        <div className="flex gap-2">
                            <input
                                type="text"
                                value={newWhitelistIP}
                                onChange={(e) => setNewWhitelistIP(e.target.value)}
                                placeholder="192.168.1.0/24 or 10.0.0.*"
                                className="flex-1 px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm"
                                onKeyDown={(e) => e.key === 'Enter' && addToWhitelist()}
                            />
                            <button
                                onClick={addToWhitelist}
                                disabled={saving || !newWhitelistIP.trim()}
                                className="px-4 py-2 bg-green-500/20 text-green-400 hover:bg-green-500/30 rounded-lg text-sm disabled:opacity-50"
                            >
                                {t('add') || 'Add'}
                            </button>
                        </div>
                        {config?.whitelist?.length > 0 && (
                            <div className="flex flex-wrap gap-2 mt-2">
                                {config.whitelist.map((ip, i) => (
                                    <span key={i} className="inline-flex items-center gap-1 px-3 py-1 bg-green-500/10 border border-green-500/30 rounded-full text-sm text-green-400">
                                        {ip}
                                        <button onClick={() => removeFromWhitelist(ip)} className="ml-1 text-red-400 hover:text-red-300">×</button>
                                    </span>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* Blacklist */}
                    <div className="space-y-2">
                        <label className="text-sm font-medium text-gray-300">{t('blacklist') || 'Blacklist'} ({t('blockedIPs') || 'Always Blocked'})</label>
                        <div className="flex gap-2">
                            <input
                                type="text"
                                value={newBlacklistIP}
                                onChange={(e) => setNewBlacklistIP(e.target.value)}
                                placeholder="192.168.1.100"
                                className="flex-1 px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm"
                                onKeyDown={(e) => e.key === 'Enter' && addToBlacklist()}
                            />
                            <button
                                onClick={addToBlacklist}
                                disabled={saving || !newBlacklistIP.trim()}
                                className="px-4 py-2 bg-red-500/20 text-red-400 hover:bg-red-500/30 rounded-lg text-sm disabled:opacity-50"
                            >
                                {t('add') || 'Add'}
                            </button>
                        </div>
                        {config?.blacklist?.length > 0 && (
                            <div className="flex flex-wrap gap-2 mt-2">
                                {config.blacklist.map((ip, i) => (
                                    <span key={i} className="inline-flex items-center gap-1 px-3 py-1 bg-red-500/10 border border-red-500/30 rounded-full text-sm text-red-400">
                                        {ip}
                                        <button onClick={() => removeFromBlacklist(ip)} className="ml-1 text-gray-400 hover:text-gray-300">×</button>
                                    </span>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* Test IP */}
                    <div className="space-y-2 pt-4 border-t border-proxmox-border">
                        <label className="text-sm font-medium text-gray-300">{t('testIP') || 'Test IP Access'}</label>
                        <div className="flex gap-2">
                            <input
                                type="text"
                                value={testIP}
                                onChange={(e) => setTestIP(e.target.value)}
                                placeholder="Enter IP to test"
                                className="flex-1 px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm"
                                onKeyDown={(e) => e.key === 'Enter' && testIPAccess()}
                            />
                            <button
                                onClick={testIPAccess}
                                disabled={!testIP.trim()}
                                className="px-4 py-2 bg-blue-500/20 text-blue-400 hover:bg-blue-500/30 rounded-lg text-sm disabled:opacity-50"
                            >
                                {t('test') || 'Test'}
                            </button>
                        </div>
                        {testResult && (
                            <div className={`p-3 rounded-lg text-sm ${testResult.allowed ? 'bg-green-500/10 border border-green-500/30 text-green-400' : 'bg-red-500/10 border border-red-500/30 text-red-400'}`}>
                                <strong>{testResult.ip}:</strong> {testResult.allowed ? '✓ Allowed' : '✗ Blocked'} - {testResult.reason}
                            </div>
                        )}
                    </div>

                    {/* Supported Formats */}
                    <div className="text-xs text-gray-500 mt-2">
                        {t('supportedFormats') || 'Supported formats'}: Single IP (192.168.1.100), CIDR (192.168.1.0/24), Wildcard (192.168.1.*)
                    </div>
                </div>
            );
        }

        // Config Backup/Restore Component
        // NS: Jan 2026 - encrypted backups with AES-256-GCM
        // NS: Double password (user + backup) for security
        function ConfigBackupSection({ addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, haStandby } = useAuth();
            const [exporting, setExporting] = useState(false);
            const [importing, setImporting] = useState(false);
            const [includeSecrets, setIncludeSecrets] = useState(false);  // LW: off by default for safety
            const [includeUsers, setIncludeUsers] = useState(true);
            const [includeAudit, setIncludeAudit] = useState(false);
            const [restoreMode, setRestoreMode] = useState('merge');  // NS: merge is safer than overwrite
            const [restoreUsers, setRestoreUsers] = useState(false);
            const [dryRun, setDryRun] = useState(true);  // NS: dry run by default, dont want accidents
            const [lastResult, setLastResult] = useState(null);
            const fileInputRef = React.useRef(null);
            
            // Security: Password fields
            const [showExportModal, setShowExportModal] = useState(false);
            const [showImportModal, setShowImportModal] = useState(false);
            const [userPassword, setUserPassword] = useState('');
            const [backupPassword, setBackupPassword] = useState('');
            const [backupPasswordConfirm, setBackupPasswordConfirm] = useState('');
            const [selectedFile, setSelectedFile] = useState(null);

            const exportConfig = async () => {
                if (!userPassword) {
                    addToast(t('passwordRequired') || 'Password required', 'error');
                    return;
                }
                if (!backupPassword || backupPassword.length < 8) {
                    addToast(t('backupPasswordMin8') || 'Backup password must be at least 8 characters', 'error');
                    return;
                }
                if (backupPassword !== backupPasswordConfirm) {
                    addToast(t('passwordsNoMatch') || 'Passwords do not match', 'error');
                    return;
                }
                
                setExporting(true);
                try {
                    const res = await fetch(`${API_URL}/config/backup`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            user_password: userPassword,
                            backup_password: backupPassword,
                            include_secrets: includeSecrets,
                            include_users: includeUsers,
                            include_audit: includeAudit
                        })
                    });
                    
                    if (res.ok) {
                        const blob = await res.blob();
                        if (blob.size === 0) {
                            addToast('Backup file is empty', 'error');
                            return;
                        }
                        const url = window.URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = `pegaprox-backup-${new Date().toISOString().split('T')[0]}.pegabackup`;
                        a.style.display = 'none';
                        document.body.appendChild(a);
                        a.click();
                        setTimeout(() => {
                            window.URL.revokeObjectURL(url);
                            a.remove();
                        }, 100);
                        addToast(t('backupDownloaded') || 'Encrypted backup downloaded', 'success');
                        setShowExportModal(false);
                        setUserPassword('');
                        setBackupPassword('');
                        setBackupPasswordConfirm('');
                    } else {
                        // Try to parse error response
                        let errMsg = `Export failed (${res.status})`;
                        try {
                            const err = await res.json();
                            errMsg = err.error || errMsg;
                        } catch (e) {
                            // Response might not be JSON
                            const text = await res.text();
                            if (text) errMsg = text;
                        }
                        addToast(errMsg, 'error');
                    }
                } catch (e) {
                    console.error('Backup export error:', e);
                    addToast('Export failed: ' + e.message, 'error');
                } finally {
                    setExporting(false);
                }
            };

            const importConfig = async () => {
                if (!userPassword) {
                    addToast(t('passwordRequired') || 'Password required', 'error');
                    return;
                }
                if (!backupPassword) {
                    addToast(t('backupPasswordRequired') || 'Backup password required', 'error');
                    return;
                }
                if (!selectedFile) {
                    addToast(t('selectFile') || 'Please select a file', 'error');
                    return;
                }
                
                setImporting(true);
                setLastResult(null);
                try {
                    const formData = new FormData();
                    formData.append('user_password', userPassword);
                    formData.append('backup_password', backupPassword);
                    formData.append('backup_file', selectedFile);
                    formData.append('mode', restoreMode);
                    formData.append('restore_users', restoreUsers);
                    formData.append('dry_run', dryRun);
                    
                    const res = await fetch(`${API_URL}/config/restore`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'X-Requested-With': 'XMLHttpRequest' },
                        body: formData
                    });
                    
                    const result = await res.json().catch(() => ({ error: `Server error (${res.status})` }));
                    setLastResult(result);
                    
                    if (res.ok) {
                        if (dryRun) {
                            addToast(t('dryRunComplete') || 'Dry run complete - check results below', 'info');
                        } else {
                            addToast(t('restoreComplete') || 'Configuration restored', 'success');
                        }
                        setShowImportModal(false);
                        setUserPassword('');
                        setBackupPassword('');
                        setSelectedFile(null);
                    } else {
                        console.error('Restore error:', result);
                        addToast(result.error || `Restore failed (${res.status})`, 'error');
                    }
                } catch (e) {
                    console.error('Import exception:', e);
                    addToast('Import failed: ' + e.message, 'error');
                } finally {
                    setImporting(false);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                }
            };

            // LW Nov 2026 - what the restore answer names in secrets_to_enter
            const secretToEnter = (s) => {
                if (s.channel !== undefined) return t('restoreSecretChannel').replace('{name}', () => s.channel);
                if (s.agent_token) return t('restoreSecretAgentKey').replace('{name}', () => s.cluster);
                // the nodes go in first, a cluster name can hold any text
                if (Array.isArray(s.fences)) return t('restoreSecretFences').replace('{nodes}', () => s.fences.join(', ')).replace('{name}', () => s.cluster);
                if (Array.isArray(s.nodes)) return t('restoreSecretNodes').replace('{nodes}', () => s.nodes.join(', ')).replace('{name}', () => s.cluster);
                if (s.cluster !== undefined) return t('restoreSecretCluster').replace('{name}', () => s.cluster);
                return {
                    smtp_password: t('restoreSecretSmtp'),
                    ldap_bind_password: t('restoreSecretLdap'),
                    oidc_client_secret: t('restoreSecretOidc'),
                    acme_dns_rfc2136_secret: t('restoreSecretRfc2136'),
                    acme_dns_cloudflare_token: t('restoreSecretCloudflare'),
                }[s.setting] || s.setting;
            };

            return (
                <div className="space-y-6">
                    {/* Security Notice */}
                    <div className="p-3 bg-green-500/10 border border-green-500/30 rounded-lg text-sm text-gray-300">
                        <strong className="text-green-400">🔒 {t('secureBackup') || 'Secure Backup'}:</strong> {t('secureBackupDesc') || 'Backups are encrypted with AES-256-GCM. You must provide your password and a backup encryption password.'}
                    </div>
                    
                    {/* Export Section */}
                    <div className="space-y-4">
                        <h4 className="font-medium text-white">{t('exportConfig') || 'Export Configuration'}</h4>
                        
                        <div className="space-y-2">
                            <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={includeUsers}
                                    onChange={(e) => setIncludeUsers(e.target.checked)}
                                    className="rounded border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                />
                                {t('includeUsers') || 'Include user accounts'}
                            </label>
                            <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={includeSecrets}
                                    onChange={(e) => setIncludeSecrets(e.target.checked)}
                                    className="rounded border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                />
                                {t('includeSecrets') || 'Include passwords & secrets'} 
                                <span className="text-yellow-500 text-xs">(⚠️ {t('sensitive') || 'Sensitive'})</span>
                            </label>
                            <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={includeAudit}
                                    onChange={(e) => setIncludeAudit(e.target.checked)}
                                    className="rounded border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                />
                                {t('includeAuditLog') || 'Include audit log'} 
                                <span className="text-gray-500 text-xs">({t('canBeLarge') || 'Can be large'})</span>
                            </label>
                        </div>
                        
                        <button
                            onClick={() => setShowExportModal(true)}
                            className="flex items-center gap-2 px-4 py-2 bg-blue-500/20 text-blue-400 hover:bg-blue-500/30 rounded-lg text-sm font-medium transition-colors"
                        >
                            <Icons.Download className="w-4 h-4" /> {t('createBackup') || 'Create Backup'}
                        </button>
                    </div>

                    {/* Import Section */}
                    <div className="space-y-4 pt-4 border-t border-proxmox-border">
                        <h4 className="font-medium text-white">{t('importConfig') || 'Import Configuration'}</h4>
                        
                        <div className="space-y-3">
                            <div className="flex gap-4">
                                <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                    <input
                                        type="radio"
                                        name="restoreMode"
                                        checked={restoreMode === 'merge'}
                                        onChange={() => setRestoreMode('merge')}
                                        className="border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                    />
                                    {t('merge') || 'Merge'} <span className="text-gray-500 text-xs">({t('keepExisting') || 'Keep existing'})</span>
                                </label>
                                <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                    <input
                                        type="radio"
                                        name="restoreMode"
                                        checked={restoreMode === 'overwrite'}
                                        onChange={() => setRestoreMode('overwrite')}
                                        className="border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                    />
                                    {t('overwrite') || 'Overwrite'} <span className="text-red-500 text-xs">({t('replaceAll') || 'Replace all'})</span>
                                </label>
                            </div>
                            
                            <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={restoreUsers}
                                    onChange={(e) => setRestoreUsers(e.target.checked)}
                                    className="rounded border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                />
                                {t('restoreUsers') || 'Restore user accounts'} 
                                <span className="text-yellow-500 text-xs">(⚠️ {t('notAdmin') || 'Excluding admin'})</span>
                            </label>
                            
                            <label className="flex items-center gap-2 text-sm text-gray-300 cursor-pointer">
                                <input
                                    type="checkbox"
                                    checked={dryRun}
                                    onChange={(e) => setDryRun(e.target.checked)}
                                    className="rounded border-gray-600 bg-proxmox-card text-proxmox-orange focus:ring-proxmox-orange"
                                />
                                {t('dryRun') || 'Dry run'} 
                                <span className="text-green-500 text-xs">({t('validateOnly') || 'Validate only, don\'t apply'})</span>
                            </label>
                        </div>

                        {/* a restore on a standby is refused, forwarding or not (#625) */}
                        {haStandby ? <HaSettingsOnActive /> : (
                        <button
                            onClick={() => setShowImportModal(true)}
                            className="flex items-center gap-2 px-4 py-2 bg-orange-500/20 text-orange-400 hover:bg-orange-500/30 rounded-lg text-sm font-medium transition-colors"
                        >
                            <Icons.Upload className="w-4 h-4" /> {t('restoreBackup') || 'Restore from Backup'}
                        </button>
                        )}
                    </div>

                    {/* Results */}
                    {lastResult && (
                        <div className={`p-4 rounded-lg border ${lastResult.errors?.length > 0 || lastResult.secrets_to_enter?.length > 0 ? 'bg-yellow-500/10 border-yellow-500/30' : 'bg-green-500/10 border-green-500/30'}`}>
                            <h5 className="font-medium text-white mb-2">
                                {lastResult.dry_run ? (t('dryRunResults') || 'Dry Run Results') : (t('restoreResults') || 'Restore Results')}
                            </h5>
                            <div className="text-sm text-gray-300 space-y-1">
                                <div>{t('backupVersion') || 'Backup version'}: {lastResult.backup_version}</div>
                                <div>{t('backupDate') || 'Backup date'}: {new Date(lastResult.backup_date).toLocaleString()}</div>
                                <div>{t('backupBy') || 'Created by'}: {lastResult.backup_by}</div>
                                <div>{t('mode') || 'Mode'}: {lastResult.mode}</div>
                                
                                {Object.keys(lastResult.restored || {}).length > 0 && (
                                    <div className="mt-2">
                                        <strong className="text-green-400">{t('restored') || 'Restored'}:</strong>
                                        <ul className="ml-4">
                                            {Object.entries(lastResult.restored).map(([key, val]) => (
                                                <li key={key}>{key}: {val === true ? '✓' : val}</li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                                
                                {Object.keys(lastResult.skipped || {}).length > 0 && (
                                    <div className="mt-2">
                                        <strong className="text-yellow-400">{t('skipped') || 'Skipped'}:</strong>
                                        <ul className="ml-4">
                                            {Object.entries(lastResult.skipped).map(([key, val]) => (
                                                <li key={key}>{key}: {val}</li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                                
                                {lastResult.secrets_to_enter?.length > 0 && (
                                    <div className="mt-2">
                                        <strong className="text-yellow-400">{t('restoreSecretsToEnter')}:</strong>
                                        <div className="text-xs text-gray-400">{t('restoreSecretsToEnterDesc')}</div>
                                        <ul className="ml-4">
                                            {lastResult.secrets_to_enter.map((s, i) => (
                                                <li key={i}>{secretToEnter(s)}</li>
                                            ))}
                                        </ul>
                                    </div>
                                )}

                                {lastResult.errors?.length > 0 && (
                                    <div className="mt-2">
                                        <strong className="text-red-400">{t('errors') || 'Errors'}:</strong>
                                        <ul className="ml-4 text-red-300">
                                            {lastResult.errors.map((err, i) => (
                                                <li key={i}>{err}</li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                            </div>
                        </div>
                    )}

                    {/* Export Modal */}
                    {showExportModal && (
                        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50">
                            <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-6 max-w-md w-full mx-4 space-y-4">
                                <div className="flex justify-between items-center">
                                    <h3 className="text-lg font-semibold text-white">🔐 {t('securityVerification') || 'Security Verification'}</h3>
                                    <button onClick={() => { setShowExportModal(false); setUserPassword(''); setBackupPassword(''); setBackupPasswordConfirm(''); }} className="text-gray-400 hover:text-white">×</button>
                                </div>
                                
                                <p className="text-sm text-gray-400">{t('exportSecurityDesc') || 'To create an encrypted backup, please verify your identity and set a backup password.'}</p>
                                
                                <div className="space-y-3">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('yourPassword') || 'Your Password'}</label>
                                        <input
                                            type="password"
                                            value={userPassword}
                                            onChange={(e) => setUserPassword(e.target.value)}
                                            placeholder={t('enterYourPassword') || 'Enter your account password'}
                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white"
                                        />
                                    </div>
                                    
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('backupPassword') || 'Backup Password'}</label>
                                        <input
                                            type="password"
                                            value={backupPassword}
                                            onChange={(e) => setBackupPassword(e.target.value)}
                                            placeholder={t('backupPasswordPlaceholder') || 'Min. 8 characters - remember this!'}
                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white"
                                        />
                                    </div>
                                    
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('confirmBackupPassword') || 'Confirm Backup Password'}</label>
                                        <input
                                            type="password"
                                            value={backupPasswordConfirm}
                                            onChange={(e) => setBackupPasswordConfirm(e.target.value)}
                                            placeholder={t('repeatBackupPassword') || 'Repeat backup password'}
                                            className={`w-full px-3 py-2 bg-proxmox-card border rounded-lg text-white ${backupPasswordConfirm && backupPassword !== backupPasswordConfirm ? 'border-red-500' : 'border-proxmox-border'}`}
                                        />
                                    </div>
                                </div>
                                
                                <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-sm text-yellow-300">
                                    ⚠️ {t('rememberBackupPassword') || 'Remember the backup password! Without it, you cannot restore the backup.'}
                                </div>
                                
                                <div className="flex gap-3 pt-2">
                                    <button
                                        onClick={() => { setShowExportModal(false); setUserPassword(''); setBackupPassword(''); setBackupPasswordConfirm(''); }}
                                        className="flex-1 px-4 py-2 bg-gray-600 text-white rounded-lg hover:bg-gray-500"
                                    >
                                        {t('cancel') || 'Cancel'}
                                    </button>
                                    <button
                                        onClick={exportConfig}
                                        disabled={exporting || !userPassword || backupPassword.length < 8 || backupPassword !== backupPasswordConfirm}
                                        className="flex-1 px-4 py-2 bg-blue-500 text-white rounded-lg hover:bg-blue-600 disabled:opacity-50 disabled:cursor-not-allowed"
                                    >
                                        {exporting ? t('exporting') || 'Exporting...' : t('downloadBackup') || 'Download Backup'}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* Import Modal */}
                    {showImportModal && (
                        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50">
                            <div className="bg-proxmox-dark border border-proxmox-border rounded-xl p-6 max-w-md w-full mx-4 space-y-4">
                                <div className="flex justify-between items-center">
                                    <h3 className="text-lg font-semibold text-white">🔐 {t('restoreFromBackup') || 'Restore from Backup'}</h3>
                                    <button onClick={() => { setShowImportModal(false); setUserPassword(''); setBackupPassword(''); setSelectedFile(null); }} className="text-gray-400 hover:text-white">×</button>
                                </div>
                                
                                <p className="text-sm text-gray-400">{t('importSecurityDesc') || 'To restore a backup, please verify your identity and enter the backup password.'}</p>
                                
                                <div className="space-y-3">
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('backupFile') || 'Backup File'}</label>
                                        <input
                                            ref={fileInputRef}
                                            type="file"
                                            accept=".pegabackup,.json"
                                            onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white file:mr-4 file:py-1 file:px-3 file:rounded file:border-0 file:bg-proxmox-orange file:text-white file:cursor-pointer"
                                        />
                                        {selectedFile && (
                                            <p className="text-xs text-gray-400 mt-1">📎 {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)</p>
                                        )}
                                    </div>
                                    
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('yourPassword') || 'Your Password'}</label>
                                        <input
                                            type="password"
                                            value={userPassword}
                                            onChange={(e) => setUserPassword(e.target.value)}
                                            placeholder={t('enterYourPassword') || 'Enter your account password'}
                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white"
                                        />
                                    </div>
                                    
                                    <div>
                                        <label className="block text-sm font-medium text-gray-300 mb-1">{t('backupPassword') || 'Backup Password'}</label>
                                        <input
                                            type="password"
                                            value={backupPassword}
                                            onChange={(e) => setBackupPassword(e.target.value)}
                                            placeholder={t('backupPasswordUsedWhenCreating') || 'Password used when creating backup'}
                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white"
                                        />
                                    </div>
                                </div>
                                
                                <div className="flex gap-3 pt-2">
                                    <button
                                        onClick={() => { setShowImportModal(false); setUserPassword(''); setBackupPassword(''); setSelectedFile(null); }}
                                        className="flex-1 px-4 py-2 bg-gray-600 text-white rounded-lg hover:bg-gray-500"
                                    >
                                        {t('cancel') || 'Cancel'}
                                    </button>
                                    <button
                                        onClick={importConfig}
                                        disabled={importing || !userPassword || !backupPassword || !selectedFile}
                                        className="flex-1 px-4 py-2 bg-orange-500 text-white rounded-lg hover:bg-orange-600 disabled:opacity-50 disabled:cursor-not-allowed"
                                    >
                                        {importing ? t('importing') || 'Importing...' : (dryRun ? t('validateBackup') || 'Validate Backup' : t('restoreBackup') || 'Restore Backup')}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            );
        }
        
        // NS: Excluded VMs List Component for Balancing Config
        // LW: Users wanted to exclude certain VMs from auto-migration (pinned VMs, etc)
        // TODO(MK): Add bulk exclude/include
        function ExcludedVMsList({ clusterId, clusterMetrics, addToast, getAuthHeaders }) {
            const { t } = useTranslation();
            const [excludedVMs, setExcludedVMs] = useState([]);
            const [loading, setLoading] = useState(true);
            const [allVMs, setAllVMs] = useState([]);
            
            // Fetch excluded VMs
            const fetchExcludedVMs = async () => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/excluded-vms`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        const data = await res.json();
                        setExcludedVMs(data.excluded_vms || []);
                    }
                } catch (e) {
                    console.error('Error fetching excluded VMs:', e);
                }
                setLoading(false);
            };
            
            // Fetch all VMs for dropdown
            const fetchAllVMs = async () => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/vms`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        const data = await res.json();
                        setAllVMs(data.vms || data || []);
                    }
                } catch (e) {
                    console.error('Error fetching VMs:', e);
                }
            };
            
            useEffect(() => {
                fetchExcludedVMs();
                fetchAllVMs();
            }, [clusterId]);
            
            const excludeVM = async (vmid, vmName) => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/excluded-vms/${vmid}`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ reason: 'Manually excluded' })
                    });
                    if (res.ok) {
                        addToast(`${vmName || vmid} ${t('excludedFromBalancing') || 'excluded from balancing'}`, 'success');
                        fetchExcludedVMs();
                    }
                } catch (e) {
                    console.error(e);
                }
            };
            
            const includeVM = async (vmid, vmName) => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/excluded-vms/${vmid}`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        addToast(`${vmName || vmid} ${t('reincludedInBalancing') || 're-included in balancing'}`, 'success');
                        fetchExcludedVMs();
                    }
                } catch (e) {
                    console.error(e);
                }
            };
            
            const excludedVmIds = excludedVMs.map(v => v.vmid);
            const availableVMs = allVMs.filter(vm => !excludedVmIds.includes(vm.vmid));
            
            if (loading) {
                return <div className="text-xs text-gray-500">{t('loading')}...</div>;
            }
            
            return (
                <div>
                    {/* Current excluded VMs */}
                    {excludedVMs.length > 0 ? (
                        <div className="space-y-2 mb-3">
                            {excludedVMs.map(vm => (
                                <div key={vm.vmid} className="flex items-center justify-between bg-proxmox-dark rounded-lg p-2">
                                    <div className="flex items-center gap-2">
                                        <Icons.Monitor className="w-4 h-4 text-red-400" />
                                        <span className="text-sm">{vm.name || `VM ${vm.vmid}`}</span>
                                        <span className="text-xs text-gray-500">({vm.vmid})</span>
                                    </div>
                                    <button
                                        onClick={() => includeVM(vm.vmid, vm.name)}
                                        className="text-xs text-green-400 hover:text-green-300"
                                    >
                                        {t('include') || 'Include'}
                                    </button>
                                </div>
                            ))}
                        </div>
                    ) : (
                        <div className="text-xs text-gray-600 mb-3 p-2 bg-proxmox-dark rounded-lg">
                            {t('noExcludedVMs') || 'No VMs excluded'}
                        </div>
                    )}
                    
                    {/* Add VM dropdown */}
                    {/* MK Apr 2026 (#335): min-w-0 on the select lets flex shrink it below its intrinsic
                        content width (long VM names would otherwise push the Exclude button out of
                        view). flex-shrink-0 + whitespace-nowrap on the button keeps it pinned. */}
                    <div className="flex gap-2 w-full">
                        <select
                            id={`excludeVMSelect-${clusterId}`}
                            className="flex-1 min-w-0 bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                            defaultValue=""
                        >
                            <option value="" disabled>{t('selectVMToExclude') || 'Select VM to exclude...'}</option>
                            {availableVMs.map(vm => (
                                <option key={vm.vmid} value={vm.vmid}>
                                    {vm.name || `VM ${vm.vmid}`} ({vm.vmid}) - {vm.node}
                                </option>
                            ))}
                        </select>
                        <button
                            onClick={() => {
                                const select = document.getElementById(`excludeVMSelect-${clusterId}`);
                                const vmid = parseInt(select?.value);
                                if (!vmid) return;
                                const vm = availableVMs.find(v => v.vmid === vmid);
                                excludeVM(vmid, vm?.name);
                                select.value = '';
                            }}
                            className="flex-shrink-0 whitespace-nowrap px-3 py-2 bg-red-500/20 text-red-400 rounded-lg hover:bg-red-500/30 text-sm flex items-center gap-1"
                        >
                            <Icons.Ban className="w-4 h-4" />
                            {t('exclude') || 'Exclude'}
                        </button>
                    </div>
                </div>
            );
        }

        // NS: Excluded Pools from auto-balancing
        function ExcludedPoolsList({ clusterId, addToast, getAuthHeaders }) {
            const { t } = useTranslation();
            const [excludedPools, setExcludedPools] = useState([]);
            const [allPools, setAllPools] = useState([]);

            const fetchExcluded = async () => {
                try {
                    const r = await fetch(`${API_URL}/clusters/${clusterId}/excluded-pools`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) setExcludedPools(await r.json());
                } catch (e) {}
            };
            const fetchPools = async () => {
                try {
                    const r = await fetch(`${API_URL}/clusters/${clusterId}/pools`, { credentials: 'include', headers: getAuthHeaders() });
                    if (r.ok) { const data = await r.json(); setAllPools(data.pools || data || []); }
                } catch (e) {}
            };
            useEffect(() => { fetchExcluded(); fetchPools(); }, [clusterId]);

            const excludePool = async (poolId) => {
                const r = await fetch(`${API_URL}/clusters/${clusterId}/excluded-pools/${poolId}`, {
                    method: 'POST', credentials: 'include',
                    headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                    body: JSON.stringify({ reason: 'Manually excluded' })
                });
                if (r.ok) { addToast(`Pool "${poolId}" excluded`, 'success'); fetchExcluded(); }
                else addToast('Failed to exclude pool', 'error');
            };
            const includePool = async (poolId) => {
                const r = await fetch(`${API_URL}/clusters/${clusterId}/excluded-pools/${poolId}`, {
                    method: 'DELETE', credentials: 'include', headers: getAuthHeaders()
                });
                if (r.ok) { addToast(`Pool "${poolId}" included`, 'success'); fetchExcluded(); }
                else addToast('Failed', 'error');
            };

            const excludedNames = excludedPools.map(p => p.pool_name);
            const available = allPools.filter(p => !excludedNames.includes(p.poolid || p.id || p.name));

            return (
                <div>
                    {excludedPools.length > 0 && (
                        <div className="space-y-1 mb-3">
                            {excludedPools.map(pool => (
                                <div key={pool.pool_name} className="flex items-center justify-between px-3 py-2 bg-red-500/5 border border-red-500/20 rounded-lg">
                                    <div className="flex items-center gap-2">
                                        <Icons.Layers className="w-4 h-4 text-red-400" />
                                        <span className="text-sm text-white">{pool.pool_name}</span>
                                        {pool.reason && <span className="text-xs text-gray-500">({pool.reason})</span>}
                                    </div>
                                    <button onClick={() => includePool(pool.pool_name)} className="text-xs text-green-400 hover:text-green-300">{t('include') || 'Include'}</button>
                                </div>
                            ))}
                        </div>
                    )}
                    {/* #335: same flex fix as ExcludedVMsList — long pool names pushed the button out */}
                    <div className="flex gap-2 w-full">
                        <select
                            id={`excludePoolSelect-${clusterId}`}
                            className="flex-1 min-w-0 bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-sm"
                            defaultValue=""
                        >
                            <option value="" disabled>{t('selectPool') || 'Select pool to exclude...'}</option>
                            {available.map(p => (
                                <option key={p.poolid || p.name} value={p.poolid || p.name}>
                                    {p.poolid || p.name}{p.comment ? ` — ${p.comment}` : ''}
                                </option>
                            ))}
                        </select>
                        <button
                            onClick={() => {
                                const select = document.getElementById(`excludePoolSelect-${clusterId}`);
                                if (!select?.value) return;
                                excludePool(select.value);
                                select.value = '';
                            }}
                            className="flex-shrink-0 whitespace-nowrap px-3 py-2 bg-red-500/20 text-red-400 rounded-lg hover:bg-red-500/30 text-sm flex items-center gap-1"
                        >
                            <Icons.Ban className="w-4 h-4" />
                            {t('exclude') || 'Exclude'}
                        </button>
                    </div>
                </div>
            );
        }

        // NS Oct 2026 - "1 guests": a wording about a count of one has its own key, <key>_one,
        // in every language (where a language has no singular form it says the same)
        function countKey(t, key, n) {
            return String(n) === '1' && t(key + '_one') !== key + '_one' ? key + '_one' : key;
        }

        // NS Oct 2026 - what a reason of the server says in the user's language. The preflight
        // (prefix 'pf_') and the what-if verdict ('wiv_') send {code, args, text}: the wording of
        // the code comes from t(prefix + code) with {name} filled from args. The English text of
        // the server stands in when the key is missing, and when the wording asks for a value
        // the server did not send (a caller confined to some guests gets fewer figures).
        // A reason with a variant has its own key, pf_<code>_<variant>.
        function sayReason(t, prefix, r) {
            const args = r.args || {};
            const key = countKey(t, prefix + r.code + (r.variant ? '_' + r.variant : ''), args.count);
            const wording = t(key);
            if (!wording || wording === key) return r.text || '';
            const need = (wording.match(/\{\w+\}/g) || []).map(m => m.slice(1, -1));
            if (need.some(k => !(k in args))) return r.text || '';
            return wording.replace(/\{(\w+)\}/g, (m, k) => (Array.isArray(args[k]) ? args[k].join(', ') : String(args[k])));
        }

        // the one line on top of a what-if report: ready, warning or blocked and why
        function WhatIfVerdictLine({ verdict }) {
            const { t } = useTranslation();
            if (!verdict || !verdict.level) return null;
            const look = {
                ready: 'bg-green-500/10 text-green-400 border-green-500/30',
                warning: 'bg-yellow-500/10 text-yellow-400 border-yellow-500/30',
                blocked: 'bg-red-500/10 text-red-400 border-red-500/30',
            };
            const reasons = verdict.reasons || [];
            return (
                <div data-testid="whatif-verdict" data-verdict={verdict.level}
                    className={`border rounded-xl p-3 text-sm ${look[verdict.level] || look.warning}`}>
                    <div className="font-semibold">{t('wiv_level_' + verdict.level)}</div>
                    {reasons.length > 0 && (
                        <ul className="list-disc pl-5 mt-1 space-y-0.5 text-xs">
                            {reasons.map(r => (
                                <li key={r.code} data-verdict-reason={r.code}>{sayReason(t, 'wiv_', r)}</li>
                            ))}
                        </ul>
                    )}
                </div>
            );
        }

        // the old RAM-only check of the maintenance preview as one line, '' when it has nothing to say
        function maintPreviewText(t, p) {
            if (!p) return '';
            if (p.reason === 'no_target_nodes' && p.guest_count > 0)
                return t('maintPreviewNoTargets');
            const proceed = ' ' + t('maintPreviewProceed');
            if (!p.headroom_sufficient)
                return t('maintPreviewNoHeadroom') + proceed;
            if (p.over_threshold && p.over_threshold.length)
                return t('maintPreviewOverThreshold') + p.over_threshold.join(', ') + proceed;
            return '';
        }

        // NS Oct 2026 - the dialog every way into a node's maintenance goes through: it runs the
        // 'maintenance' what-if for the node once when it opens and says what the evacuation
        // would do, next to the evacuation options. The server action is never held back by
        // the check: a refused or failed what-if falls back to the old capacity pre-check, and
        // only a blocked verdict asks for a tick first.
        // LW Dec 2026 - incus: a member of an Incus cluster (#542, phase 3a). Incus evacuates it itself (the member
        // state API), so there is no what-if to run: the capacity preview of the member, the evacuation mode
        // (IncusEvacOptions) and what Incus does with a guest that has backups
        function MaintenanceDialog({ clusterId, node, options, onOptions, onCancel, onConfirm, incus = false }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const { isCorporate } = useLayout();
            const [check, setCheck] = useState({ state: 'loading' });
            const [ack, setAck] = useState(false);
            const MAX_NAMED = 8;
            useEffect(() => {
                let gone = false;
                const base = `${API_URL}/clusters/${encodeURIComponent(clusterId)}`;
                (async () => {
                    if (!incus) {
                        try {
                            const r = await fetch(`${base}/whatif`, {
                                method: 'POST', credentials: 'include',
                                headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
                                body: JSON.stringify({ type: 'maintenance', nodes: [node] }),
                            });
                            const d = r.ok ? await r.json() : null;
                            if (d && d.verdict && d.verdict.level) { if (!gone) setCheck({ state: 'ok', report: d }); return; }
                        } catch (_) { /* the old pre-check below */ }
                    }
                    let text = '';
                    try {
                        const pv = await fetch(`${base}/nodes/${encodeURIComponent(node)}/maintenance-preview?threshold=90`,
                            { credentials: 'include', headers: getAuthHeaders() });
                        if (pv.ok) text = maintPreviewText(t, await pv.json());
                        // an Incus preview that did not come is said, it is no "nothing to add"
                        else if (incus) text = t('incusMaintPreviewFailed');
                    } catch (_) {
                        if (incus) text = t('incusMaintPreviewFailed');
                    }
                    if (!gone) setCheck({ state: 'fallback', text });
                })();
                return () => { gone = true; };
            }, [clusterId, node]);

            const report = check.state === 'ok' ? check.report : null;
            const blocked = report?.verdict?.level === 'blocked';
            const rows = report?.guests || [];
            const fill = (s, vars) => String(s).replace(/\{(\w+)\}/g, (m, k) => (vars[k] != null ? vars[k] : m));
            const named = (list) => {
                const names = list.slice(0, MAX_NAMED).map(g => `${g.name || g.vmid} (${g.vmid})`);
                return names.join(', ') + (list.length > MAX_NAMED ? ', ' + fill(t('maintDlgMore'), { n: list.length - MAX_NAMED }) : '');
            };
            const crit = rows.filter(g => g.critical);
            const unproven = rows.filter(g => g.restore && (g.restore.state === 'not_proven' || g.restore.state === 'failing'));
            const down = rows.filter(g => g.outcome === 'down');
            const moving = (report?.summary?.moved || 0) + (report?.summary?.restarted || 0);
            const tenants = (report?.risk?.tenants?.items || []).filter(x => x.affected > 0);
            const hot = (report?.nodes || []).filter(n => n.over_cpu || n.over_mem || n.overcommitted).map(n => n.node);

            const overlay = isCorporate
                ? 'fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/60'
                : 'fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/60';
            const panel = isCorporate
                ? 'w-full max-w-md max-h-[90vh] overflow-y-auto bg-proxmox-card border border-proxmox-border p-5'
                : 'w-full max-w-md max-h-[90vh] overflow-y-auto bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl p-6';
            const cancelCls = isCorporate
                ? 'px-3 py-1.5 text-[13px] border border-proxmox-border hover:text-white'
                : 'flex-1 px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-300 font-medium hover:bg-proxmox-hover transition-colors';
            const enableCls = isCorporate
                ? 'px-3 py-1.5 text-[13px] text-white disabled:opacity-50'
                : 'flex-1 px-4 py-2.5 bg-yellow-500 hover:bg-yellow-600 rounded-lg text-black font-medium transition-colors disabled:opacity-50';
            const enableStyle = isCorporate ? { background: '#efc006', border: '1px solid #d4a905' } : undefined;
            const line = 'text-xs text-gray-300';

            return (
                <div className={overlay} onClick={onCancel}>
                    <div className={panel} data-testid="maint-dialog" onClick={e => e.stopPropagation()}>
                        <div className="flex items-center gap-3 mb-3">
                            <div className="p-2 bg-yellow-500/10 rounded-lg"><Icons.Wrench /></div>
                            <div>
                                <h3 className="text-base font-semibold text-white">{t('enterMaintenance') || 'Enter Maintenance Mode'}</h3>
                                <p className="text-sm text-gray-400">{node}</p>
                            </div>
                        </div>

                        <p className="text-xs text-gray-400 mb-3">{t(incus ? 'incusMaintDesc' : 'maintenanceDesc')}</p>

                        <div className="space-y-2 mb-4" data-testid="maint-check" data-state={check.state}>
                            {check.state === 'loading' && <p className="text-xs text-gray-500">{t('maintDlgChecking')}</p>}
                            {check.state === 'fallback' && incus && (
                                <p className={`text-xs ${check.text ? 'text-yellow-400' : 'text-gray-400'}`} data-incus-maint-preview="">{check.text || t('maintDlgFallbackNone')}</p>
                            )}
                            {check.state === 'fallback' && !incus && (
                                <div data-testid="maint-fallback" className="text-xs text-gray-300 space-y-1">
                                    <p className="text-gray-500">{t('maintDlgFallback')}</p>
                                    <p className={check.text ? 'text-yellow-400' : 'text-gray-400'}>{check.text || t('maintDlgFallbackNone')}</p>
                                </div>
                            )}
                            {report && (<>
                                <WhatIfVerdictLine verdict={report.verdict} />
                                <p className={line} data-testid="maint-moves">{fill(t(countKey(t, 'maintDlgMoves', moving)), { n: moving })}</p>
                                {down.length > 0 && <p className="text-xs text-red-400" data-testid="maint-down">{fill(t(countKey(t, 'maintDlgStay', down.length)), { n: down.length })}: {named(down)}</p>}
                                {crit.length > 0 && (
                                    <p className={line} data-testid="maint-critical">
                                        <span className="text-white">{t('maintDlgCritical')}:</span> {named(crit)}
                                    </p>
                                )}
                                {unproven.length > 0 && (
                                    <p className={line} data-testid="maint-unproven">
                                        <span className="text-white">{fill(t(countKey(t, 'maintDlgUnproven', unproven.length)), { n: unproven.length })}:</span> {named(unproven)}
                                    </p>
                                )}
                                {tenants.length > 0 && (
                                    <p className={line} data-testid="maint-tenants">
                                        <span className="text-white">{t('maintDlgTenants')}:</span> {tenants.map(x => x.name).join(', ')}
                                        {' '}<span data-whatif-basis="assumed" className="px-1.5 py-0.5 rounded text-[10px] whitespace-nowrap bg-yellow-500/10 text-yellow-400">{t('whatifAssumed')}</span>
                                    </p>
                                )}
                                {hot.length > 0 && <p className="text-xs text-yellow-400" data-testid="maint-over">{fill(t('maintDlgOver'), { nodes: hot.join(', ') })}</p>}
                                {options.relax_anti_affinity && <p className="text-xs text-gray-500">{t('maintDlgRelaxNote')}</p>}
                            </>)}
                        </div>

                        <div className="mb-4">
                            {incus ? <IncusEvacOptions value={options} onChange={onOptions} />
                                : <MaintenanceEvacOptions clusterId={clusterId} node={node} value={options} onChange={onOptions} />}
                        </div>

                        {blocked && (
                            <label className="flex items-start gap-2 cursor-pointer mb-4 text-sm text-red-300">
                                <input type="checkbox" data-testid="maint-ack" checked={ack} onChange={e => setAck(e.target.checked)}
                                    className="mt-0.5 w-4 h-4 flex-shrink-0 rounded border-proxmox-border bg-proxmox-dark" />
                                <span>{t('maintDlgAck')}</span>
                            </label>
                        )}
                        <div className={isCorporate ? 'flex justify-end gap-2' : 'flex gap-3'}>
                            <button type="button" data-testid="maint-cancel" onClick={onCancel} className={cancelCls}
                                style={isCorporate ? { color: '#adbbc4' } : undefined}>{t('cancel')}</button>
                            <button type="button" data-testid="maint-enable" disabled={blocked && !ack} onClick={onConfirm}
                                className={enableCls} style={enableStyle}>{t('maintDlgEnable')}</button>
                        </div>
                    </div>
                </div>
            );
        }

        // LW Oct 2026 (#763, #954) - the two evacuation options and what ticking each would change,
        // read from the plan. The rolling update dialog, its schedule and the maintenance dialog
        // of a node use them; the plan is read once each time the dialog opens
        function useEvacPlan(url, open) {
            const { getAuthHeaders } = useAuth();
            const [plan, setPlan] = useState(null);
            useEffect(() => {
                if (!open) return undefined;
                let gone = false;
                setPlan(null);
                (async () => {
                    try {
                        const r = await fetch(url, { credentials: 'include', headers: getAuthHeaders() });
                        const d = r.ok ? await r.json() : null;
                        if (!gone) setPlan(d || { error: true });
                    } catch (_) {
                        if (!gone) setPlan({ error: true });
                    }
                })();
                return () => { gone = true; };
            }, [open, url]);
            return plan;
        }

        // kind: 'rolling' and 'schedule' say it for the update, 'maint' for one node's maintenance
        function EvacOptions({ kind, plan, skip, migrateTemplates, setMigrateTemplates, relaxAntiAffinity, setRelaxAntiAffinity }) {
            const { t } = useTranslation();
            const maint = kind === 'maint';
            if (plan?.supported === false) return null;

            const templateWhy = (tp) => {
                const text = {
                    storage_list: t('rollEvacWhyStorageList'), config: t('rollEvacWhyConfig'),
                    local_image: t('rollEvacWhyLocalImage'), storage_missing: t('rollEvacWhyStorageMissing'),
                    storage_split: t('rollEvacWhyStorageSplit'),
                }[tp.code];
                if (!text) return tp.reason;
                const args = tp.args || {};
                return text.replace('{drive}', () => args.drive || '').replace('{storage}', () => args.storage || '')
                    .replace('{storages}', () => args.storages || '');
            };

            const planTemplates = () => {
                if (!plan) return <span className="text-gray-500">{t('rollEvacPlanLoading')}</span>;
                if (plan.error) return <span className="text-gray-500">{t('rollEvacPlanError')}</span>;
                const all = plan.templates || [];
                if (!all.length) return <span className="text-gray-500">{maint ? t('maintEvacNoTemplates') : t('rollEvacNoTemplates')}</span>;
                if (!migrateTemplates) {
                    return <span className="text-yellow-400">{(maint ? t('maintEvacTemplatesStay') : t('rollEvacTemplatesStay')).replace('{n}', () => all.length)}</span>;
                }
                return (
                    <>
                        {all.slice(0, 8).map(tp => (
                            <div key={tp.vmid} data-template={tp.vmid} data-moves={tp.reason ? 'no' : 'yes'}
                                className={tp.reason ? 'text-yellow-400' : 'text-gray-400'}>
                                {tp.name} ({tp.vmid}, {tp.node}): {tp.reason ? templateWhy(tp)
                                    : t('rollEvacTemplateMoves').replace('{nodes}', () => (tp.targets || []).join(', '))}
                            </div>
                        ))}
                        {all.length > 8 && <div className="text-gray-500">{t('rollEvacMore').replace('{n}', () => all.length - 8)}</div>}
                    </>
                );
            };

            const planRules = () => {
                if (!plan) return <span className="text-gray-500">{t('rollEvacPlanLoading')}</span>;
                if (plan.error) return <span className="text-gray-500">{t('rollEvacPlanError')}</span>;
                const rules = plan.negative_rules;
                const own = plan.own_rules || [];
                const stillOff = plan.still_off || [];
                // off already for somebody else: kept off for this one too when it is ticked
                const held = plan.held || [];
                const byMaint = held.filter(h => (h.nodes || []).length);
                const maintNodes = [...new Set(byMaint.flatMap(h => h.nodes))];
                const byRolling = held.filter(h => h.rolling);
                return (
                    <>
                        {rules == null ? <div className="text-yellow-400">{t('rollEvacRulesUnreadable')}</div>
                            : !rules.length ? <div className="text-gray-500">{maint ? t('maintEvacNoRules') : t('rollEvacNoRules')}</div>
                            : <>
                                <div className="text-gray-400">{!relaxAntiAffinity ? t('rollEvacRulesOn')
                                    : maint ? t('maintEvacRulesOff') : t('rollEvacRulesOff')}</div>
                                {rules.slice(0, 8).map(r => (
                                    <div key={r.rule} data-rule={r.rule} className="text-gray-400">
                                        <span className="font-mono">{r.rule}</span>: {(r.resources || []).join(', ')}
                                        {r.blocks && <span className={relaxAntiAffinity ? 'text-gray-500' : 'text-yellow-400'}> - {t('rollEvacRuleBlocks')}</span>}
                                    </div>
                                ))}
                                {rules.length > 8 && <div className="text-gray-500">{t('rollEvacMore').replace('{n}', () => rules.length - 8)}</div>}
                            </>}
                        {byMaint.length > 0 && (
                            <div className="text-gray-400" data-held="maintenance">
                                {t('evacHeldMaintenance').replace('{nodes}', () => maintNodes.join(', '))
                                    .replace('{rules}', () => byMaint.map(h => h.rule).join(', '))}
                            </div>
                        )}
                        {byRolling.length > 0 && (
                            <div className="text-gray-400" data-held="rolling">
                                {t('evacHeldRolling').replace('{rules}', () => byRolling.map(h => h.rule).join(', '))}
                            </div>
                        )}
                        {own.length > 0 && (
                            <div className="text-gray-400" data-own-rules={own.length}>
                                {(maint || !relaxAntiAffinity ? t('rollEvacOwnEnforced')
                                    : plan.balancer_separates ? t('rollEvacOwnHeld') : t('rollEvacOwnHeldNoBalancer'))
                                    .replace('{n}', () => own.length)}
                            </div>
                        )}
                        {stillOff.length > 0 && (
                            <div className="text-yellow-400">{t('rollEvacStillOff').replace('{rules}', () => stillOff.join(', '))}</div>
                        )}
                    </>
                );
            };

            return (
                <div className="space-y-2" data-testid={`${kind}-evac-options`}>
                    {kind === 'schedule' && <p className="text-xs text-gray-500">{t('schedEvacPlanNow')}</p>}
                    <label className="flex items-start gap-2 cursor-pointer">
                        <input
                            type="checkbox"
                            data-testid={`${kind}-move-templates`}
                            checked={migrateTemplates && !skip}
                            disabled={skip}
                            onChange={(e) => setMigrateTemplates(e.target.checked)}
                            className="mt-0.5 w-4 h-4 flex-shrink-0 rounded border-proxmox-border bg-proxmox-dark text-proxmox-orange focus:ring-proxmox-orange"
                        />
                        <div>
                            <span className="text-white text-sm">{t('rollEvacTemplates')}</span>
                            <p className="text-xs text-gray-500">{maint ? t('maintEvacTemplatesHint') : t('rollEvacTemplatesHint')}</p>
                        </div>
                    </label>
                    {!skip && (
                        <div className="ml-6 text-xs space-y-0.5" data-testid={`${kind}-plan-templates`}>
                            {planTemplates()}
                        </div>
                    )}
                    <label className="flex items-start gap-2 cursor-pointer">
                        <input
                            type="checkbox"
                            data-testid={`${kind}-relax-affinity`}
                            checked={relaxAntiAffinity && !skip}
                            disabled={skip}
                            onChange={(e) => setRelaxAntiAffinity(e.target.checked)}
                            className="mt-0.5 w-4 h-4 flex-shrink-0 rounded border-proxmox-border bg-proxmox-dark text-proxmox-orange focus:ring-proxmox-orange"
                        />
                        <div>
                            <span className="text-white text-sm">{maint ? t('maintEvacRelax') : t('rollEvacRelax')}</span>
                            <p className="text-xs text-gray-500">{maint ? t('maintEvacRelaxHint') : t('rollEvacRelaxHint')}</p>
                        </div>
                    </label>
                    {!skip && (
                        <div className="ml-6 text-xs space-y-0.5" data-testid={`${kind}-plan-rules`}>
                            {planRules()}
                        </div>
                    )}
                </div>
            );
        }

        // LW Dec 2026 - how Incus empties a member (#542, phase 3a): the mode of cluster.evacuate for all its guests
        // or, left empty, what each guest says itself (auto unless set), or no evacuation at all. A guest with a
        // backup is moved away but not back: Incus refuses to move a guest that has backups, the restore too
        const INCUS_EVAC_MODES = [['', 'incusEvacOwn'], ['auto', 'incusEvacAuto'], ['live-migrate', 'incusEvacLive'],
            ['migrate', 'incusEvacMigrate'], ['stop', 'incusEvacStop'], ['stateful-stop', 'incusEvacStatefulStop'],
            ['force-stop', 'incusEvacForceStop']];
        function IncusEvacOptions({ value, onChange }) {
            const { t } = useTranslation();
            const v = value || {};
            const skip = v.skip_evacuation === true;
            return (
                <div className="space-y-2 text-sm" data-incus-evac="">
                    <label className="block text-xs text-gray-400">{t('incusEvacMode')}</label>
                    <select value={v.mode || ''} disabled={skip} onChange={e => onChange({ ...v, mode: e.target.value })} data-incus-evac-mode=""
                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50">
                        {INCUS_EVAC_MODES.map(([m, k]) => <option key={m || 'own'} value={m}>{t(k)}</option>)}
                    </select>
                    <label className="flex items-start gap-2 cursor-pointer text-xs text-gray-300">
                        <input type="checkbox" checked={skip} onChange={e => onChange({ ...v, skip_evacuation: e.target.checked })} data-incus-evac-skip=""
                            className="mt-0.5 w-4 h-4 flex-shrink-0 rounded border-proxmox-border bg-proxmox-dark" />
                        <span>{t('incusEvacSkip')}</span>
                    </label>
                    {skip && <p className="text-xs text-red-400" data-incus-evac-skip-warn="">{t('incusEvacSkipWarn')}</p>}
                    {!skip && <p className="text-xs text-yellow-400" data-incus-evac-backups="">{t('incusMaintBackups')}</p>}
                </div>
            );
        }

        // LW Dec 2026 - out of maintenance on an Incus member (#542, phase 3a): Incus restores it, the guests it
        // moved away come back and the ones it stopped start again; skip leaves them where they are now
        function IncusRestoreDialog({ node, onCancel, onConfirm }) {
            const { t } = useTranslation();
            const { isCorporate } = useLayout();
            const [skip, setSkip] = useState(false);
            return (
                <div className={isCorporate ? 'fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/60' : 'fixed inset-0 z-[100] flex items-center justify-center p-4 bg-black/60'}
                    onClick={onCancel}>
                    <div className={isCorporate ? 'w-full max-w-md bg-proxmox-card border border-proxmox-border p-5' : 'w-full max-w-md bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl p-6'}
                        data-incus-restore={node} onClick={e => e.stopPropagation()}>
                        <div className="flex items-center gap-3 mb-3">
                            <div className="p-2 bg-green-500/10 rounded-lg"><Icons.Wrench /></div>
                            <div>
                                <h3 className="text-base font-semibold text-white">{t('exitMaintenance')}</h3>
                                <p className="text-sm text-gray-400">{node}</p>
                            </div>
                        </div>
                        <p className="text-xs text-gray-400 mb-3">{t('incusRestoreDesc')}</p>
                        <label className="flex items-start gap-2 cursor-pointer mb-4 text-sm text-gray-300">
                            <input type="checkbox" checked={skip} onChange={e => setSkip(e.target.checked)} data-incus-restore-skip=""
                                className="mt-0.5 w-4 h-4 flex-shrink-0 rounded border-proxmox-border bg-proxmox-dark" />
                            <span>{t('incusRestoreSkip')}<span className="block text-xs text-gray-500">{t('incusRestoreSkipHint')}</span></span>
                        </label>
                        <div className={isCorporate ? 'flex justify-end gap-2' : 'flex gap-3'}>
                            <button type="button" onClick={onCancel} className={isCorporate ? 'px-3 py-1.5 text-[13px] border border-proxmox-border hover:text-white'
                                : 'flex-1 px-4 py-2.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-300 font-medium hover:bg-proxmox-hover transition-colors'}>{t('cancel')}</button>
                            <button type="button" onClick={() => onConfirm(skip ? 'skip' : '')} data-incus-restore-go=""
                                className={isCorporate ? 'px-3 py-1.5 text-[13px] text-white bg-green-600 hover:bg-green-700'
                                    : 'flex-1 px-4 py-2.5 bg-green-600 hover:bg-green-700 rounded-lg text-white font-medium transition-colors'}>{t('exitMaintenance')}</button>
                        </div>
                    </div>
                </div>
            );
        }

        // the maintenance dialog of a node: the plan of this node only, from the route the
        // maintenance itself needs the permission of
        function MaintenanceEvacOptions({ clusterId, node, value, onChange }) {
            const plan = useEvacPlan(`${API_URL}/clusters/${clusterId}/nodes/${encodeURIComponent(node)}/maintenance-plan`, true);
            return (
                <EvacOptions kind="maint" plan={plan} skip={false}
                    migrateTemplates={!!value.migrate_templates}
                    setMigrateTemplates={(on) => onChange({ ...value, migrate_templates: on })}
                    relaxAntiAffinity={!!value.relax_anti_affinity}
                    setRelaxAntiAffinity={(on) => onChange({ ...value, relax_anti_affinity: on })} />
            );
        }

        // update Manager Section Component (for Settings tab)
        // LW Dec 2026 - kind 'incus': the members of an Incus cluster (#542, phase 3a), updated over SSH with apt.
        // Incus evacuates each member itself and moves the disks along, so the local-disk and Ceph options are
        // not offered; the run proves a reboot by the member's new boot ID
        function UpdateManagerSection({ clusterId, clusterName, addToast, kind = 'proxmox' }) {
            const { t } = useTranslation();
            const { getAuthHeaders, isAdmin, user, haReadOnly, haServing } = useAuth();
            // #644-class: gate the update-manager controls on the backend perms they
            // actually call (backup.schedule / node.update), not a blanket isAdmin.
            // Nothing here is a reading permission, so a standby (#625) shows none of them.
            const hasPerm = (p) => (!haReadOnly || haReadPermission(p)) && (isAdmin || (Array.isArray(user?.permissions) && user.permissions.includes(p)));
            const { isCorporate } = useLayout();
            const [loading, setLoading] = useState(false);
            const [checking, setChecking] = useState(false);
            const [updateStatus, setUpdateStatus] = useState(null);
            const [rollingUpdate, setRollingUpdate] = useState(null);
            // LW Oct 2026 - the last runs of the cluster, read when the list is opened
            const [rollHistory, setRollHistory] = useState(null);
            const [showRollHistory, setShowRollHistory] = useState(false);
            const [includeReboot, setIncludeReboot] = useState(true);
            const [skipUpToDate, setSkipUpToDate] = useState(true);  // NS: Skip nodes without updates
            // MK Sep 2026 (#716) - which alert channels hear about this run,
            // so the on-call monitoring can be muted for its real duration. Opt-in: nothing
            // ticked, nothing sent.
            const [notifyChannels, setNotifyChannels] = useState([]);
            const [alertChannels, setAlertChannels] = useState([]);
            useEffect(() => {
                let gone = false;
                (async () => {
                    try {
                        const r = await fetch('/api/alert-channels', {
                            credentials: 'include', headers: getAuthHeaders() });
                        if (r && r.ok && !gone) {
                            const d = await r.json();
                            setAlertChannels(Array.isArray(d) ? d : (d.channels || []));
                        }
                    } catch (_) { /* no channels configured is the normal case */ }
                })();
                return () => { gone = true; };
            }, []);
            const [skipEvacuation, setSkipEvacuation] = useState(false);  // NS: Issue #22 - skip VM evacuation (NOT RECOMMENDED)
            const [evacuationTimeout, setEvacuationTimeout] = useState(1800);  // NS: 30 min default
            const [rebootTimeout, setRebootTimeout] = useState(600);  // NS Apr 2026 (#328): 10 min default, extend for Ceph/slow-boot nodes
            const [allowLocalDisks, setAllowLocalDisks] = useState(false);  // #330
            const incus = kind === 'incus';
            // LW Dec 2026 - the packages of the members are for an account that may read them (node.view): an Incus
            // section shows neither a check's answer nor a copy of one without it, and so starts none (#542)
            const mayReadUpdates = !incus || hasPerm('node.view');
            const [cephHealthGate, setCephHealthGate] = useState('off');  // NS #403 part 2 — 'off' | 'degraded' | 'strict'
            const [migrateTemplates, setMigrateTemplates] = useState(false);  // #763
            const [relaxAntiAffinity, setRelaxAntiAffinity] = useState(false);  // #954
            const [waitForReboot, setWaitForReboot] = useState(true);  // NS: GitHub #40 - wait for node online before next
            const [pauseOnEvacError, setPauseOnEvacError] = useState(true);  // NS: GitHub #40 - pause if VMs fail to migrate
            const [showAdvancedOptions, setShowAdvancedOptions] = useState(false);  // NS: Toggle for timeouts
            const [showConfirm, setShowConfirm] = useState(false);
            const [expanded, setExpanded] = useState(false);
            const [selectedNode, setSelectedNode] = useState(null);
            const [updatingNode, setUpdatingNode] = useState(null);
            const [showNodeUpdateConfirm, setShowNodeUpdateConfirm] = useState(null);
            const [nodeReboot, setNodeReboot] = useState(true);
            // NS Apr 2026: PBS update state
            const [showPbsUpdateConfirm, setShowPbsUpdateConfirm] = useState(null);
            const [pbsUpdateReboot, setPbsUpdateReboot] = useState(false);
            const [pbsUpdateStatus, setPbsUpdateStatus] = useState({});  // {pbs_id: {status, phase, output_lines, ...}}
            // LW Dec 2026 (#1444) - the backup servers the server's stored check has for this cluster
            // (/updates-overview, it asks no host). This browser's copy of a check keeps the nodes only,
            // so a PBS opened from the pending updates overview was not listed here until a check ran in
            // this session; Corporate Redesigned lists the overview's rows the same way
            const [storedPbs, setStoredPbs] = useState(null);
            const [pbsPkgs, setPbsPkgs] = useState({});  // {pbs_id: {busy} | {list} | {error}}
            
            // NS: Auto-Update Scheduling
            const [showScheduleModal, setShowScheduleModal] = useState(false);
            const [updateSchedule, setUpdateSchedule] = useState(null);
            const [scheduleEnabled, setScheduleEnabled] = useState(false);
            const [scheduleType, setScheduleType] = useState('recurring');  // 'once' or 'recurring'
            const [scheduleDay, setScheduleDay] = useState('sunday');
            const [scheduleTime, setScheduleTime] = useState('03:00');
            const [scheduleReboot, setScheduleReboot] = useState(true);
            const [scheduleSkipEvacuation, setScheduleSkipEvacuation] = useState(false);
            const [scheduleEvacTimeout, setScheduleEvacTimeout] = useState(1800);
            const [scheduleRebootTimeout, setScheduleRebootTimeout] = useState(600);  // MK #630
            const [scheduleWaitForReboot, setScheduleWaitForReboot] = useState(true);
            const [scheduleMigrateTemplates, setScheduleMigrateTemplates] = useState(false);  // #763
            const [scheduleRelaxAntiAffinity, setScheduleRelaxAntiAffinity] = useState(false);  // #954
            const [scheduleShowAdvanced, setScheduleShowAdvanced] = useState(false);
            const [scheduleSaving, setScheduleSaving] = useState(false);

            // check if node has kernel updates
            const nodeHasKernelUpdates = (nodeData) => {
                return (nodeData?.updates || []).some(pkg => 
                    pkg.Package?.includes('linux-image') || 
                    pkg.Package?.includes('pve-kernel') ||
                    pkg.Package?.includes('proxmox-kernel')
                );
            };

            // check if node has security updates
            const nodeHasSecurityUpdates = (nodeData) => {
                return (nodeData?.updates || []).some(pkg => 
                    pkg.Origin?.includes('security') ||
                    pkg.Section?.includes('security')
                );
            };

            // the Type column of a package row (the table and the copied text)
            const pkgKind = (pkg) => {
                if (pkg.Package?.includes('linux-image') || pkg.Package?.includes('kernel')) return 'Kernel';
                if (pkg.Origin?.includes('security') || pkg.Section?.includes('security')) return 'Security';
                return 'Update';
            };

            // LW Oct 2026 (#1192) - the update list as plain text for a change ticket. Every
            // host of the last check, expanded or not, with the columns of the tables below;
            // the versions in full where the table cuts them at 15 characters
            const updateListText = () => {
                const st = updateStatus || {};
                const sum = st.summary || {};
                const stamp = (d) => fmtDate(d, { timeZoneName: 'short' });
                // aligned columns, so it reads the same in a ticket, a mail or a terminal
                const table = (rows) => {
                    rows = rows.map(r => r.map(String));
                    const width = rows[0].map((_, i) => Math.max(...rows.map(r => r[i].length)));
                    return rows.map(r => '  ' + r.map((c, i) => i < r.length - 1 ? c.padEnd(width[i]) : c).join('  '));
                };
                const head = (name, d, flags = []) => !d.success
                    ? `${name} - ${t('checkFailed')}${d.error ? ': ' + d.error : ''}`
                    : `${name} - ${d.count || 0} ${t('updates')}${flags.length ? ' - ' + flags.join(', ') : ''}`;
                const nodes = Object.entries(st.nodes || {});
                const pbs = Object.entries(st.pbs || {});
                const total = sum.total_updates || 0;

                const out = [t('updCopyHeading').replace('{cluster}', () => clusterName || clusterId)];
                try {
                    const cached = JSON.parse(localStorage.getItem(`updateCheck_${clusterId}`) || 'null');
                    if (cached?.time) out.push(`${t('lastChecked')}: ${stamp(cached.time)}`);
                } catch (e) {}
                out.push(t('updCopyCopiedAt').replace('{time}', stamp(new Date())));
                out.push(total > 0 || sum.nodes_failed > 0 ? `${total} ${t('updatesAvailable')}` : t('noUpdatesAvailable'));
                const failed = [...nodes, ...pbs].filter(([, d]) => !d.success).length;
                if (failed) out.push(t('updCopyFailedHosts').replace('{n}', failed));
                // the browser's copy of the last check keeps the nodes, not the backup servers
                if (!st.pbs && sum.total_pbs > 0) out.push(t('updCopyPbsMissing').replace('{n}', sum.total_pbs));

                nodes.forEach(([name, d]) => {
                    out.push('', head(name, d, [nodeHasKernelUpdates(d) && 'Kernel', nodeHasSecurityUpdates(d) && 'Security'].filter(Boolean)));
                    if (d.success && (d.updates || []).length) {
                        out.push(...table([[t('package'), t('currentVersion'), t('newVersion'), t('type')],
                            ...d.updates.map(p => [p.Package || 'unknown', p.OldVersion || '-', p.Version || '-', pkgKind(p)])]));
                    }
                });
                if (pbs.length) out.push('', 'Proxmox Backup Server');
                pbs.forEach(([name, d]) => {
                    out.push('', head(name, d));
                    if (d.success && (d.updates || []).length) {
                        out.push(...table([[t('package'), 'Version'],
                            ...d.updates.map(p => [p.Package || p.package || '-', p.Version || p.version || '-'])]));
                    }
                });
                return out.join('\n') + '\n';
            };

            const copyUpdateList = async () => {
                const text = updateListText();
                let ok = false;
                try {
                    if (navigator.clipboard?.writeText) {
                        await navigator.clipboard.writeText(text);
                        ok = true;
                    }
                } catch (e) { /* refused, try the textarea */ }
                if (!ok) {
                    // plain http has no navigator.clipboard
                    const ta = document.createElement('textarea');
                    ta.value = text;
                    ta.setAttribute('readonly', '');
                    ta.style.position = 'fixed';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.select();
                    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
                    document.body.removeChild(ta);
                }
                addToast(ok ? t('updCopyDone') : t('updCopyFailed'), ok ? 'success' : 'error');
            };

            // update single node
            const updateSingleNode = async (nodeName, withReboot) => {
                setShowNodeUpdateConfirm(null);
                setUpdatingNode(nodeName);
                try {
                    // First try normal update (requires maintenance mode)
                    let response = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${nodeName}/update`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ reboot: withReboot })
                    });
                    let data = await response.json();
                    
                    // If node not in maintenance mode, ask user if they want to force
                    // LW Nov 2026 - the route names the refusal by code now (the German sentence of older servers still counts)
                    if (!response.ok && (data.code === 'NOT_IN_MAINTENANCE' || data.error?.includes('Wartungsmodus'))) {
                        const forceUpdate = confirm(
                            `${t('nodeNotInMaintenance') || 'Node is not in maintenance mode.'}\n\n` +
                            `${t('forceUpdateWarning') || 'Running VMs on this node may be affected if a reboot is performed.'}\n\n` +
                            `${t('continueAnyway') || 'Continue anyway?'}`
                        );
                        
                        if (forceUpdate) {
                            response = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${nodeName}/update`, {
                                method: 'POST',
                                credentials: 'include',
                                headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                                body: JSON.stringify({ reboot: withReboot, force: true })
                            });
                            data = await response.json();
                        } else {
                            setUpdatingNode(null);
                            return;
                        }
                    }
                    
                    if (data.success || response.ok) {
                        addToast(`${t('updateStarted') || 'Update started'}: ${nodeName}`, 'success');
                        
                        // Poll for update completion and refresh list
                        const pollUpdateStatus = setInterval(async () => {
                            try {
                                const statusRes = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${nodeName}/update`, {
                                    credentials: 'include',
                                    headers: getAuthHeaders()
                                });
                                if (statusRes.ok) {
                                    const statusData = await statusRes.json();
                                    if (statusData.status === 'completed' || statusData.status === 'failed') {
                                        clearInterval(pollUpdateStatus);
                                        setUpdatingNode(null);
                                        if (statusData.status === 'completed') {
                                            addToast(`${t('updateCompleted') || 'Update completed'}: ${nodeName}`, 'success');
                                            // Clear cache and re-check updates
                                            localStorage.removeItem(`updateCheck_${clusterId}`);
                                            setTimeout(() => checkUpdates(), 2000);
                                        } else if (incus) {
                                            // LW Dec 2026 - an Incus member's apt or reboot failure comes after the start, in the task
                                            addToast(`${t('updateFailed')}: ${nodeName}${statusData.error ? ` - ${statusData.error}` : ''}`, 'error');
                                        }
                                    }
                                }
                            } catch (e) {
                                // Ignore polling errors
                            }
                        }, 5000);
                        
                        // Stop polling after 15 minutes max
                        setTimeout(() => {
                            clearInterval(pollUpdateStatus);
                            setUpdatingNode(null);
                        }, 15 * 60 * 1000);
                    } else {
                        addToast(data.error || 'Error starting update', 'error');
                        setUpdatingNode(null);
                    }
                } catch (error) {
                    addToast(t('connectionError'), 'error');
                    setUpdatingNode(null);
                }
            };

            // Check for updates with progress
            const [checkProgress, setCheckProgress] = useState(null);
            
            // NS 2026-04-24: pass `force` to bypass the 24h server cache.
            // Auto-fired checks (stale cache, post-rolling-update) run non-forced and
            // reuse the cached payload when fresh; only the Refresh button forces a poll.
            const checkUpdates = async (force = false) => {
                setChecking(true);
                setCheckProgress({ status: 'checking', message: t('checkingNodes') || 'Checking nodes for updates...' });

                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/updates/check`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: {...getAuthHeaders(), 'Content-Type': 'application/json'},
                        body: JSON.stringify({ force: !!force }),
                        // NS Jul 2026 (offline): cap the soft-spin. This is same-origin
                        // but the backend SSHes each node to run apt-update, which can
                        // hang on an offline node/repo; without a client timeout the
                        // "Checking..." spinner never resolves. 45s tolerates a legit
                        // multi-node check but eventually gives up.
                        signal: AbortSignal.timeout(45000),
                    });
                    
                    const json = await res.json();
                    
                    if (json.success && !mayReadUpdates) {
                        // what the check route gave to node.update is not shown here (see mayReadUpdates)
                    } else if (json.success) {
                        setUpdateStatus(json);
                        localStorage.setItem(`updateCheck_${clusterId}`, JSON.stringify({
                            time: new Date().toISOString(),
                            user: user?.username || '',   // LW Nov 2026 - whose check, the redesign copies only its own
                            summary: json.summary,
                            nodes: json.nodes
                        }));
                        if (json.summary?.total_updates > 0) {
                            const failMsg = json.summary?.nodes_failed ? ` (${json.summary.nodes_failed} node(s) failed)` : '';
                            addToast(`${json.summary.total_updates} ${t('updatesAvailable')}${failMsg}`, 'info');
                        } else if (json.summary?.nodes_failed > 0) {
                            addToast(`${json.summary.nodes_failed} node(s) failed update check`, 'warning');
                        } else {
                            addToast(t('noUpdatesAvailable'), 'success');
                        }
                    } else {
                        addToast(json.code === 'HA_STANDBY' ? (haServing ? t('pgHaServingRefused') : t('pgHaStandbyRefused'))
                            : (json.error || 'Error checking updates'), 'error');
                    }
                } catch (err) {
                    console.error('Update check error:', err);
                    addToast('Connection error checking updates', 'error');
                }
                setChecking(false);
                setCheckProgress(null);
            };
            
            // NS: Load update schedule for this cluster
            const loadUpdateSchedule = async () => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/updates/schedule`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (res.ok) {
                        const data = await res.json();
                        setUpdateSchedule(data);
                        setScheduleEnabled(data.enabled || false);
                        setScheduleType(data.schedule_type || 'recurring');
                        setScheduleDay(data.day || 'sunday');
                        setScheduleTime(data.time || '03:00');
                        setScheduleReboot(data.include_reboot !== false);
                        setScheduleSkipEvacuation(data.skip_evacuation || false);
                        setScheduleEvacTimeout(data.evacuation_timeout || 1800);
                        setScheduleRebootTimeout(data.reboot_timeout || 600);  // MK #630
                        setScheduleWaitForReboot(data.wait_for_reboot !== false);
                        setScheduleMigrateTemplates(data.migrate_templates === true);  // #763
                        setScheduleRelaxAntiAffinity(data.relax_anti_affinity === true);  // #954
                    }
                } catch (e) {
                    console.error('Error loading update schedule:', e);
                }
            };
            
            // NS: Save update schedule
            const saveUpdateSchedule = async () => {
                setScheduleSaving(true);
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/updates/schedule`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            enabled: scheduleEnabled,
                            schedule_type: scheduleType,
                            day: scheduleDay,
                            time: scheduleTime,
                            include_reboot: scheduleReboot,
                            skip_evacuation: scheduleSkipEvacuation,
                            wait_for_reboot: scheduleWaitForReboot,
                            skip_up_to_date: true,
                            evacuation_timeout: scheduleEvacTimeout,
                            reboot_timeout: scheduleRebootTimeout,  // MK #630
                            migrate_templates: scheduleMigrateTemplates && !scheduleSkipEvacuation,  // #763
                            relax_anti_affinity: scheduleRelaxAntiAffinity && !scheduleSkipEvacuation,  // #954
                        })
                    });
                    if (res.ok) {
                        addToast(t('scheduleSaved') || 'Update schedule saved', 'success');
                        setShowScheduleModal(false);
                        loadUpdateSchedule();
                    } else {
                        const err = await res.json();
                        addToast(err.error || 'Error saving schedule', 'error');
                    }
                } catch (e) {
                    addToast('Error saving schedule', 'error');
                }
                setScheduleSaving(false);
            };
            
            // Load schedule on mount
            useEffect(() => {
                loadUpdateSchedule();
            }, [clusterId]);

            useEffect(() => {
                let gone = false;
                setStoredPbs(null);
                setPbsPkgs({});
                // LW Dec 2026 - the overview leaves Incus clusters out and an Incus cluster has no PBS rows: nothing to ask
                if (kind === 'incus') { setStoredPbs([]); return () => { gone = true; }; }
                (async () => {
                    try {
                        const r = await fetch(`${API_URL}/updates-overview`, { credentials: 'include', headers: getAuthHeaders() });
                        if (!r.ok) return;
                        const d = await r.json();
                        const rows = (Array.isArray(d?.hosts) ? d.hosts : [])
                            .filter(h => h && h.kind === 'pbs' && h.cluster_id === clusterId && h.pbs_id && h.name);
                        if (!gone) setStoredPbs(rows);
                    } catch (e) { /* no stored check: the next check lists them */ }
                })();
                return () => { gone = true; };
            }, [clusterId, kind]);

            // what the check of this session says of a PBS wins, a stored row carries no package list
            const pbsRows = {};
            Object.entries(updateStatus?.pbs || {}).forEach(([name, d]) => { pbsRows[name] = d; });
            (storedPbs || []).forEach(h => {
                if (pbsRows[h.name] || Object.values(pbsRows).some(d => d && d.pbs_id === h.pbs_id)) return;
                pbsRows[h.name] = { pbs_id: h.pbs_id, success: !!h.ok, count: h.ok ? h.count : -1, stored: true, storedAt: h.checked_at };
            });
            const pbsIdsKey = Object.values(pbsRows).map(p => p && p.pbs_id).filter(Boolean).join('|');

            // the packages of a stored row, read from that PBS when its row opens
            const openPbs = selectedNode && selectedNode.startsWith('pbs_') ? pbsRows[selectedNode.slice(4)] : null;
            const readPbsId = openPbs && openPbs.stored && openPbs.success && openPbs.count > 0 ? openPbs.pbs_id : '';
            useEffect(() => {
                if (!readPbsId || pbsPkgs[readPbsId]) return;
                setPbsPkgs(p => ({ ...p, [readPbsId]: { busy: true } }));
                (async () => {
                    let got;
                    try {
                        const r = await fetch(`${API_URL}/pbs/${encodeURIComponent(readPbsId)}/apt/updates`, { credentials: 'include', headers: getAuthHeaders() });
                        const d = await r.json().catch(() => ({}));
                        got = r.ok && Array.isArray(d.updates) ? { list: d.updates } : { error: d.error || `HTTP ${r.status}` };
                    } catch (e) {
                        got = { error: t('connectionError') };
                    }
                    setPbsPkgs(p => ({ ...p, [readPbsId]: got }));
                })();
            }, [readPbsId]);

            // LW Dec 2026 (#1444) - a row of the pending updates overview opens its host here
            useEffect(() => {
                const onFocus = (e) => {
                    const d = (e && e.detail) || {};
                    if (d.clusterId !== clusterId) return;
                    setExpanded(true);
                    if (d.kind === 'pbs' && d.name) setSelectedNode(`pbs_${d.name}`);
                    else if (d.kind === 'node' && d.name) setSelectedNode(d.name);
                };
                window.addEventListener('pegaprox-update-focus', onFocus);
                return () => window.removeEventListener('pegaprox-update-focus', onFocus);
            }, [clusterId]);

            // NS Apr 2026: poll PBS update status for any PBS visible in updateStatus
            // (LW Dec 2026: and in the stored check)
            useEffect(() => {
                const pbsIds = pbsIdsKey ? pbsIdsKey.split('|') : [];
                if (pbsIds.length === 0) return;
                let cancelled = false;
                const poll = async () => {
                    const next = {};
                    for (const pid of pbsIds) {
                        try {
                            const r = await fetch(`${API_URL}/pbs/${pid}/update`, {
                                credentials: 'include', headers: getAuthHeaders()
                            });
                            if (r?.ok) next[pid] = await r.json();
                        } catch (e) { /* ignore */ }
                    }
                    if (!cancelled) setPbsUpdateStatus(next);
                };
                poll();
                const iv = setInterval(poll, 5000);
                return () => { cancelled = true; clearInterval(iv); };
            }, [pbsIdsKey]);

            // Get rolling update status
            const getRollingStatus = async () => {
                try {
                    const r = await fetch(`${API_URL}/clusters/${clusterId}/updates/status`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    if (!r.ok) {
                        // #179: don't clear on transient errors (node rebooting, API temporarily down)
                        return;
                    }
                    const d = await r.json();
                    if (d.success && d.rolling_update) {
                        setRollingUpdate(d.rolling_update);
                    } else if (d.success) {
                        // only clear when API explicitly says no rolling update running
                        setRollingUpdate(null);
                    }
                } catch (e) {
                    // #179: network error during node reboot — keep existing state, don't hide log
                    console.warn('rolling status poll error:', e);
                }
            };

            // start rolling update
            const startRollingUpdate = async () => {
                setShowConfirm(false);
                try {
                    const response = await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                        body: JSON.stringify({ 
                            include_reboot: includeReboot,
                            skip_up_to_date: skipUpToDate,
                            skip_evacuation: skipEvacuation,  // NS: Issue #22 - skip VM evacuation (NOT RECOMMENDED)
                            wait_for_reboot: waitForReboot,  // NS: GitHub #40
                            pause_on_evacuation_error: pauseOnEvacError,  // NS: GitHub #40
                            evacuation_timeout: evacuationTimeout,
                            reboot_timeout: rebootTimeout,  // NS Apr 2026 (#328): per-cluster override for slow-boot nodes
                            allow_local_disks: allowLocalDisks && !incus,  // #330
                            ceph_health_gate: incus ? 'off' : cephHealthGate,  // NS #403 part 2 - hold on unsafe Ceph
                            notify_channels: notifyChannels,  // MK #716 - mute/un-mute the monitoring
                            migrate_templates: migrateTemplates && !skipEvacuation,  // #763
                            relax_anti_affinity: relaxAntiAffinity && !skipEvacuation,  // #954
                        })
                    });
                    const data = await response.json();
                    if (data.success) {
                        addToast(t('rollingUpdateInProgress'), 'info');
                        setExpanded(true); // Auto-expand to show progress
                        // Immediately fetch status to show progress UI
                        setTimeout(() => getRollingStatus(), 500);
                        setTimeout(() => getRollingStatus(), 1500);
                    } else {
                        addToast(data.error || 'Error starting rolling update', 'error');
                    }
                } catch (error) {
                    addToast(t('connectionError'), 'error');
                }
            };

            // LW Oct 2026 (#763, #954) - what moving the templates and letting negative affinity
            // rules give way would change, read once each time the dialog opens; the schedule
            // dialog reads it for the cluster as it is now (EvacOptions says so)
            const rollingPlanUrl = `${API_URL}/clusters/${clusterId}/updates/rolling/plan`;
            const rollingPlan = useEvacPlan(rollingPlanUrl, showConfirm);
            const schedulePlan = useEvacPlan(rollingPlanUrl, showScheduleModal);

            // Cancel rolling update
            const cancelRollingUpdate = async () => {
                try {
                    const response = await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling`, {
                        method: 'DELETE',
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    const data = await response.json();
                    if (data.success) {
                        addToast(t('cancelRollingUpdate') + ' ✓', 'info');
                        // LW Oct 2026 - the cancelled run stays on screen with what it could not undo
                        if (Array.isArray(data.not_undone) && data.not_undone.length > 0) {
                            addToast(t('rollRunNotUndoneToast'), 'warning');
                        }
                        getRollingStatus();
                    } else {
                        addToast(data.error || t('connectionError'), 'error');
                    }
                } catch (error) {
                    addToast(t('connectionError'), 'error');
                }
            };

            // LW Oct 2026 - one line per item a cancel could not undo
            const rollReportText = (item) => {
                // LW Dec 2026 - pending: the node leaves maintenance through its OCFS2 rejoin job, nothing to do by hand
                if (item.kind === 'maintenance' && item.pending && item.job) {
                    return t('rollRunUndoneMaintRejoin').replace('{node}', item.node || '-').replace('{job}', String(item.job));
                }
                if (item.kind === 'maintenance') return t('rollRunUndoneMaint').replace('{node}', item.node || '-');
                if (item.kind === 'ha_rules') return t('rollRunUndoneRules').replace('{rules}', (item.rules || []).join(', '));
                if (item.kind === 'guests_stay') return t('rollRunUndoneGuests').replace('{count}', item.count || 0).replace('{node}', item.node || '-');
                // LW Dec 2026 - an Incus member is restored: where its guests are now was not read (#542)
                if (item.kind === 'guests_unknown') return t('rollRunUndoneGuestsUnread').replace('{count}', item.count || 0).replace('{node}', item.node || '-');
                return t('rollRunUndoneError');
            };
            // why a run waits for its quorum, from the votes the server counted
            const rollQuorumText = (d) => {
                const node = d.node || rollingUpdate?.current_node || '-';
                if (d.reason === 'status_unreadable') return t('rollQuorumUnread').replace('{node}', node);
                if (d.reason === 'status_incomplete') return t('rollQuorumIncomplete').replace('{node}', node);
                if (d.reason === 'not_quorate') return t('rollQuorumNotQuorate').replace('{node}', node);
                return t('rollQuorumHeld').replace('{node}', node).replace('{after}', String(d.after ?? '-'))
                    .replace('{expected}', String(d.expected ?? '-')).replace('{needed}', String(d.needed ?? '-'));
            };

            const loadRollHistory = async () => {
                setRollHistory(null);
                try {
                    const r = await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling/history`, {
                        credentials: 'include',
                        headers: getAuthHeaders()
                    });
                    const d = r.ok ? await r.json() : null;
                    setRollHistory(d && Array.isArray(d.runs) ? d.runs : 'error');
                } catch (e) {
                    setRollHistory('error');
                }
            };
            const rollStatusLabel = { completed: 'rollRunStatusCompleted', failed: 'rollRunStatusFailed',
                cancelled: 'rollRunStatusCancelled', running: 'rollRunStatusRunning', paused: 'rollRunStatusPaused' };
            const rollStatusColor = { completed: 'bg-green-500/20 text-green-400', failed: 'bg-red-500/20 text-red-400',
                cancelled: 'bg-gray-500/20 text-gray-400', running: 'bg-blue-500/20 text-blue-400',
                paused: 'bg-yellow-500/20 text-yellow-400' };

            // NS: GitHub #40 - Resume a paused rolling update
            // LW Oct 2026 - acceptRisk: Continue anyway on a run held for its quorum (true only,
            // the click event of the plain Continue is no yes)
            const resumeRollingUpdate = async (acceptRisk) => {
                try {
                    const response = await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling/resume`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: acceptRisk === true ? { ...getAuthHeaders(), 'Content-Type': 'application/json' } : getAuthHeaders(),
                        ...(acceptRisk === true ? { body: JSON.stringify({ accept_quorum_risk: true }) } : {}),
                    });
                    const data = await response.json();
                    if (data.success) {
                        addToast(t('rollRunResumed'), 'success');
                        setTimeout(() => getRollingStatus(), 500);
                    } else {
                        addToast(data.error || 'Failed to resume', 'error');
                    }
                } catch (error) {
                    addToast(t('connectionError'), 'error');
                }
            };

            // Load cached update status and check daily
            useEffect(() => {
                // Reset state when cluster changes
                setUpdateStatus(null);
                setRollingUpdate(null);
                setRollHistory(null);
                setShowRollHistory(false);
                setSelectedNode(null);
                setUpdatingNode(null);
                setExpanded(false);
                
                // Check rolling update status
                getRollingStatus();
                
                // Load cached status from localStorage. A standby shows what this browser
                // checked before but starts no check itself: the check runs apt-update over
                // SSH on every node, which is the active's job (#625)
                const cached = localStorage.getItem(`updateCheck_${clusterId}`);
                if (cached) {
                    try {
                        const data = JSON.parse(cached);
                        // LW Dec 2026 - an Incus cluster shows only a check this account ran, as crUpdBrowserCopy:
                        // the next account of this browser does not get the hosts and packages of the one before,
                        // nor this one once it may no longer read them (node.view, what the status route asks)
                        const mine = !incus || (!!data.user && data.user === (user?.username || '') && mayReadUpdates);
                        // Show cached data immediately
                        if (data.summary && mine) {
                            setUpdateStatus({ summary: data.summary, nodes: data.nodes || {} });
                        }
                        // Check if cache is older than 24 hours
                        const lastCheck = new Date(data.time);
                        const hoursSince = (Date.now() - lastCheck.getTime()) / (1000 * 60 * 60);
                        if ((hoursSince > 24 || !mine) && !haReadOnly && mayReadUpdates) {
                            checkUpdates();
                        }
                    } catch (e) {
                        if (!haReadOnly && mayReadUpdates) checkUpdates();
                    }
                } else if (!haReadOnly && mayReadUpdates) {
                    // No cache - do initial check
                    checkUpdates();
                }
                
                // Poll for rolling update status every 3 seconds (always poll, let the function decide)
                const interval = setInterval(() => {
                    getRollingStatus();
                }, 3000);
                return () => clearInterval(interval);
            }, [clusterId]);

            // #183: auto-refresh update counts when rolling update finishes
            useEffect(() => {
                if (haReadOnly || !mayReadUpdates) return;
                if (rollingUpdate && ['completed', 'failed', 'cancelled'].includes(rollingUpdate.status)) {
                    localStorage.removeItem(`updateCheck_${clusterId}`);
                    checkUpdates();
                }
            }, [rollingUpdate?.status]);

            // LW Oct 2026 - a run that waits for Continue or Cancel (one a restart interrupted
            // included) opens the section by itself
            const rollPausedRun = rollingUpdate?.status === 'paused' ? (rollingUpdate.run_id || 'paused') : null;
            useEffect(() => {
                if (rollPausedRun) setExpanded(true);
            }, [rollPausedRun]);

            const totalUpdates = updateStatus?.summary?.total_updates || 0;
            const nodesWithUpdates = updateStatus?.summary?.nodes_with_updates || 0;
            const nodesFailed = updateStatus?.summary?.nodes_failed || 0;
            
            // Check for kernel updates
            // NS: kernel updates require reboot, so we flag them seperately
            const hasKernelUpdates = updateStatus && Object.values(updateStatus.nodes || {}).some(node => 
                (node.updates || []).some(pkg => 
                    pkg.Package?.includes('linux-image') || pkg.Package?.includes('pve-kernel')
                )
            );

            // Get last check info
            const lastCheckInfo = (() => {
                const cached = localStorage.getItem(`updateCheck_${clusterId}`);
                if (cached) {
                    try {
                        const data = JSON.parse(cached);
                        return new Date(data.time).toLocaleString();
                    } catch (e) {}
                }
                return t('neverChecked');
            })();

            return(
                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden" data-update-kind={kind}>
                    {/* Header - always visible */}
                    <div 
                        className="p-4 flex items-center justify-between cursor-pointer hover:bg-proxmox-hover/50 transition-colors"
                        onClick={() => setExpanded(!expanded)}
                    >
                        <div className="flex items-center gap-3">
                            <div className="w-10 h-10 rounded-lg bg-proxmox-dark flex items-center justify-center">
                                <Icons.Download />
                            </div>
                            <div>
                                <h3 className="font-semibold text-white">{t('updateManager')}</h3>
                                <p className="text-xs text-gray-400">
                                    {totalUpdates > 0 ? (
                                        <span className="text-yellow-400">{totalUpdates} {t('updatesAvailable')}{nodesFailed > 0 ? ` (${nodesFailed} failed)` : ''}</span>
                                    ) : nodesFailed > 0 ? (
                                        <span className="text-red-400">{nodesFailed} node(s) failed check</span>
                                    ) : updateStatus ? (
                                        <span className="text-green-400">{t('noUpdatesAvailable')}</span>
                                    ) : (
                                        <span>{t('lastChecked')}: {lastCheckInfo}</span>
                                    )}
                                </p>
                                {incus && <p className="text-xs text-gray-500" data-incus-updates-note="">{t('incusUpdatesNote')}</p>}
                            </div>
                        </div>
                        <div className="flex items-center gap-2">
                            {rollingUpdate && rollingUpdate.status === 'paused' && (
                                <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 rounded-full text-xs font-medium" data-testid="rolling-paused-pill">
                                    {t('rollRunStatusPaused')}
                                </span>
                            )}
                            {totalUpdates > 0 && (
                                <span className="px-2 py-1 bg-yellow-500/20 text-yellow-400 rounded-full text-xs font-medium">
                                    {totalUpdates}
                                </span>
                            )}
                            {hasKernelUpdates && (
                                <span className="px-2 py-1 bg-red-500/20 text-red-400 rounded-full text-xs font-medium">
                                    Kernel
                                </span>
                            )}
                            <Icons.ChevronDown className={`transition-transform ${expanded ? 'rotate-180' : ''}`} />
                        </div>
                    </div>

                    {/* Expanded content */}
                    {expanded && (
                        <div className="border-t border-proxmox-border p-4 space-y-4">
                            {/* Actions */}
                            <div className="flex items-center gap-3">
                                {!haReadOnly && mayReadUpdates && <button
                                    onClick={(e) => { e.stopPropagation(); checkUpdates(true); }}
                                    disabled={checking}
                                    className="px-4 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-sm hover:border-proxmox-orange transition-colors flex items-center gap-2 disabled:opacity-50"
                                >
                                    {checking ? (
                                        <div className="animate-spin w-4 h-4 border-2 border-proxmox-orange border-t-transparent rounded-full"></div>
                                    ) : (
                                        <Icons.RefreshCw />
                                    )}
                                    {t('checkForUpdates')}
                                </button>}
                                
                                {/* LW Oct 2026 (#1192) - the list as text, a standby included: it only reads */}
                                <button
                                    onClick={(e) => { e.stopPropagation(); copyUpdateList(); }}
                                    disabled={checking || !updateStatus || (Object.keys(updateStatus.nodes || {}).length + Object.keys(updateStatus.pbs || {}).length) === 0}
                                    title={t('updCopyHint')}
                                    aria-label={t('updCopyButton')}
                                    data-testid="updates-copy-text"
                                    className="px-4 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-sm hover:border-proxmox-orange transition-colors flex items-center gap-2 disabled:opacity-50"
                                >
                                    <Icons.ClipboardList />
                                    <span className="hidden sm:inline">{t('updCopyButton')}</span>
                                </button>

                                {/* MK: Schedule button */}
                                {/* LW Dec 2026 - an Incus one asks what its route asks (node.update, node.maintenance to arm a run that evacuates), not backup.schedule */}
                                {(incus ? hasPerm('node.update') && hasPerm('node.maintenance') : hasPerm('backup.schedule')) && (
                                    <button
                                        data-update-schedule=""
                                        onClick={(e) => { e.stopPropagation(); setShowScheduleModal(true); }}
                                        className={`px-4 py-2 rounded-lg text-sm transition-colors flex items-center gap-2 ${
                                            scheduleEnabled 
                                                ? 'bg-green-500/20 border border-green-500/50 text-green-400 hover:bg-green-500/30' 
                                                : 'bg-proxmox-dark border border-proxmox-border text-gray-400 hover:bg-proxmox-hover'
                                        }`}
                                        title={scheduleEnabled ? `${t('scheduledFor') || 'Scheduled for'}: ${scheduleDay} ${scheduleTime}` : t('scheduleUpdates') || 'Schedule Updates'}
                                    >
                                        <Icons.Clock />
                                        {scheduleEnabled ? (
                                            <span className="hidden sm:inline">{scheduleDay.charAt(0).toUpperCase() + scheduleDay.slice(1)} {scheduleTime}</span>
                                        ) : (
                                            <span className="hidden sm:inline">{t('schedule') || 'Schedule'}</span>
                                        )}
                                    </button>
                                )}
                                
                                {hasPerm('node.update') && totalUpdates > 0 && !rollingUpdate && (
                                    <button
                                        onClick={(e) => { e.stopPropagation(); setShowConfirm(true); }}
                                        className="px-4 py-2 bg-proxmox-orange rounded-lg text-white text-sm hover:bg-orange-600 transition-colors flex items-center gap-2"
                                    >
                                        <Icons.Play />
                                        {t('startRollingUpdate')}
                                    </button>
                                )}
                            </div>

                            {/* Check Progress Indicator */}
                            {checking && checkProgress && (
                                <div className="p-4 bg-blue-500/10 border border-blue-500/30 rounded-lg">
                                    <div className="flex items-center gap-3">
                                        <div className="relative">
                                            <div className="animate-spin w-8 h-8 border-3 border-blue-400 border-t-transparent rounded-full"></div>
                                            <Icons.Server className="absolute inset-0 m-auto w-4 h-4 text-blue-400" />
                                        </div>
                                        <div>
                                            <div className="text-blue-400 font-medium">{t('checkingForUpdates') || 'Checking for Updates'}</div>
                                            <div className="text-sm text-gray-400">{checkProgress.message}</div>
                                        </div>
                                    </div>
                                    <div className="mt-3 w-full bg-proxmox-dark rounded-full h-1.5 overflow-hidden">
                                        <div className="bg-blue-400 h-full rounded-full animate-pulse" style={{width: '100%'}}></div>
                                    </div>
                                </div>
                            )}

                            {/* Kernel Update Warning */}
                            {hasKernelUpdates && (
                                <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg flex items-start gap-2">
                                    <span className="text-red-400">⚠️</span>
                                    <div>
                                        <p className="text-red-400 text-sm font-medium">Kernel Update Available</p>
                                        <p className="text-red-300/70 text-xs">{t('includeRebootHint')}</p>
                                    </div>
                                </div>
                            )}

                            {/* Node Status Cards */}
                            {updateStatus && (
                                <div className="space-y-2">
                                    {Object.entries(updateStatus.nodes || {}).map(([nodeName, nodeData]) => {
                                        const hasKernel = nodeHasKernelUpdates(nodeData);
                                        const hasSecurity = nodeHasSecurityUpdates(nodeData);
                                        const isExpanded = selectedNode === nodeName;
                                        const isUpdating = updatingNode === nodeName;
                                        
                                        return (
                                            <div key={nodeName} className="bg-proxmox-dark rounded-lg border border-proxmox-border overflow-hidden">
                                                {/* Node Header */}
                                                <div 
                                                    className="p-3 flex items-center justify-between cursor-pointer hover:bg-proxmox-hover/30 transition-colors"
                                                    onClick={() => setSelectedNode(isExpanded ? null : nodeName)}
                                                >
                                                    <div className="flex items-center gap-3">
                                                        <Icons.Server className="w-4 h-4 text-gray-400" />
                                                        <span className="text-sm font-medium text-white">{nodeName}</span>
                                                        {hasKernel && (
                                                            <span className="px-1.5 py-0.5 bg-red-500/20 text-red-400 rounded text-xs">
                                                                Kernel
                                                            </span>
                                                        )}
                                                        {hasSecurity && (
                                                            <span className="px-1.5 py-0.5 bg-orange-500/20 text-orange-400 rounded text-xs">
                                                                Security
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className="flex items-center gap-2">
                                                        {isUpdating && (
                                                            <div className="flex items-center gap-2 text-blue-400 text-xs">
                                                                <div className="animate-spin w-3 h-3 border-2 border-blue-400 border-t-transparent rounded-full"></div>
                                                                Updating...
                                                            </div>
                                                        )}
                                                        <span className={`text-xs px-2 py-0.5 rounded-full ${
                                                            !nodeData.success ? 'bg-red-500/20 text-red-400' :
                                                            nodeData.count > 0 ? 'bg-yellow-500/20 text-yellow-400' : 'bg-green-500/20 text-green-400'
                                                        }`}>
                                                            {!nodeData.success ? `⚠ ${t('checkFailed') || 'Check failed'}` : `${nodeData.count || 0} ${t('updates') || 'updates'}`}
                                                        </span>
                                                        <Icons.ChevronDown className={`w-4 h-4 text-gray-400 transition-transform ${isExpanded ? 'rotate-180' : ''}`} />
                                                    </div>
                                                </div>
                                                
                                                {/* Expanded Package List */}
                                                {isExpanded && (
                                                    <div className="border-t border-proxmox-border">
                                                        {nodeData.count > 0 ? (
                                                            <>
                                                                {/* Update Actions */}
                                                                {hasPerm('node.update') && (
                                                                    <div className="p-3 bg-proxmox-darker border-b border-proxmox-border flex items-center gap-2">
                                                                        <button
                                                                            onClick={(e) => {
                                                                                e.stopPropagation();
                                                                                setNodeReboot(hasKernel);
                                                                                setShowNodeUpdateConfirm(nodeName); 
                                                                            }}
                                                                            disabled={isUpdating}
                                                                            className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded text-white text-xs font-medium transition-colors disabled:opacity-50 flex items-center gap-1"
                                                                        >
                                                                            <Icons.Download className="w-3 h-3" />
                                                                            {t('updateThisNode') || 'Update this Node'}
                                                                        </button>
                                                                        {hasKernel && (
                                                                            <span className="text-xs text-red-400 flex items-center gap-1">
                                                                                <Icons.AlertTriangle className="w-3 h-3" />
                                                                                {t('rebootRequired') || 'Reboot required for kernel'}
                                                                            </span>
                                                                        )}
                                                                    </div>
                                                                )}
                                                                
                                                                {/* Package List */}
                                                                <div className="max-h-64 overflow-y-auto">
                                                                    <table className="w-full text-xs">
                                                                        <thead className="bg-proxmox-darker sticky top-0">
                                                                            <tr>
                                                                                <th className="text-left p-2 text-gray-400 font-medium">{t('package') || 'Package'}</th>
                                                                                <th className="text-left p-2 text-gray-400 font-medium">{t('currentVersion') || 'Current'}</th>
                                                                                <th className="text-left p-2 text-gray-400 font-medium">{t('newVersion') || 'New'}</th>
                                                                                <th className="text-left p-2 text-gray-400 font-medium">{t('type') || 'Type'}</th>
                                                                            </tr>
                                                                        </thead>
                                                                        <tbody>
                                                                            {(nodeData.updates || []).map((pkg, idx) => {
                                                                                const kind = pkgKind(pkg);
                                                                                
                                                                                return (
                                                                                    <tr key={idx} className="border-t border-gray-700/50 hover:bg-proxmox-hover/20">
                                                                                        <td className="p-2 font-mono text-white">
                                                                                            {pkg.Package || 'unknown'}
                                                                                        </td>
                                                                                        <td className="p-2 font-mono text-gray-400 truncate max-w-24" title={pkg.OldVersion}>
                                                                                            {pkg.OldVersion?.substring(0, 15) || '-'}
                                                                                        </td>
                                                                                        <td className="p-2 font-mono text-green-400 truncate max-w-24" title={pkg.Version}>
                                                                                            {pkg.Version?.substring(0, 15) || '-'}
                                                                                        </td>
                                                                                        <td className="p-2">
                                                                                            {kind === 'Kernel' ? (
                                                                                                <span className="px-1.5 py-0.5 bg-red-500/20 text-red-400 rounded">Kernel</span>
                                                                                            ) : kind === 'Security' ? (
                                                                                                <span className="px-1.5 py-0.5 bg-orange-500/20 text-orange-400 rounded">Security</span>
                                                                                            ) : (
                                                                                                <span className="px-1.5 py-0.5 bg-blue-500/20 text-blue-400 rounded">Update</span>
                                                                                            )}
                                                                                        </td>
                                                                                    </tr>
                                                                                );
                                                                            })}
                                                                        </tbody>
                                                                    </table>
                                                                </div>
                                                            </>
                                                        ) : !nodeData.success ? (
                                                            <div className="p-4 text-center text-sm">
                                                                <Icons.AlertTriangle className="w-6 h-6 mx-auto mb-2 text-red-400" />
                                                                <p className="text-red-400 font-medium">{t('checkFailed') || 'Update check failed'}</p>
                                                                <p className="text-gray-500 mt-1 text-xs">{nodeData.error || 'Connection error'}</p>
                                                            </div>
                                                        ) : (
                                                            <div className="p-4 text-center text-gray-500 text-sm">
                                                                <Icons.CheckCircle className="w-6 h-6 mx-auto mb-2 text-green-400" />
                                                                {t('noUpdatesForNode') || 'This node is up to date'}
                                                            </div>
                                                        )}
                                                    </div>
                                                )}
                                            </div>
                                        );
                                    })}
                                </div>
                            )}

                            {/* PBS Server Updates - MK Apr 2026 (#240), upgrade execution NS Apr 2026 */}
                            {Object.keys(pbsRows).length > 0 && (
                                <div className="space-y-2 mt-4">
                                    <h4 className="text-sm font-medium text-gray-400 flex items-center gap-2">
                                        <Icons.Shield className="w-4 h-4" />
                                        Proxmox Backup Server
                                    </h4>
                                    {Object.entries(pbsRows).map(([pbsName, pbsData]) => {
                                        const pbsKey = `pbs_${pbsName}`;
                                        const pbsJob = pbsUpdateStatus[pbsData.pbs_id];
                                        const isUpdating = pbsJob && ['starting','updating','rebooting','waiting_online'].includes(pbsJob.status);
                                        const stored = pbsData.stored === true;
                                        const read = stored ? pbsPkgs[pbsData.pbs_id] : null;
                                        const pkgList = stored ? (read && read.list) || null : (pbsData.updates || []);
                                        return (
                                        <div key={pbsName} data-update-manager-pbs={pbsName} data-update-manager-pbs-source={stored ? 'stored' : 'check'}
                                            className="bg-proxmox-dark rounded-lg border border-proxmox-border overflow-hidden">
                                            <div className="p-3 flex items-center justify-between cursor-pointer hover:bg-proxmox-hover/30"
                                                onClick={() => setSelectedNode(selectedNode === pbsKey ? null : pbsKey)}>
                                                <div className="flex items-center gap-3">
                                                    <Icons.Shield className="w-4 h-4 text-blue-400" />
                                                    <span className="text-sm font-medium text-white">{pbsName}</span>
                                                    {isUpdating && (
                                                        <span className="flex items-center gap-1 text-blue-400 text-xs">
                                                            <div className="animate-spin w-3 h-3 border-2 border-blue-400 border-t-transparent rounded-full"></div>
                                                            {pbsJob.phase || pbsJob.status}
                                                        </span>
                                                    )}
                                                </div>
                                                <div className="flex items-center gap-2">
                                                    <span className={`text-xs px-2 py-0.5 rounded-full ${
                                                        !pbsData.success ? 'bg-red-500/20 text-red-400' :
                                                        pbsData.count > 0 ? 'bg-yellow-500/20 text-yellow-400' : 'bg-green-500/20 text-green-400'
                                                    }`}>
                                                        {!pbsData.success ? '⚠ Check failed' : `${pbsData.count || 0} updates`}
                                                    </span>
                                                    <Icons.ChevronDown className={`w-4 h-4 text-gray-400 transition-transform ${selectedNode === pbsKey ? 'rotate-180' : ''}`} />
                                                </div>
                                            </div>
                                            {selectedNode === pbsKey && (
                                                <div className="border-t border-proxmox-border">
                                                    {isAdmin && pbsData.count > 0 && !isUpdating && (
                                                        <div className="p-3 bg-proxmox-darker border-b border-proxmox-border flex items-center gap-2">
                                                            <button
                                                                onClick={(e) => { e.stopPropagation(); setShowPbsUpdateConfirm({id: pbsData.pbs_id, name: pbsName, count: pbsData.count}); }}
                                                                className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded text-white text-xs font-medium transition-colors flex items-center gap-1"
                                                            >
                                                                <Icons.Download className="w-3 h-3" />
                                                                {t('updatePbsServer') || 'Update this PBS Server'}
                                                            </button>
                                                            <span className="text-xs text-gray-500">SSH-based apt dist-upgrade</span>
                                                        </div>
                                                    )}
                                                    {pbsJob && (pbsJob.output_lines || []).length > 0 && (
                                                        <div className="p-3 bg-black/50 max-h-48 overflow-y-auto font-mono text-xs">
                                                            {(pbsJob.output_lines || []).map((line, i) => {
                                                                // LW: output_lines can carry a non-string entry (e.g. an exit code) — String() it
                                                                // so .includes() can't blow up the whole page (#584 white-screen)
                                                                // update tasks keep each line as {timestamp, text} (#964, #971)
                                                                const s = line && typeof line === 'object' && line.text != null ? String(line.text) : String(line);
                                                                return <div key={i} className={`${s.includes('[ERROR]') ? 'text-red-400' : s.includes('[OK]') ? 'text-green-400' : 'text-gray-300'}`}>{s}</div>;
                                                            })}
                                                            {pbsJob.error && <div className="text-red-400 mt-2">⚠ {pbsJob.error}</div>}
                                                        </div>
                                                    )}
                                                    {stored && (
                                                        <div className="px-3 pt-2 text-xs text-gray-500" data-update-manager-pbs-stored>
                                                            {t('lastChecked')}: {pbsData.storedAt ? new Date(pbsData.storedAt * 1000).toLocaleString() : '-'}
                                                            {read && read.busy && <span> - {t('loading')}</span>}
                                                            {read && read.error && <span className="text-red-400"> - {read.error}</span>}
                                                        </div>
                                                    )}
                                                    {pbsData.count > 0 && pkgList && (
                                                        <div className="max-h-48 overflow-y-auto">
                                                            <table className="w-full text-xs">
                                                                <thead><tr className="text-gray-500 border-b border-proxmox-border">
                                                                    <th className="text-left p-2">Package</th><th className="text-left p-2">Version</th>
                                                                </tr></thead>
                                                                <tbody>
                                                                    {pkgList.map((pkg, i) => (
                                                                        <tr key={i} className="border-b border-proxmox-border/50" data-update-manager-pbs-pkg={pkg.Package || pkg.package || ''}>
                                                                            <td className="p-2 text-white">{pkg.Package || pkg.package || '-'}</td>
                                                                            <td className="p-2 text-gray-400">{pkg.Version || pkg.version || '-'}</td>
                                                                        </tr>
                                                                    ))}
                                                                </tbody>
                                                            </table>
                                                        </div>
                                                    )}
                                                </div>
                                            )}
                                        </div>
                                    );
                                    })}
                                </div>
                            )}

                            {/* NS: PBS update confirm + trigger */}
                            {showPbsUpdateConfirm && (
                                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowPbsUpdateConfirm(null)}>
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-5 max-w-md w-full" onClick={e => e.stopPropagation()}>
                                        <h3 className="text-lg font-semibold text-white mb-3 flex items-center gap-2">
                                            <Icons.Download />
                                            {t('updatePbsServer') || 'Update PBS'}: {showPbsUpdateConfirm.name}
                                        </h3>
                                        <p className="text-sm text-gray-400 mb-3">{showPbsUpdateConfirm.count} {t('updates') || 'updates'} {t('willBeInstalled') || 'will be installed via SSH + apt dist-upgrade.'}</p>
                                        <label className="flex items-center gap-2 text-sm text-gray-300 mb-4">
                                            <input type="checkbox" checked={pbsUpdateReboot} onChange={e => setPbsUpdateReboot(e.target.checked)} className="rounded" />
                                            {t('rebootAfter') || 'Reboot after update'}
                                        </label>
                                        <div className="flex gap-2 justify-end">
                                            <button onClick={() => setShowPbsUpdateConfirm(null)} className="px-3 py-1.5 text-gray-400 hover:text-white text-sm">{t('cancel') || 'Cancel'}</button>
                                            <button
                                                onClick={async () => {
                                                    try {
                                                        const r = await fetch(`${API_URL}/pbs/${showPbsUpdateConfirm.id}/update`, {
                                                            method: 'POST',
                                                            credentials: 'include',
                                                            headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
                                                            body: JSON.stringify({reboot: pbsUpdateReboot})
                                                        });
                                                        if (r?.ok) addToast('PBS update started', 'success');
                                                        else {
                                                            const err = await r?.json().catch(() => ({}));
                                                            addToast(err.error || 'Failed to start update', 'error');
                                                        }
                                                    } catch(e) { addToast('Connection error', 'error'); }
                                                    setShowPbsUpdateConfirm(null);
                                                }}
                                                className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded text-white text-sm flex items-center gap-1"
                                            ><Icons.Download className="w-3 h-3" />{t('startUpdate') || 'Start Update'}</button>
                                        </div>
                                    </div>
                                </div>
                            )}

                            {/* Single Node Update Confirm Modal */}
                            {showNodeUpdateConfirm && (
                                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowNodeUpdateConfirm(null)}>
                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-5 max-w-md w-full animate-scale-in" onClick={e => e.stopPropagation()}>
                                        <h3 className="text-lg font-semibold text-white mb-3 flex items-center gap-2">
                                            <Icons.Download />
                                            {t('updateNode') || 'Update Node'}: {showNodeUpdateConfirm}
                                        </h3>
                                        
                                        <p className="text-gray-400 text-sm mb-4">
                                            {t('updateNodeDesc') || 'This will run apt update && apt dist-upgrade on the node.'}
                                        </p>
                                        
                                        {nodeHasKernelUpdates(updateStatus?.nodes?.[showNodeUpdateConfirm]) && (
                                            <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg mb-4 flex items-start gap-2">
                                                <Icons.AlertTriangle className="w-4 h-4 text-red-400 mt-0.5" />
                                                <div className="text-xs">
                                                    <p className="text-red-400 font-medium">{t('kernelUpdateDetected') || 'Kernel update detected'}</p>
                                                    <p className="text-red-300/70">{t('rebootRecommended') || 'A reboot is recommended to apply kernel changes.'}</p>
                                                </div>
                                            </div>
                                        )}
                                        
                                        <label className="flex items-center gap-2 mb-4 cursor-pointer">
                                            <input
                                                type="checkbox"
                                                checked={nodeReboot}
                                                onChange={(e) => setNodeReboot(e.target.checked)}
                                                className="rounded"
                                            />
                                            <span className="text-sm text-gray-300">{t('rebootAfterUpdate') || 'Reboot after update'}</span>
                                        </label>
                                        
                                        <div className="flex gap-2">
                                            <button
                                                onClick={() => setShowNodeUpdateConfirm(null)}
                                                className="flex-1 px-4 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-400 hover:text-white transition-colors"
                                            >
                                                {t('cancel')}
                                            </button>
                                            <button
                                                onClick={() => updateSingleNode(showNodeUpdateConfirm, nodeReboot)}
                                                className="flex-1 px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-white font-medium transition-colors"
                                            >
                                                {t('startUpdate') || 'Start Update'}
                                            </button>
                                        </div>
                                    </div>
                                </div>
                            )}

                            {/* Rolling Update Completed/Failed Banner (#183) */}
                            {rollingUpdate && (rollingUpdate.status === 'completed' || rollingUpdate.status === 'failed' || rollingUpdate.status === 'cancelled') && (
                                <div className={`p-4 ${rollingUpdate.status === 'completed' ? 'bg-green-500/10 border border-green-500/30' : 'bg-red-500/10 border border-red-500/30'} rounded-lg`}>
                                    <div className="flex items-center justify-between">
                                        <div className="flex items-center gap-2">
                                            {rollingUpdate.status === 'completed' ? (
                                                <Icons.CheckCircle className="w-5 h-5 text-green-400" />
                                            ) : (
                                                <Icons.XCircle className="w-5 h-5 text-red-400" />
                                            )}
                                            <span className={`font-semibold ${rollingUpdate.status === 'completed' ? 'text-green-400' : 'text-red-400'}`}>
                                                {rollingUpdate.status === 'completed' ? (t('rollingUpdateCompleted') || 'Rolling Update Completed') :
                                                 rollingUpdate.status === 'cancelled' ? (t('rollingUpdateCancelled') || 'Rolling Update Cancelled') :
                                                 (t('rollingUpdateFailed') || 'Rolling Update Failed')}
                                            </span>
                                        </div>
                                        <button
                                            onClick={() => setRollingUpdate(null)}
                                            className="text-xs text-gray-300 hover:text-white px-2 py-1 bg-proxmox-hover hover:bg-proxmox-border rounded transition-colors"
                                        >
                                            ✕ {t('dismiss') || 'Dismiss'}
                                        </button>
                                    </div>
                                    {(rollingUpdate.completed_nodes?.length > 0 || rollingUpdate.failed_nodes?.length > 0) && (
                                        <p className="text-xs text-gray-400 mt-2">
                                            {rollingUpdate.completed_nodes?.length || 0}/{rollingUpdate.nodes?.length || '?'} {t('nodesUpdated') || 'nodes updated'}
                                            {rollingUpdate.failed_nodes?.length > 0 && `, ${rollingUpdate.failed_nodes.length} failed`}
                                            {rollingUpdate.skipped_nodes?.length > 0 && `, ${rollingUpdate.skipped_nodes.length} skipped`}
                                        </p>
                                    )}
                                    {/* LW Oct 2026 - what a cancel could not undo */}
                                    {rollingUpdate.status === 'cancelled' && Array.isArray(rollingUpdate.cancel_report) && rollingUpdate.cancel_report.length > 0 && (
                                        <div className="mt-2 space-y-1" data-testid="rolling-cancel-report">
                                            <p className="text-xs text-yellow-400 font-medium">{t('rollRunNotUndone')}</p>
                                            {rollingUpdate.cancel_report.map((item, i) => (
                                                <div key={i} className="flex items-start gap-2 text-xs text-yellow-200/80" data-kind={item.kind}>
                                                    <Icons.AlertTriangle className="w-3 h-3 mt-0.5 shrink-0" />
                                                    <span>{rollReportText(item)}</span>
                                                </div>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            )}

                            {/* Rolling Update Progress */}
                            {rollingUpdate && (rollingUpdate.status === 'running' || rollingUpdate.status === 'paused') && (
                                <div className={`p-4 ${rollingUpdate.status === 'paused' ? 'bg-yellow-500/10 border border-yellow-500/30' : 'bg-blue-500/10 border border-blue-500/30'} rounded-lg space-y-4`}>
                                    {/* NS: GitHub #40 - Paused Banner */}
                                    {rollingUpdate.status === 'paused' && (
                                        <div className="bg-yellow-900/30 border border-yellow-600/50 rounded-lg p-4 space-y-3" data-testid="rolling-paused" data-reason={rollingUpdate.paused_reason || ''}>
                                            <div className="flex items-center gap-2">
                                                <Icons.AlertTriangle className="w-5 h-5 text-yellow-400" />
                                                <span className="text-yellow-400 font-semibold text-lg">{t('rollRunPausedTitle')}</span>
                                            </div>
                                            {/* LW Oct 2026 - PegaProx stopped mid-run: where it was, and that nothing goes on by itself */}
                                            {rollingUpdate.paused_reason === 'interrupted' ? (
                                                <div className="text-sm text-yellow-200/80 space-y-1" data-testid="rolling-interrupted">
                                                    <p>{t('rollRunInterrupted')
                                                        .replace('{node}', rollingUpdate.paused_details?.node || rollingUpdate.current_node || '-')
                                                        .replace('{phase}', rollingUpdate.paused_details?.phase || rollingUpdate.resume_at?.phase || '-')}</p>
                                                    <p className="text-xs text-gray-400">{t('rollRunInterruptedHint').replace('{node}', rollingUpdate.paused_details?.node || rollingUpdate.current_node || '-')}</p>
                                                </div>
                                            ) : rollingUpdate.paused_reason === 'quorum' ? (
                                                // LW Oct 2026 - the node would cost the cluster its quorum: the votes, and what Continue does
                                                <div className="text-sm text-yellow-200/80 space-y-1" data-testid="rolling-quorum">
                                                    <p>{rollQuorumText(rollingUpdate.paused_details || {})}</p>
                                                    {(rollingUpdate.paused_details?.offline || []).length > 0 && (
                                                        <p className="text-xs">{t('rollQuorumOffline').replace('{nodes}', rollingUpdate.paused_details.offline.join(', '))}</p>
                                                    )}
                                                    {rollingUpdate.paused_details?.qdevice?.present && !rollingUpdate.paused_details.qdevice.connected && (
                                                        // LW Oct 2026 - the nodes that stay up without the vote, where the server named them
                                                        <p className="text-xs" data-testid="rolling-quorum-qdevice">{(rollingUpdate.paused_details.qdevice.not_connected || []).length > 0
                                                            ? t('rollQuorumQdeviceNodes').replace('{nodes}', rollingUpdate.paused_details.qdevice.not_connected.join(', '))
                                                            : t('rollQuorumQdevice')}</p>
                                                    )}
                                                    <p className="text-xs text-gray-400">{t('rollQuorumHint').replace('{node}', rollingUpdate.paused_details?.node || rollingUpdate.current_node || '-')}</p>
                                                </div>
                                            ) : rollingUpdate.paused_details && (
                                                <div className="text-sm text-yellow-200/80">
                                                    {rollingUpdate.paused_details.message}
                                                </div>
                                            )}
                                            {/* Show failed VMs if evacuation failure */}
                                            {rollingUpdate.paused_reason === 'evacuation_failures' && rollingUpdate.paused_details?.failed_vms && (
                                                <div className="space-y-1 mt-2">
                                                    <p className="text-xs text-yellow-400 font-medium">Failed VMs:</p>
                                                    {rollingUpdate.paused_details.failed_vms.map((vm, i) => (
                                                        <div key={i} className="flex items-center gap-2 text-xs text-red-400 bg-red-900/20 rounded px-2 py-1">
                                                            <Icons.XCircle className="w-3 h-3" />
                                                            <span className="font-mono">{vm.name} (VMID: {vm.vmid})</span>
                                                            {vm.error && <span className="text-gray-500">- {vm.error}</span>}
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                            {rollingUpdate.current_step === 'cancelling' ? (
                                                <div className="flex items-center gap-2 text-sm text-yellow-300" data-testid="rolling-cancelling">
                                                    <div className="animate-spin w-4 h-4 border-2 border-proxmox-orange border-t-transparent rounded-full"></div>
                                                    {t('rollRunCancelling')}
                                                </div>
                                            ) : hasPerm('node.update') && (
                                                <div className="flex gap-3 mt-3">
                                                    <button
                                                        onClick={resumeRollingUpdate}
                                                        data-testid="rolling-continue"
                                                        className="px-4 py-2 bg-green-600 hover:bg-green-700 text-white rounded-lg text-sm font-medium flex items-center gap-2 transition-colors"
                                                    >
                                                        <Icons.Play className="w-4 h-4" />
                                                        {t('rollRunContinue')}
                                                    </button>
                                                    {rollingUpdate.paused_reason === 'quorum' && (
                                                        <button
                                                            onClick={() => {
                                                                const node = rollingUpdate.paused_details?.node || rollingUpdate.current_node || '-';
                                                                if (window.confirm(t('rollQuorumContinueConfirm').replace('{node}', node))) resumeRollingUpdate(true);
                                                            }}
                                                            data-testid="rolling-continue-anyway"
                                                            className="px-4 py-2 bg-yellow-500/20 hover:bg-yellow-500/30 text-yellow-300 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors"
                                                        >
                                                            <Icons.AlertTriangle className="w-4 h-4" />
                                                            {t('rollQuorumContinueAnyway')}
                                                        </button>
                                                    )}
                                                    {/* LW Oct 2026 - no QDevice and an even node count: set one up from here, then Continue */}
                                                    {rollingUpdate.paused_reason === 'quorum' && (
                                                        <QdeviceQuorumButton clusterId={clusterId} clusterName={clusterName}
                                                            held={rollingUpdate.paused_details} onChanged={() => getRollingStatus()} />
                                                    )}
                                                    <button
                                                        onClick={cancelRollingUpdate}
                                                        data-testid="rolling-cancel"
                                                        className="px-4 py-2 bg-red-600/30 hover:bg-red-600/50 text-red-400 rounded-lg text-sm font-medium flex items-center gap-2 transition-colors"
                                                    >
                                                        <Icons.X className="w-4 h-4" />
                                                        {t('rollRunCancel')}
                                                    </button>
                                                </div>
                                            )}
                                        </div>
                                    )}
                                    
                                    {/* Header with cancel button */}
                                    <div className="flex items-center justify-between">
                                        <div className="flex items-center gap-2">
                                            {rollingUpdate.status === 'paused' ? (
                                                <Icons.Pause className="w-5 h-5 text-yellow-400" />
                                            ) : (
                                                <div className="animate-spin w-5 h-5 border-2 border-blue-400 border-t-transparent rounded-full"></div>
                                            )}
                                            <span className={`${rollingUpdate.status === 'paused' ? 'text-yellow-400' : 'text-blue-400'} font-semibold text-lg`}>
                                                {rollingUpdate.status === 'paused' ? 'Update Paused' : t('rollingUpdateInProgress')}
                                            </span>
                                        </div>
                                        {rollingUpdate.status === 'running' && hasPerm('node.update') && (
                                            <button
                                                onClick={cancelRollingUpdate}
                                                className="px-3 py-1.5 text-sm bg-red-500/20 text-red-400 rounded-lg hover:bg-red-500/30 transition-colors flex items-center gap-1"
                                            >
                                                <Icons.X className="w-4 h-4" />
                                                {t('cancel')}
                                            </button>
                                        )}
                                    </div>
                                    
                                    {/* Current status */}
                                    <div className="bg-proxmox-dark rounded-lg p-4">
                                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm mb-4">
                                            <div>
                                                <span className="text-gray-400">{t('currentNode')}:</span>
                                                <div className="text-white font-mono font-semibold">{rollingUpdate.current_node || '-'}</div>
                                            </div>
                                            <div>
                                                <span className="text-gray-400">{t('currentStep')}:</span>
                                                <div className="text-yellow-400 font-medium capitalize">{rollingUpdate.current_step || '-'}</div>
                                            </div>
                                            <div>
                                                <span className="text-gray-400">{t('progress')}:</span>
                                                <div className="text-white font-mono">{(rollingUpdate.current_index || 0) + 1} / {rollingUpdate.nodes?.length || 0}</div>
                                            </div>
                                            <div>
                                                <span className="text-gray-400">{t('started')}:</span>
                                                <div className="text-gray-300 text-xs">{rollingUpdate.started_at || '-'}</div>
                                            </div>
                                        </div>
                                        
                                        {/* Progress bar */}
                                        <div className="w-full bg-proxmox-darker rounded-full h-3 overflow-hidden">
                                            <div 
                                                className="bg-gradient-to-r from-blue-500 to-blue-400 h-full rounded-full transition-all duration-500 relative"
                                                style={{ width: `${((rollingUpdate.current_index || 0) + 1) / (rollingUpdate.nodes?.length || 1) * 100}%` }}
                                            >
                                                <div className="absolute inset-0 bg-white/20 animate-pulse"></div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    {/* Node status overview */}
                                    <div className="flex flex-wrap gap-2">
                                        {(rollingUpdate.nodes || []).map((nodeName, idx) => {
                                            const isCompleted = (rollingUpdate.completed_nodes || []).includes(nodeName);
                                            const isFailed = (rollingUpdate.failed_nodes || []).some(f => f.node === nodeName);
                                            const isCurrent = rollingUpdate.current_node === nodeName;
                                            const isPending = !isCompleted && !isFailed && !isCurrent;
                                            
                                            return (
                                                <div 
                                                    key={nodeName}
                                                    className={`px-3 py-1.5 rounded-lg text-sm font-medium flex items-center gap-1.5 ${
                                                        isCompleted ? 'bg-green-500/20 text-green-400' :
                                                        isFailed ? 'bg-red-500/20 text-red-400' :
                                                        isCurrent ? 'bg-blue-500/20 text-blue-400 animate-pulse' :
                                                        'bg-gray-500/20 text-gray-400'
                                                    }`}
                                                >
                                                    {isCompleted && <Icons.CheckCircle className="w-3 h-3" />}
                                                    {isFailed && <Icons.XCircle className="w-3 h-3" />}
                                                    {isCurrent && <div className="w-2 h-2 bg-blue-400 rounded-full animate-ping"></div>}
                                                    {isPending && <Icons.Clock className="w-3 h-3" />}
                                                    {nodeName}
                                                </div>
                                            );
                                        })}
                                    </div>
                                    
                                    {/* Logs */}
                                    {rollingUpdate.logs && rollingUpdate.logs.length > 0 && (
                                        <div className="bg-proxmox-darker rounded-lg overflow-hidden">
                                            <div className="px-3 py-2 bg-proxmox-dark border-b border-proxmox-border flex items-center justify-between">
                                                <span className="text-sm font-medium text-gray-300 flex items-center gap-2">
                                                    <Icons.Terminal className="w-4 h-4" />
                                                    {t('updateLogs')}
                                                </span>
                                                <span className="text-xs text-gray-500">{rollingUpdate.logs.length} entries</span>
                                            </div>
                                            <div className="max-h-48 overflow-y-auto p-3 font-mono text-xs space-y-1">
                                                {rollingUpdate.logs.map((log, idx) => (
                                                    <div 
                                                        key={idx} 
                                                        className={`${
                                                            log.includes('ERROR') || log.includes('Failed:') ? 'text-red-400' :
                                                            log.includes('PAUSED') || log.includes('Warning') ? 'text-yellow-400' :
                                                            log.includes('Resumed') || log.includes('successfully') || log.includes('completed') || log.includes('back online') ? 'text-green-400' :
                                                            log.includes('Starting') || log.includes('Processing') ? 'text-blue-400' :
                                                            'text-gray-400'
                                                        }`}
                                                    >
                                                        {log}
                                                    </div>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}

                            {/* Rolling Update Completed - only show if recent (< 10 min) */}
                            {rollingUpdate && rollingUpdate.status === 'completed' && rollingUpdate.completed_at && (() => {
                                const completedTime = new Date(rollingUpdate.completed_at.replace(' ', 'T'));
                                const ageMinutes = (Date.now() - completedTime.getTime()) / 1000 / 60;
                                return !isNaN(ageMinutes) && ageMinutes < 10;
                            })() && (
                                <div className="p-3 bg-green-500/10 border border-green-500/30 rounded-lg flex items-center justify-between">
                                    <div className="flex items-center gap-2 text-green-400">
                                        <Icons.CheckCircle />
                                        <span>{t('updateCompleted')}</span>
                                    </div>
                                    <button
                                        onClick={async () => {
                                            setRollingUpdate(null);
                                            // Clear backend status too
                                            try {
                                                await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling/clear`, {
                                                    method: 'POST',
                                                    credentials: 'include',
                                                    headers: getAuthHeaders()
                                                });
                                            } catch (e) {}
                                            // Clear cache and re-check updates
                                            localStorage.removeItem(`updateCheck_${clusterId}`);
                                            checkUpdates();
                                        }}
                                        className="text-xs text-gray-400 hover:text-white"
                                    >
                                        {t('dismiss') || 'Dismiss'}
                                    </button>
                                </div>
                            )}

                            {/* Rolling Update Failed */}
                            {rollingUpdate && rollingUpdate.status === 'failed' && (
                                <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg space-y-3">
                                    <div className="flex items-center justify-between">
                                        <div className="flex items-center gap-2 text-red-400">
                                            <Icons.XCircle />
                                            <span className="font-semibold">{t('updateFailed') || 'Update Failed'}</span>
                                        </div>
                                        <button
                                            onClick={async () => {
                                                setRollingUpdate(null);
                                                try {
                                                    await fetch(`${API_URL}/clusters/${clusterId}/updates/rolling/clear`, {
                                                        method: 'POST',
                                                        credentials: 'include',
                                                        headers: getAuthHeaders()
                                                    });
                                                } catch (e) {}
                                                localStorage.removeItem(`updateCheck_${clusterId}`);
                                                checkUpdates();
                                            }}
                                            className="text-xs text-gray-400 hover:text-white"
                                        >
                                            {t('dismiss') || 'Dismiss'}
                                        </button>
                                    </div>
                                    
                                    {/* Error message */}
                                    {rollingUpdate.error && (
                                        <div className="p-2 bg-red-500/20 rounded text-red-300 text-sm font-mono">
                                            {rollingUpdate.error}
                                        </div>
                                    )}
                                    
                                    {/* Failed nodes with their errors */}
                                    {rollingUpdate.failed_nodes && rollingUpdate.failed_nodes.length > 0 && (
                                        <div className="space-y-2">
                                            <span className="text-sm text-gray-400">{t('failedNodes') || 'Failed Nodes'}:</span>
                                            {rollingUpdate.failed_nodes.map((fn, idx) => (
                                                <div key={idx} className="p-2 bg-proxmox-dark rounded-lg">
                                                    <div className="flex items-center gap-2 text-red-400 text-sm font-medium">
                                                        <Icons.Server className="w-4 h-4" />
                                                        {fn.node}
                                                    </div>
                                                    {fn.error && (
                                                        <pre className="mt-1 text-xs text-red-300/70 whitespace-pre-wrap max-h-24 overflow-auto">
                                                            {fn.error}
                                                        </pre>
                                                    )}
                                                </div>
                                            ))}
                                        </div>
                                    )}
                                    
                                    {/* Warning about maintenance mode */}
                                    <div className="p-2 bg-yellow-500/10 border border-yellow-500/30 rounded text-yellow-300 text-xs flex items-start gap-2">
                                        <span className="mt-0.5">⚠️</span>
                                        <span>{t('maintenanceModeWarning') || 'Some nodes may still be in maintenance mode. Check the Nodes tab and exit maintenance mode manually if needed.'}</span>
                                    </div>
                                    
                                    {/* Logs expandable */}
                                    {rollingUpdate.logs && rollingUpdate.logs.length > 0 && (
                                        <details className="bg-proxmox-dark rounded-lg overflow-hidden">
                                            <summary className="px-3 py-2 cursor-pointer text-sm text-gray-400 hover:text-white">
                                                {t('viewLogs') || 'View Logs'} ({rollingUpdate.logs.length})
                                            </summary>
                                            <div className="max-h-48 overflow-y-auto p-3 font-mono text-xs space-y-1 border-t border-proxmox-border">
                                                {rollingUpdate.logs.map((log, idx) => (
                                                    <div 
                                                        key={idx} 
                                                        className={`${
                                                            log.includes('ERROR') || log.includes('✗') ? 'text-red-400' :
                                                            log.includes('✓') || log.includes('successfully') ? 'text-green-400' :
                                                            log.includes('Starting') ? 'text-blue-400' :
                                                            'text-gray-400'
                                                        }`}
                                                    >
                                                        {log}
                                                    </div>
                                                ))}
                                            </div>
                                        </details>
                                    )}
                                </div>
                            )}

                            {/* LW Oct 2026 - the last rolling updates, how each ended; read when opened */}
                            {hasPerm('node.view') && (
                                <div className="border-t border-proxmox-border pt-3" data-testid="rolling-history">
                                    <button
                                        onClick={(e) => { e.stopPropagation(); const open = !showRollHistory; setShowRollHistory(open); if (open) loadRollHistory(); }}
                                        className="text-sm text-gray-400 hover:text-white flex items-center gap-2 transition-colors"
                                    >
                                        <Icons.ChevronDown className={`w-4 h-4 transition-transform ${showRollHistory ? 'rotate-180' : ''}`} />
                                        {t('rollRunHistory')}
                                    </button>
                                    {showRollHistory && (
                                        rollHistory === null ? (
                                            <div className="mt-2 animate-spin w-4 h-4 border-2 border-proxmox-orange border-t-transparent rounded-full"></div>
                                        ) : rollHistory === 'error' ? (
                                            <p className="mt-2 text-xs text-red-400">{t('rollRunHistoryLoadFailed')}</p>
                                        ) : rollHistory.length === 0 ? (
                                            <p className="mt-2 text-xs text-gray-500">{t('rollRunHistoryEmpty')}</p>
                                        ) : (
                                            <div className="mt-2 space-y-1 max-h-64 overflow-y-auto">
                                                {rollHistory.map(run => (
                                                    <details key={run.run_id} className="bg-proxmox-dark rounded-lg" data-run={run.run_id} data-status={run.status}>
                                                        <summary className="px-3 py-2 cursor-pointer text-xs flex flex-wrap items-center gap-2">
                                                            <span className={`px-2 py-0.5 rounded-full font-medium ${rollStatusColor[run.status] || 'bg-gray-500/20 text-gray-400'}`}>
                                                                {rollStatusLabel[run.status] ? t(rollStatusLabel[run.status]) : run.status}
                                                            </span>
                                                            <span className="text-gray-300 font-mono">{run.started_at || '-'}</span>
                                                            <span className="text-gray-400">
                                                                {t('rollRunHistoryCounts').replace('{updated}', run.completed || 0)
                                                                    .replace('{skipped}', run.skipped || 0).replace('{failed}', run.failed || 0)}
                                                            </span>
                                                            <span className="text-gray-500">
                                                                {run.scheduled ? t('rollRunHistoryScheduled') : t('rollRunHistoryBy').replace('{user}', run.started_by || '-')}
                                                            </span>
                                                        </summary>
                                                        {Array.isArray(run.cancel_report) && run.cancel_report.length > 0 && (
                                                            <div className="px-3 pb-1 space-y-0.5">
                                                                {run.cancel_report.map((item, i) => (
                                                                    <div key={i} className="text-xs text-yellow-200/80">{rollReportText(item)}</div>
                                                                ))}
                                                            </div>
                                                        )}
                                                        <div className="max-h-40 overflow-y-auto px-3 pb-2 font-mono text-xs text-gray-400 space-y-0.5">
                                                            {(run.logs || []).map((line, i) => <div key={i}>{line}</div>)}
                                                        </div>
                                                    </details>
                                                ))}
                                            </div>
                                        )
                                    )}
                                </div>
                            )}
                        </div>
                    )}

                    {/* Confirm Modal */}
                    {showConfirm && (
                        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowConfirm(false)}>
                            <div className="bg-proxmox-card border border-proxmox-border rounded-2xl p-6 max-w-md w-full max-h-[90vh] overflow-y-auto animate-scale-in" data-testid="rolling-confirm" onClick={e => e.stopPropagation()}>
                                <h3 className="text-lg font-semibold text-white mb-2">{t('confirmRollingUpdate')}</h3>
                                <p className="text-gray-400 text-sm mb-4">{t('rollingUpdateWarning')}</p>
                                
                                <div className="space-y-3 mb-4">
                                    <label className="flex items-center gap-2 cursor-pointer">
                                        <input
                                            type="checkbox"
                                            checked={includeReboot}
                                            onChange={(e) => setIncludeReboot(e.target.checked)}
                                            className="w-4 h-4 rounded border-proxmox-border bg-proxmox-dark text-proxmox-orange focus:ring-proxmox-orange"
                                        />
                                        <span className="text-white">{t('includeReboot')}</span>
                                        {hasKernelUpdates && <span className="text-xs text-red-400">(Recommended)</span>}
                                    </label>
                                    
                                    
                                    <label className="flex items-center gap-2 cursor-pointer">
                                        <input
                                            type="checkbox"
                                            checked={skipUpToDate}
                                            onChange={(e) => setSkipUpToDate(e.target.checked)}
                                            className="w-4 h-4 rounded border-proxmox-border bg-proxmox-dark text-proxmox-orange focus:ring-proxmox-orange"
                                        />
                                        <span className="text-white">{t('skipUpToDate') || 'Skip up-to-date nodes'}</span>
                                    </label>

                                    {/* MK Sep 2026 (#716) - tell the monitoring when this starts and ends.
                                        Only rendered when somebody has actually configured a channel. */}
                                    {alertChannels.length > 0 && (
                                        <div className="pl-1">
                                            <p className="text-gray-400 text-sm mb-1">
                                                {t('notifyChannelsLabel') || 'Notify on start and finish'}
                                            </p>
                                            <div className="flex flex-wrap gap-1.5">
                                                {alertChannels.map(ch => {
                                                    const on = notifyChannels.indexOf(ch.id) >= 0;
                                                    return (
                                                        <button key={ch.id} type="button"
                                                            onClick={() => setNotifyChannels(on
                                                                ? notifyChannels.filter(x => x !== ch.id)
                                                                : notifyChannels.concat([ch.id]))}
                                                            className={`text-xs px-2 py-0.5 rounded border transition-colors ${
                                                                on ? 'border-proxmox-orange text-proxmox-orange'
                                                                   : 'border-proxmox-border text-gray-500 hover:text-gray-300'}`}>
                                                            {ch.name || ch.id}
                                                        </button>
                                                    );
                                                })}
                                            </div>
                                        </div>
                                    )}
                                    
                                    {/* MK: Skip evacuation - moved from advanced options for visibility */}
                                    <label className="flex items-center gap-2 cursor-pointer">
                                        <input
                                            type="checkbox"
                                            checked={skipEvacuation}
                                            onChange={(e) => setSkipEvacuation(e.target.checked)}
                                            className="w-4 h-4 rounded border-proxmox-border bg-proxmox-dark text-red-500 focus:ring-red-500"
                                        />
                                        <span className="text-red-400">{t('skipEvacuation') || 'Skip VM evacuation'}</span>
                                        <span className="text-xs bg-red-900/30 text-red-400 px-1.5 py-0.5 rounded">{t('notRecommended') || 'NOT RECOMMENDED'}</span>
                                    </label>
                                    {skipEvacuation && (
                                        <div className="ml-6 p-2 bg-red-900/20 border border-red-800 rounded text-xs text-red-400">
                                            {t('skipEvacuationWarning') || '⚠️ Warning: VMs may crash if something goes wrong during the update!'}
                                        </div>
                                    )}

                                    {/* LW Oct 2026 (#763, #954) - two evacuation options, off as before; the plan
                                        under each says what ticking it changes. Proxmox clusters only */}
                                    <EvacOptions kind="rolling" plan={rollingPlan} skip={skipEvacuation}
                                        migrateTemplates={migrateTemplates} setMigrateTemplates={setMigrateTemplates}
                                        relaxAntiAffinity={relaxAntiAffinity} setRelaxAntiAffinity={setRelaxAntiAffinity} />
                                    {incus && <p className="text-xs text-gray-400" data-incus-rolling-note="">{t('incusRollingNote')}</p>}

                                    {/* NS: Advanced options toggle */}
                                    <button
                                        onClick={() => setShowAdvancedOptions(!showAdvancedOptions)}
                                        className="text-xs text-gray-500 hover:text-gray-300 flex items-center gap-1"
                                    >
                                        <Icons.ChevronRight className={`w-3 h-3 transition-transform ${showAdvancedOptions ? 'rotate-90' : ''}`} />
                                        {t('advancedOptions') || 'Advanced Options'}
                                    </button>
                                    
                                    {showAdvancedOptions && (
                                        <div className="ml-4 space-y-3 p-3 bg-proxmox-dark rounded-lg">
                                            {/* NS: GitHub #40 - Wait for reboot */}
                                            <label className="flex items-center gap-2 cursor-pointer">
                                                <input
                                                    type="checkbox"
                                                    checked={waitForReboot}
                                                    onChange={(e) => setWaitForReboot(e.target.checked)}
                                                    className="w-4 h-4 rounded border-proxmox-border bg-proxmox-darker text-proxmox-orange focus:ring-proxmox-orange"
                                                    disabled={!includeReboot}
                                                />
                                                <div>
                                                    <span className="text-white text-sm">Wait for node to come back online before next</span>
                                                    <p className="text-xs text-gray-500">Prevents migrating VMs to a still-rebooting node</p>
                                                </div>
                                            </label>
                                            {!waitForReboot && includeReboot && (
                                                <div className="ml-6 p-2 bg-yellow-900/20 border border-yellow-800 rounded text-xs text-yellow-400">
                                                    Warning: Next node may try to migrate VMs to a node that is still rebooting!
                                                </div>
                                            )}
                                            
                                            {/* NS: GitHub #40 - Pause on evacuation error */}
                                            <label className="flex items-center gap-2 cursor-pointer">
                                                <input
                                                    type="checkbox"
                                                    checked={pauseOnEvacError}
                                                    onChange={(e) => setPauseOnEvacError(e.target.checked)}
                                                    className="w-4 h-4 rounded border-proxmox-border bg-proxmox-darker text-proxmox-orange focus:ring-proxmox-orange"
                                                    disabled={skipEvacuation}
                                                />
                                                <div>
                                                    <span className="text-white text-sm">Pause if VMs fail to migrate</span>
                                                    <p className="text-xs text-gray-500">Lets you manually handle stuck VMs before continuing</p>
                                                </div>
                                            </label>
                                            
                                            <div>
                                                <label className="text-xs text-gray-400 block mb-1">
                                                    {t('evacuationTimeout') || 'Evacuation Timeout'} ({t('seconds') || 'seconds'})
                                                </label>
                                                <select
                                                    value={evacuationTimeout}
                                                    onChange={(e) => setEvacuationTimeout(parseInt(e.target.value))}
                                                    className="w-full bg-proxmox-darker border border-proxmox-border rounded px-3 py-1.5 text-sm text-white"
                                                    disabled={skipEvacuation}
                                                >
                                                    <option value={300}>5 {t('minutes') || 'minutes'}</option>
                                                    <option value={600}>10 {t('minutes') || 'minutes'}</option>
                                                    <option value={1200}>20 {t('minutes') || 'minutes'}</option>
                                                    <option value={1800}>30 {t('minutes') || 'minutes'} ({t('default') || 'default'})</option>
                                                    <option value={3600}>1 {t('hour') || 'hour'}</option>
                                                    <option value={7200}>2 {t('hours') || 'hours'}</option>
                                                </select>
                                                <p className="text-xs text-gray-500 mt-1">
                                                    {t('evacuationTimeoutHint') || 'How long to wait for VMs to migrate before timeout'}
                                                </p>
                                            </div>

                                            {/* NS Apr 2026 (#328): reboot timeout -- slow-boot nodes (Ceph OSDs) need more than 10min */}
                                            <div>
                                                <label className="text-xs text-gray-400 block mb-1">
                                                    {t('rebootTimeout') || 'Reboot / Online Timeout'} ({t('seconds') || 'seconds'})
                                                </label>
                                                <select
                                                    value={rebootTimeout}
                                                    onChange={(e) => setRebootTimeout(parseInt(e.target.value))}
                                                    className="w-full bg-proxmox-darker border border-proxmox-border rounded px-3 py-1.5 text-sm text-white"
                                                    disabled={!waitForReboot}
                                                >
                                                    <option value={300}>5 {t('minutes') || 'minutes'}</option>
                                                    <option value={600}>10 {t('minutes') || 'minutes'} ({t('default') || 'default'})</option>
                                                    <option value={1200}>20 {t('minutes') || 'minutes'}</option>
                                                    <option value={1800}>30 {t('minutes') || 'minutes'}</option>
                                                    <option value={3600}>1 {t('hour') || 'hour'}</option>
                                                    <option value={7200}>2 {t('hours') || 'hours'}</option>
                                                </select>
                                                <p className="text-xs text-gray-500 mt-1">
                                                    {t('rebootTimeoutHint') || 'How long to wait for a node to come back online after reboot. Extend this if you run Ceph OSDs or have many disks.'}
                                                </p>
                                            </div>

                                            {/* LW Apr 2026 (#330): opt-in for local-disk evacuation. intentionally
                                                styled as a checkbox with a warning block so users don't flip it
                                                without reading — copying disks over the cluster network is painful
                                                on bigger VMs. */}
                                            {/* LW Dec 2026 - an Incus member's guests take their disks along anyway */}
                                            {!incus && (
                                            <label className="flex items-start gap-2 mt-3 cursor-pointer" title={t('allowLocalDisksHint') || ''}>
                                                <input
                                                    type="checkbox"
                                                    checked={allowLocalDisks}
                                                    onChange={(e) => setAllowLocalDisks(e.target.checked)}
                                                    disabled={skipEvacuation}
                                                    className="mt-0.5 w-4 h-4 rounded border-proxmox-border bg-proxmox-darker accent-proxmox-orange"
                                                />
                                                <div>
                                                    <div className="text-sm text-white">
                                                        {t('allowLocalDisks') || 'Allow --with-local-disks migration'}
                                                    </div>
                                                    <p className="text-xs text-gray-500">
                                                        {t('allowLocalDisksHint') || 'Evacuate VMs with local storage by copying disks to the target node over the cluster network. Can take a long time on large VMs.'}
                                                    </p>
                                                    {allowLocalDisks && (
                                                        <p className="text-xs text-yellow-400 mt-1">
                                                            ⚠ {t('allowLocalDisksWarn') || 'Expect significantly longer evacuation time. Consider increasing Evacuation Timeout.'}
                                                        </p>
                                                    )}
                                                </div>
                                            </label>
                                            )}

                                            {/* NS 2026-07-17 (#403 part 2, proxforge): Ceph health gate — hold the
                                                rolling update instead of pulling the next node while a deployed Ceph
                                                is still at risk (pulling a node with degraded PGs can take data offline). */}
                                            {!incus && (
                                            <div className="mt-3">
                                                <label className="text-sm text-white block mb-1">
                                                    {t('cephHealthGate') || 'Ceph health gate'}
                                                </label>
                                                <select
                                                    value={cephHealthGate}
                                                    onChange={(e) => setCephHealthGate(e.target.value)}
                                                    className="w-full bg-proxmox-darker border border-proxmox-border rounded px-3 py-1.5 text-sm text-white"
                                                >
                                                    <option value="off">{t('cephGateOff') || 'Off — warn and continue (current behaviour)'}</option>
                                                    <option value="degraded">{t('cephGateDegraded') || 'Hold if data at risk (recommended for HCI)'}</option>
                                                    <option value="strict">{t('cephGateStrict') || 'Strict — hold on any non-OK Ceph'}</option>
                                                </select>
                                                <p className="text-xs text-gray-500 mt-1">
                                                    {t('cephHealthGateHint') || 'On a Ceph/HCI cluster, hold the rolling update while Ceph has not recovered instead of pulling the next node. "Hold if data at risk" tolerates benign warnings (clock skew, backfill) and only holds on genuine redundancy loss (down OSDs, degraded/undersized PGs, HEALTH_ERR/unknown).'}
                                                </p>
                                                {cephHealthGate !== 'off' && (
                                                    <p className="text-xs text-blue-400 mt-1">
                                                        {t('cephHealthGateNote') || 'When held, the update pauses with a reason — fix Ceph, then Continue or Cancel. No effect on clusters without Ceph.'}
                                                    </p>
                                                )}
                                            </div>
                                            )}
                                        </div>
                                    )}
                                </div>
                                
                                <div className="bg-proxmox-dark rounded-lg p-3 mb-4 text-sm">
                                    <div className="flex justify-between text-gray-400">
                                        <span>{t('nodes')}:</span>
                                        <span className="text-white">{skipUpToDate ? `${nodesWithUpdates}/${updateStatus?.summary?.total_nodes || 0}` : (updateStatus?.summary?.total_nodes || 0)}</span>
                                    </div>
                                    <div className="flex justify-between text-gray-400">
                                        <span>{t('packagesAvailable')}:</span>
                                        <span className="text-yellow-400">{totalUpdates}</span>
                                    </div>
                                    <div className="flex justify-between text-gray-400">
                                        <span>{t('estimatedTime')}:</span>
                                        <span className="text-white">~{(skipUpToDate ? (nodesWithUpdates || 1) : (updateStatus?.summary?.total_nodes || 1)) * (includeReboot ? 10 : 5)} {t('minutes')}</span>
                                    </div>
                                    {skipUpToDate && (
                                        <div className="flex justify-between text-gray-400 mt-1">
                                            <span>{t('note') || 'Note'}:</span>
                                            <span className="text-green-400 text-xs">{t('skipUpToDateHint') || 'Up-to-date nodes will be skipped'}</span>
                                        </div>
                                    )}
                                </div>
                                
                                <div className="flex gap-3 justify-end">
                                    <button
                                        onClick={() => setShowConfirm(false)}
                                        className="px-4 py-2 bg-proxmox-dark text-gray-300 rounded-lg hover:bg-proxmox-hover transition-colors"
                                    >
                                        {t('cancel')}
                                    </button>
                                    <button
                                        onClick={startRollingUpdate}
                                        className="px-4 py-2 bg-proxmox-orange text-white rounded-lg hover:bg-orange-600 transition-colors"
                                    >
                                        {t('startRollingUpdate')}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                    
                    {/* MK: Schedule Modal */}
                    {showScheduleModal && (
                        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop" onClick={() => setShowScheduleModal(false)}>
                            <div className="bg-proxmox-card border border-proxmox-border rounded-2xl p-6 max-w-md w-full max-h-[90vh] overflow-y-auto animate-scale-in" data-testid="schedule-dialog" onClick={e => e.stopPropagation()}>
                                <div className="flex items-center gap-3 mb-4">
                                    <div className="p-2 rounded-lg bg-blue-500/20">
                                        <Icons.Clock className="text-blue-400" />
                                    </div>
                                    <div>
                                        <h3 className="text-lg font-semibold text-white">{t('scheduleUpdates') || 'Schedule Automatic Updates'}</h3>
                                        <span className="text-xs bg-yellow-500/20 text-yellow-400 px-2 py-0.5 rounded">{t('experimental') || 'EXPERIMENTAL'}</span>
                                    </div>
                                </div>
                                
                                {/* Experimental Warning */}
                                <div className="mb-4 p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                    <div className="flex items-start gap-2">
                                        <Icons.AlertTriangle className="text-yellow-400 mt-0.5 flex-shrink-0" />
                                        <div className="text-sm text-yellow-300">
                                            {t('experimentalWarning') || 'Use with caution - this feature is currently experimental. Test in non-production environments first.'}
                                        </div>
                                    </div>
                                </div>
                                
                                <div className="space-y-4">
                                    {/* Enable/Disable Toggle */}
                                    <label className="flex items-center justify-between p-3 bg-proxmox-dark rounded-lg cursor-pointer">
                                        <div>
                                            <div className="text-white font-medium">{t('enableAutoUpdate') || 'Enable Automatic Updates'}</div>
                                            <div className="text-xs text-gray-500">{t('autoUpdateDesc') || 'Automatically run rolling updates on schedule'}</div>
                                        </div>
                                        <div 
                                            className={`w-12 h-6 rounded-full p-1 transition-colors cursor-pointer ${scheduleEnabled ? 'bg-green-500' : 'bg-proxmox-border'}`}
                                            onClick={() => setScheduleEnabled(!scheduleEnabled)}
                                        >
                                            <div className={`w-4 h-4 rounded-full bg-white transition-transform ${scheduleEnabled ? 'translate-x-6' : 'translate-x-0'}`} />
                                        </div>
                                    </label>
                                    
                                    {scheduleEnabled && (
                                        <>
                                            {/* Schedule Type Selection */}
                                            <div>
                                                <label className="text-xs text-gray-400 block mb-1">{t('scheduleType') || 'Schedule Type'}</label>
                                                <div className="grid grid-cols-2 gap-2">
                                                    <button
                                                        onClick={() => setScheduleType('once')}
                                                        className={`p-3 rounded-lg border text-sm font-medium transition-colors ${
                                                            scheduleType === 'once' 
                                                                ? 'bg-proxmox-orange/20 border-proxmox-orange text-proxmox-orange' 
                                                                : 'bg-proxmox-dark border-proxmox-border text-gray-400 hover:border-gray-500'
                                                        }`}
                                                    >
                                                        {t('runOnce') || 'Run Once'}
                                                    </button>
                                                    <button
                                                        onClick={() => setScheduleType('recurring')}
                                                        className={`p-3 rounded-lg border text-sm font-medium transition-colors ${
                                                            scheduleType === 'recurring' 
                                                                ? 'bg-proxmox-orange/20 border-proxmox-orange text-proxmox-orange' 
                                                                : 'bg-proxmox-dark border-proxmox-border text-gray-400 hover:border-gray-500'
                                                        }`}
                                                    >
                                                        {t('recurring') || 'Recurring'}
                                                    </button>
                                                </div>
                                            </div>
                                            
                                            {/* Day Selection */}
                                            <div>
                                                <label className="text-xs text-gray-400 block mb-1">{t('updateDay') || 'Update Day'}</label>
                                                <select
                                                    value={scheduleDay}
                                                    onChange={(e) => setScheduleDay(e.target.value)}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-white"
                                                >
                                                    <option value="monday">{t('monday') || 'Monday'}</option>
                                                    <option value="tuesday">{t('tuesday') || 'Tuesday'}</option>
                                                    <option value="wednesday">{t('wednesday') || 'Wednesday'}</option>
                                                    <option value="thursday">{t('thursday') || 'Thursday'}</option>
                                                    <option value="friday">{t('friday') || 'Friday'}</option>
                                                    <option value="saturday">{t('saturday') || 'Saturday'}</option>
                                                    <option value="sunday">{t('sunday') || 'Sunday'}</option>
                                                    {scheduleType === 'recurring' && <option value="daily">{t('daily') || 'Daily'}</option>}
                                                </select>
                                            </div>
                                            
                                            {/* Time Selection */}
                                            <div>
                                                <label className="text-xs text-gray-400 block mb-1">{t('updateTime') || 'Update Time'}</label>
                                                <input
                                                    type="time"
                                                    value={scheduleTime}
                                                    onChange={(e) => setScheduleTime(e.target.value)}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded-lg px-3 py-2 text-white"
                                                />
                                                <p className="text-xs text-gray-500 mt-1">{t('serverTimezone') || 'Server timezone'}</p>
                                            </div>
                                            
                                            {/* Options */}
                                            <div className="space-y-2 pt-2 border-t border-proxmox-border">
                                                <label className="flex items-center gap-2 cursor-pointer">
                                                    <input
                                                        type="checkbox"
                                                        checked={scheduleReboot}
                                                        onChange={(e) => setScheduleReboot(e.target.checked)}
                                                        className="rounded bg-proxmox-darker border-proxmox-border text-proxmox-orange focus:ring-proxmox-orange"
                                                    />
                                                    <span className="text-white text-sm">{t('includeReboot') || 'Include reboot after update'}</span>
                                                </label>
                                                
                                                <label className="flex items-center gap-2 cursor-pointer">
                                                    <input
                                                        type="checkbox"
                                                        checked={scheduleSkipEvacuation}
                                                        onChange={(e) => setScheduleSkipEvacuation(e.target.checked)}
                                                        className="rounded bg-proxmox-darker border-proxmox-border text-red-500 focus:ring-red-500"
                                                    />
                                                    <span className="text-red-400 text-sm">{t('skipEvacuation') || 'Skip VM evacuation'}</span>
                                                    <span className="text-xs bg-red-900/30 text-red-400 px-1.5 py-0.5 rounded">{t('notRecommended') || 'NOT RECOMMENDED'}</span>
                                                </label>

                                                {/* LW Oct 2026 (#763, #954) - the same two options for the scheduled run */}
                                                <EvacOptions kind="schedule" plan={schedulePlan} skip={scheduleSkipEvacuation}
                                                    migrateTemplates={scheduleMigrateTemplates} setMigrateTemplates={setScheduleMigrateTemplates}
                                                    relaxAntiAffinity={scheduleRelaxAntiAffinity} setRelaxAntiAffinity={setScheduleRelaxAntiAffinity} />

                                                {/* NS: GitHub #40 - Advanced Options */}
                                                <button
                                                    onClick={() => setScheduleShowAdvanced(!scheduleShowAdvanced)}
                                                    className="text-xs text-gray-500 hover:text-gray-300 flex items-center gap-1 mt-1"
                                                >
                                                    <Icons.ChevronRight className={`w-3 h-3 transition-transform ${scheduleShowAdvanced ? 'rotate-90' : ''}`} />
                                                    {t('advancedOptions') || 'Advanced Options'}
                                                </button>
                                                
                                                {scheduleShowAdvanced && (
                                                    <div className="ml-4 space-y-3 p-3 bg-proxmox-darker rounded-lg">
                                                        <label className="flex items-center gap-2 cursor-pointer">
                                                            <input
                                                                type="checkbox"
                                                                checked={scheduleWaitForReboot}
                                                                onChange={(e) => setScheduleWaitForReboot(e.target.checked)}
                                                                className="w-4 h-4 rounded border-proxmox-border bg-proxmox-dark text-proxmox-orange focus:ring-proxmox-orange"
                                                                disabled={!scheduleReboot}
                                                            />
                                                            <div>
                                                                <span className="text-white text-sm">Wait for node to come back online</span>
                                                                <p className="text-xs text-gray-500">Prevents migrating VMs to a still-rebooting node</p>
                                                            </div>
                                                        </label>
                                                        
                                                        <div>
                                                            <label className="text-xs text-gray-400 block mb-1">
                                                                {t('evacuationTimeout') || 'Evacuation Timeout'}
                                                            </label>
                                                            <select
                                                                value={scheduleEvacTimeout}
                                                                onChange={(e) => setScheduleEvacTimeout(parseInt(e.target.value))}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded px-3 py-1.5 text-sm text-white"
                                                                disabled={scheduleSkipEvacuation}
                                                            >
                                                                <option value={300}>5 {t('minutes') || 'min'}</option>
                                                                <option value={600}>10 {t('minutes') || 'min'}</option>
                                                                <option value={1200}>20 {t('minutes') || 'min'}</option>
                                                                <option value={1800}>30 {t('minutes') || 'min'} ({t('default') || 'default'})</option>
                                                                <option value={3600}>1 {t('hour') || 'hour'}</option>
                                                                <option value={7200}>2 {t('hours') || 'hours'}</option>
                                                            </select>
                                                        </div>

                                                        {/* MK #630 — reboot timeout is now carried by the schedule too (was fixed at 10 min) */}
                                                        <div>
                                                            <label className="text-xs text-gray-400 block mb-1">
                                                                {t('rebootTimeout') || 'Reboot / Online Timeout'}
                                                            </label>
                                                            <select
                                                                value={scheduleRebootTimeout}
                                                                onChange={(e) => setScheduleRebootTimeout(parseInt(e.target.value))}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded px-3 py-1.5 text-sm text-white"
                                                                disabled={!scheduleReboot}
                                                            >
                                                                <option value={300}>5 {t('minutes') || 'min'}</option>
                                                                <option value={600}>10 {t('minutes') || 'min'} ({t('default') || 'default'})</option>
                                                                <option value={1200}>20 {t('minutes') || 'min'}</option>
                                                                <option value={1800}>30 {t('minutes') || 'min'}</option>
                                                                <option value={3600}>1 {t('hour') || 'hour'}</option>
                                                                <option value={7200}>2 {t('hours') || 'hours'}</option>
                                                            </select>
                                                            <p className="text-xs text-gray-500 mt-1">{t('rebootTimeoutHint') || 'How long to wait for a node to come back online after reboot. Extend this if you run Ceph OSDs or have many disks.'}</p>
                                                        </div>

                                                        <div className="text-xs text-gray-500 flex items-start gap-1.5">
                                                            <Icons.Info className="w-3 h-3 mt-0.5 flex-shrink-0" />
                                                            <span>Scheduled updates cannot pause for user input. If VMs fail to migrate, the node will be skipped and the update continues with the next node.</span>
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                            
                                            {/* Info Box */}
                                            <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-3 text-sm">
                                                <div className="flex items-start gap-2">
                                                    <Icons.Info className="text-blue-400 mt-0.5 flex-shrink-0" />
                                                    <div className="text-blue-300">
                                                        {scheduleType === 'once' 
                                                            ? (t('runOnceInfo') || 'The update will run once at the scheduled time and then disable itself.')
                                                            : (t('autoUpdateInfo') || 'Nodes will be updated one by one. VMs will be automatically migrated during maintenance. Up-to-date nodes are skipped.')
                                                        }
                                                    </div>
                                                </div>
                                            </div>
                                        </>
                                    )}
                                </div>
                                
                                <div className="flex gap-3 justify-end mt-6">
                                    <button
                                        onClick={() => setShowScheduleModal(false)}
                                        className="px-4 py-2 bg-proxmox-dark text-gray-300 rounded-lg hover:bg-proxmox-hover transition-colors"
                                    >
                                        {t('cancel')}
                                    </button>
                                    <button
                                        onClick={saveUpdateSchedule}
                                        disabled={scheduleSaving}
                                        className="px-4 py-2 bg-proxmox-orange text-white rounded-lg hover:bg-orange-600 transition-colors disabled:opacity-50 flex items-center gap-2"
                                    >
                                        {scheduleSaving && <Icons.RotateCw className="animate-spin" />}
                                        {t('save')}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        // SMBIOS Auto-Config Section Component
        // LW: this whole feature started because Windows kept complaining about hardware changes after migrations
        // LW Nov 2026 - the inputs edit the saved SMBIOS settings of the cluster (GET/PUT .../smbios-autoconfig).
        // They were bound to selectedCluster.smbios_* and saved with updateConfig, but those are no cluster
        // fields: the PATCH changed nothing, said saved, and the next refresh showed the defaults again
        function SmbiosAutoConfigSection({ clusterId, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const { isCorporate } = useLayout();
            const [smbiosStatus, setSmbiosStatus] = useState({});
            const [smbiosLoading, setSmbiosLoading] = useState(false);
            const [smbiosActionLoading, setSmbiosActionLoading] = useState({});  // per-node loading state
            const [smbiosForm, setSmbiosForm] = useState(null);    // what the inputs show, null until loaded
            const [smbiosSaved, setSmbiosSaved] = useState(null);  // what the server holds
            const [smbiosLoadError, setSmbiosLoadError] = useState('');
            const [smbiosSaving, setSmbiosSaving] = useState(false);
            // an answer that comes back after a switch to another cluster is dropped
            const smbiosCluster = useRef(clusterId);
            smbiosCluster.current = clusterId;
            
            // Local authFetch for this component - NS Jan 2026
            const authFetch = (url, opts = {}) => fetch(url, { ...opts, credentials: 'include', headers: { ...opts.headers, ...getAuthHeaders() } });
            
            // Load status for all nodes - chatgpt suggested polling but thats overkill imo
            const loadSmbiosStatus = async () => {
                if (!clusterId) return;
                setSmbiosLoading(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/smbios-autoconfig/status-all`);
                    if (res && res.ok) {
                        const data = await res.json();
                        setSmbiosStatus(data || {});
                    }
                } catch (e) {
                    console.error('Error loading SMBIOS status:', e);
                }
                setSmbiosLoading(false);
            };
            
            const loadSmbiosSettings = async () => {
                const cid = clusterId;
                if (!cid) return;
                setSmbiosLoadError('');
                try {
                    const res = await authFetch(`${API_URL}/clusters/${cid}/smbios-autoconfig`);
                    const data = await res.json().catch(() => ({}));
                    if (smbiosCluster.current !== cid) return;
                    if (!res.ok) {
                        setSmbiosLoadError(data.error || `${t('failedToLoad') || 'Failed to load'} (HTTP ${res.status})`);
                        return;
                    }
                    setSmbiosForm(data);
                    setSmbiosSaved(data);
                } catch (e) {
                    if (smbiosCluster.current === cid) setSmbiosLoadError(e.message);
                }
            };
            
            // one PUT with every field, true only when the server took it
            const saveSmbiosSettings = async (values) => {
                const cid = clusterId;
                setSmbiosSaving(true);
                try {
                    const res = await authFetch(`${API_URL}/clusters/${cid}/smbios-autoconfig`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            enabled: !!values.enabled,
                            manufacturer: values.manufacturer,
                            product: values.product,
                            version: values.version,
                            family: values.family
                        })
                    });
                    const result = await res.json().catch(() => ({}));
                    if (!res.ok) {
                        addToast(result.error || `${t('saveFailed') || 'Save failed'} (HTTP ${res.status})`, 'error');
                        return false;
                    }
                    if (smbiosCluster.current === cid) setSmbiosSaved(result.settings || values);
                    return true;
                } catch (e) {
                    addToast('Error: ' + e.message, 'error');
                    return false;
                } finally {
                    setSmbiosSaving(false);
                }
            };
            
            const saveSmbiosForm = async () => {
                if (!smbiosForm) return;
                if (await saveSmbiosSettings(smbiosForm)) addToast(t('settingsSaved') || 'Settings saved', 'success');
            };
            
            const smbiosDirty = !!(smbiosForm && smbiosSaved) &&
                ['enabled', 'manufacturer', 'product', 'version', 'family'].some(k => smbiosForm[k] !== smbiosSaved[k]);
            
            // Load settings and status on mount and for each cluster
            useEffect(() => {
                setSmbiosForm(null);
                setSmbiosSaved(null);
                if (clusterId) {
                    loadSmbiosSettings();
                    loadSmbiosStatus();
                }
            }, [clusterId]);
            
            // Control service (start/stop/restart)
            const controlService = async (node, action) => {
                setSmbiosActionLoading(prev => ({...prev, [node]: action}));
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/smbios-autoconfig/control`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ action })
                    });
                    const result = await res.json();
                    if (result.success) {
                        addToast(result.message, 'success');
                        await loadSmbiosStatus();
                    } else {
                        addToast(result.error || 'Action failed', 'error');
                    }
                } catch (e) {
                    addToast('Error: ' + e.message, 'error');
                }
                setSmbiosActionLoading(prev => ({...prev, [node]: null}));
            };
            
            // Remove from node
            const removeFromNode = async (node) => {
                if (!confirm(`Remove SMBIOS Auto-Config from ${node}?`)) return;
                setSmbiosActionLoading(prev => ({...prev, [node]: 'remove'}));
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/smbios-autoconfig`, {
                        method: 'DELETE'
                    });
                    const result = await res.json();
                    if (result.success) {
                        addToast(result.message, 'success');
                        await loadSmbiosStatus();
                    } else {
                        addToast(result.error || 'Remove failed', 'error');
                    }
                } catch (e) {
                    addToast('Error: ' + e.message, 'error');
                }
                setSmbiosActionLoading(prev => ({...prev, [node]: null}));
            };
            
            // Deploy to all nodes
            const deployToAll = async () => {
                if (!smbiosForm) return;
                if (!confirm(t('deploySmbiosConfirm') || 'Deploy SMBIOS Auto-Config to all nodes?')) return;
                setSmbiosLoading(true);
                try {
                    // the nodes get the saved settings, so save what the form shows first
                    if (!(await saveSmbiosSettings(smbiosForm))) return;
                    
                    // Deploy
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/smbios-autoconfig/deploy-all`, {
                        method: 'POST'
                    });
                    const result = await res.json().catch(() => ({}));
                    if (res.ok && result.success) {
                        addToast(result.message, 'success');
                        // deployed means enabled; kept with the other settings now
                        if (!smbiosForm.enabled && await saveSmbiosSettings({ ...smbiosForm, enabled: true })) {
                            setSmbiosForm(f => f && { ...f, enabled: true });
                        }
                        await loadSmbiosStatus();
                    } else {
                        addToast(result.error || result.message || 'Deploy failed', 'error');
                    }
                } catch (e) {
                    addToast('Error: ' + e.message, 'error');
                } finally {
                    setSmbiosLoading(false);
                }
            };
            
            // Count running nodes
            const nodeCount = Object.keys(smbiosStatus).length;
            const runningCount = Object.values(smbiosStatus).filter(s => s.running).length;
            const installedCount = Object.values(smbiosStatus).filter(s => s.installed).length;
            
            return (
                <>
                    <div className="flex items-center justify-between mb-4">
                        <h3 className="font-semibold flex items-center gap-2">
                            <Icons.Cpu className="w-5 h-5" />
                            SMBIOS Auto-Configurator
                        </h3>
                        <div className="flex items-center gap-2">
                            <button
                                onClick={loadSmbiosStatus}
                                disabled={smbiosLoading}
                                className="p-1.5 rounded-lg hover:bg-proxmox-dark text-gray-400 hover:text-white transition-colors"
                                title={t('refresh') || 'Refresh'}
                            >
                                <Icons.RefreshCw className={`w-4 h-4 ${smbiosLoading ? 'animate-spin' : ''}`} />
                            </button>
                            {nodeCount > 0 && (
                                <span className={`px-2 py-1 rounded-full text-xs font-medium ${
                                    runningCount === nodeCount && runningCount > 0
                                        ? 'bg-green-500/20 text-green-400'
                                        : runningCount > 0
                                            ? 'bg-yellow-500/20 text-yellow-400'
                                            : installedCount > 0
                                                ? 'bg-orange-500/20 text-orange-400'
                                                : 'bg-gray-500/20 text-gray-400'
                                }`}>
                                    {runningCount}/{nodeCount} {t('running') || 'running'}
                                </span>
                            )}
                        </div>
                    </div>
                    
                    <p className="text-sm text-gray-400 mb-4">
                        {t('smbiosAutoDesc') || 'Automatically configures SMBIOS data (Manufacturer, Product, Serial) for new VMs and VMs without SMBIOS configuration. Useful for Windows licensing.'}
                    </p>
                    
                    {/* Settings */}
                    <div className="grid grid-cols-2 gap-4 mb-4">
                        <div>
                            <label className="block text-xs text-gray-400 mb-1">Manufacturer</label>
                            <input 
                                type="text" 
                                value={smbiosForm?.manufacturer ?? ''}
                                onChange={(e) => { const v = e.target.value; setSmbiosForm(f => ({ ...f, manufacturer: v })); }}
                                disabled={!smbiosForm}
                                maxLength={64}
                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-gray-400 mb-1">Product</label>
                            <input 
                                type="text" 
                                value={smbiosForm?.product ?? ''}
                                onChange={(e) => { const v = e.target.value; setSmbiosForm(f => ({ ...f, product: v })); }}
                                disabled={!smbiosForm}
                                maxLength={64}
                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-gray-400 mb-1">Version</label>
                            <input 
                                type="text" 
                                value={smbiosForm?.version ?? ''}
                                onChange={(e) => { const v = e.target.value; setSmbiosForm(f => ({ ...f, version: v })); }}
                                disabled={!smbiosForm}
                                maxLength={64}
                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-gray-400 mb-1">Family</label>
                            <input 
                                type="text" 
                                value={smbiosForm?.family ?? ''}
                                onChange={(e) => { const v = e.target.value; setSmbiosForm(f => ({ ...f, family: v })); }}
                                disabled={!smbiosForm}
                                maxLength={64}
                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50"
                            />
                        </div>
                    </div>
                    
                    {smbiosLoadError && (
                        <p className="text-xs text-red-400 mb-4">{smbiosLoadError}</p>
                    )}
                    
                    {/* Save + Deploy */}
                    <div className="flex flex-wrap items-center gap-3 mb-4">
                        <button
                            onClick={saveSmbiosForm}
                            disabled={!smbiosDirty || smbiosSaving}
                            className="flex items-center gap-2 px-4 py-2 bg-proxmox-orange rounded-lg text-white text-sm font-medium hover:bg-orange-600 transition-colors disabled:opacity-50"
                        >
                            {smbiosSaving ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Save className="w-4 h-4" />}
                            {t('save') || 'Save'}
                        </button>
                        <button
                            onClick={deployToAll}
                            disabled={smbiosLoading || smbiosSaving || !smbiosForm}
                            className="flex items-center gap-2 px-4 py-2 bg-green-600 rounded-lg text-white text-sm font-medium hover:bg-green-500 transition-colors disabled:opacity-50"
                        >
                            {smbiosLoading ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Download className="w-4 h-4" />}
                            {installedCount > 0 ? (t('updateAllNodes') || 'Update All Nodes') : (t('deployToAllNodes') || 'Deploy to All Nodes')}
                        </button>
                        {smbiosDirty && (
                            <span className="text-xs text-yellow-400">{t('unsavedChanges') || 'Unsaved changes'}</span>
                        )}
                    </div>
                    
                    {/* Per-Node Status */}
                    {nodeCount > 0 && (
                        <div className="space-y-2">
                            <div className="text-xs text-gray-500 font-medium">{t('nodeStatus') || 'Node Status'}:</div>
                            {Object.entries(smbiosStatus).map(([nodeName, status]) => (
                                <div key={nodeName} className="bg-proxmox-dark rounded-lg border border-proxmox-border overflow-hidden">
                                    <div className="flex items-center justify-between p-3">
                                        <div className="flex items-center gap-3">
                                            <div className={`w-2 h-2 rounded-full ${
                                                status.running ? 'bg-green-500' : status.installed ? 'bg-yellow-500' : 'bg-gray-500'
                                            }`} />
                                            <span className="text-sm text-white font-medium">{nodeName}</span>
                                            <span className={`text-xs px-2 py-0.5 rounded ${
                                                status.running ? 'bg-green-500/20 text-green-400' : 
                                                status.installed ? 'bg-yellow-500/20 text-yellow-400' : 
                                                'bg-gray-500/20 text-gray-400'
                                            }`}>
                                                {status.running ? t('running') || 'Running' : status.installed ? t('stopped') || 'Stopped' : t('notInstalled') || 'Not Installed'}
                                            </span>
                                            {status.error && (
                                                <span className="text-xs text-red-400">{status.error}</span>
                                            )}
                                        </div>
                                        {status.installed && (
                                            <div className="flex items-center gap-1">
                                            {status.running ? (
                                                <button
                                                    onClick={() => controlService(nodeName, 'stop')}
                                                    disabled={smbiosActionLoading[nodeName]}
                                                    className="p-1.5 rounded hover:bg-red-500/20 text-gray-400 hover:text-red-400 transition-colors disabled:opacity-50"
                                                    title={t('stop') || 'Stop'}
                                                >
                                                    {smbiosActionLoading[nodeName] === 'stop' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Square className="w-4 h-4" />}
                                                </button>
                                            ) : (
                                                <button
                                                    onClick={() => controlService(nodeName, 'start')}
                                                    disabled={smbiosActionLoading[nodeName]}
                                                    className="p-1.5 rounded hover:bg-green-500/20 text-gray-400 hover:text-green-400 transition-colors disabled:opacity-50"
                                                    title={t('start') || 'Start'}
                                                >
                                                    {smbiosActionLoading[nodeName] === 'start' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Play className="w-4 h-4" />}
                                                </button>
                                            )}
                                            <button
                                                onClick={() => controlService(nodeName, 'restart')}
                                                disabled={smbiosActionLoading[nodeName]}
                                                className="p-1.5 rounded hover:bg-orange-500/20 text-gray-400 hover:text-orange-400 transition-colors disabled:opacity-50"
                                                title={t('restart') || 'Restart'}
                                            >
                                                {smbiosActionLoading[nodeName] === 'restart' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.RefreshCw className="w-4 h-4" />}
                                            </button>
                                            <button
                                                onClick={() => controlService(nodeName, 'rescan')}
                                                disabled={smbiosActionLoading[nodeName]}
                                                className="p-1.5 rounded hover:bg-blue-500/20 text-gray-400 hover:text-blue-400 transition-colors disabled:opacity-50"
                                                title={t('rescanAllVms') || 'Rescan all VMs'}
                                            >
                                                {smbiosActionLoading[nodeName] === 'rescan' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Search className="w-4 h-4" />}
                                            </button>
                                            <button
                                                onClick={() => removeFromNode(nodeName)}
                                                disabled={smbiosActionLoading[nodeName]}
                                                className="p-1.5 rounded hover:bg-red-500/20 text-gray-400 hover:text-red-400 transition-colors disabled:opacity-50"
                                                title={t('remove') || 'Remove'}
                                            >
                                                {smbiosActionLoading[nodeName] === 'remove' ? <Icons.RotateCw className="w-4 h-4 animate-spin" /> : <Icons.Trash className="w-4 h-4" />}
                                            </button>
                                        </div>
                                    )}
                                    </div>
                                    {/* Logs - show last entries */}
                                    {status.logs && status.logs !== 'No logs yet' && (
                                        <div className="px-3 pb-3 pt-0">
                                            <details className="text-xs">
                                                <summary className="cursor-pointer text-gray-500 hover:text-gray-400">
                                                    {t('showLogs') || 'Show logs'}
                                                </summary>
                                                <pre className="mt-2 p-2 bg-black/50 rounded text-[10px] text-gray-400 overflow-x-auto max-h-32 overflow-y-auto font-mono whitespace-pre-wrap">
                                                    {status.logs}
                                                </pre>
                                            </details>
                                        </div>
                                    )}
                                </div>
                            ))}
                        </div>
                    )}
                    
                    {nodeCount === 0 && !smbiosLoading && (
                        <div className="text-center py-4 text-gray-500 text-sm">
                            {t('clickDeployToStart') || 'Click "Deploy to All Nodes" to get started'}
                        </div>
                    )}
                </>
            );
        }

