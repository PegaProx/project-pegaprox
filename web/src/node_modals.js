        // ═══════════════════════════════════════════════
        // PegaProx - Node Modals
        // NodeShell terminal, NodeModal, ConsoleModal
        // ═══════════════════════════════════════════════

        // LW Nov 2026 - linked mode: the console of another site's guest or node opens on this
        // instance's main port, which tunnels it to that site (api/federation_relay.py). null for a
        // cluster of this site, whose console sockets the callers build themselves
        function fedConsoleUrl(clusterId, params) {
            if (!String(clusterId || '').includes('~')) return null;
            const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            const q = new URLSearchParams({ cluster: clusterId, ...params }).toString();
            return `${proto}//${window.location.host}/api/federation/console?${q}`;
        }

        // JB Nov 2026 (#1381) - the cluster's node suffix wins over the address, as on the node cards
        function getNodeProxmoxUrl(nodeIp = '', nodeName = '', nodeUiSuffix = '') {
            if (!nodeName || (!(nodeIp || '').trim() && !(nodeUiSuffix || '').trim())) return null;
            return getProxmoxObjectUrl({ kind: 'node', name: nodeName, node_ip: nodeIp, node_ui_suffix: nodeUiSuffix });
        }

        // LW Oct 2026 (#1163) - the DNS read keeps why it failed. Mapped to {} like the other
        // system reads, a refused read looked like a node without DNS, with a form that would
        // have saved the blanks over the real servers. { dns: null } is a failed read, dnsError
        // the server's reason ('' when the request got no answer at all).
        async function readNodeDns(res) {
            const body = res ? await res.json().catch(() => null) : null;
            if (res && res.ok && body && typeof body === 'object' && !Array.isArray(body)) return { dns: body, dnsError: null };
            const said = body && typeof body.error === 'string' ? body.error : '';
            return { dns: null, dnsError: said || (res ? `HTTP ${res.status}` : '') };
        }

        // LW Nov 2026 - PVE answers disks/lvm as a tree, { leaf, children: [{ name, size, free,
        // children: [pv...] }] }, and every reader here wants a list of { vg, size, free }. Read
        // as a list it was always empty: no volume group in either layout and none to pick when
        // creating a thin pool.
        function nodeLvmVgs(raw) {
            if (Array.isArray(raw)) return raw;
            const kids = raw && typeof raw === 'object' && Array.isArray(raw.children) ? raw.children : [];
            return kids.filter(vg => vg && typeof vg === 'object')
                .map(vg => ({ vg: vg.name, size: vg.size, free: vg.free, pvs: Array.isArray(vg.children) ? vg.children : [] }));
        }

        // disks/lvmthin carries used and lv_size in bytes (metadata_used / metadata_size beside them);
        // usage is the share of the data used, in percent, left out when the read has no numbers
        function nodeThinPools(raw) {
            if (!Array.isArray(raw)) return [];
            return raw.map(tp => {
                if (!tp || typeof tp !== 'object') return tp;
                const used = Number(tp.used), size = Number(tp.lv_size);
                const usage = size > 0 && Number.isFinite(used) && tp.used !== null && tp.used !== '' ? Math.round(used / size * 1000) / 10 : undefined;
                return usage === undefined ? tp : { ...tp, usage };
            });
        }

        // Node Shell Terminal Component using xterm.js with SSH
        function NodeShellTerminal({ node, clusterId, addToast, onStatus }) {
            const { t } = useTranslation();
            const terminalRef = useRef(null);
            const initRef = useRef(false);
            const [status, setStatus] = useState('loading');
            const [showLogin, setShowLogin] = useState(false);
            const [nodeInfo, setNodeInfo] = useState({});
            const [sshPort, setSshPort] = useState(null);
            // LW Oct 2026 (#1143) - no host here any more: the server logs in on the node's
            // own address and ignored a typed one anyway, the dialog only shows it
            const [credentials, setCredentials] = useState({ 
                username: 'root', 
                password: '',
                privateKey: '',
                authMethod: 'password',  // 'password' or 'key'
            });
            const wsRef = useRef(null);
            const termRef = useRef(null);
            const statusRef = useRef('loading');
            const { sessionId } = useAuth();

            // Keep statusRef in sync
            useEffect(() => {
                statusRef.current = status;
            }, [status]);

            // LW Nov 2026 - Corporate Redesigned's bar above the terminal shows the session's state, where it
            // logs in and as whom (CrNodeShell, cr_nodemisc.js); nothing else passes onStatus
            const sentUserRef = useRef('');
            useEffect(() => {
                if (onStatus) onStatus({ status, ip: nodeInfo.ip || '', port: sshPort, user: sentUserRef.current });
            }, [status, nodeInfo.ip, sshPort]);

            // NS May 2026 — staging area for credentials submitted before the
            // WS finished opening. Air-gap users hit this when the dialog
            // shows up before the handshake (which is now intentional).
            const pendingCredsRef = useRef(null);

            const _flushAuth = (authData) => {
                if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
                    wsRef.current.send(JSON.stringify(authData));
                    pendingCredsRef.current = null;
                    setShowLogin(false);
                    setStatus('connecting');
                    if (termRef.current) {
                        const method = authData.privateKey ? '(SSH Key)' : '';
                        termRef.current.write(`\r\n${t('shellConnectingAs')} ${authData.username}@${authData.host || node} ${method}...\r\n`);
                    }
                    return true;
                }
                return false;
            };

            const sendCredentials = () => {
                sentUserRef.current = credentials.username || '';
                const authData = {
                    username: credentials.username,
                    password: credentials.authMethod === 'password' ? credentials.password : '',
                    privateKey: credentials.authMethod === 'key' ? credentials.privateKey : '',
                    host: nodeInfo.ip || '',
                };
                // If WS already open, send now. Otherwise queue and let the
                // onopen handler flush as soon as the handshake completes.
                if (!_flushAuth(authData)) {
                    pendingCredsRef.current = authData;
                    if (termRef.current) {
                        termRef.current.write(`\r\n\x1b[33m${t('waitingForWsConnection')}\x1b[0m\r\n`);
                    }
                    setStatus('connecting');
                    setShowLogin(false);
                }
            };

            useEffect(() => {
                if (initRef.current) return;
                initRef.current = true;
                
                if (!terminalRef.current) return;

                let term = null;
                let ws = null;
                let fitAddon = null;
                let cleanup = false;
                let handleResize = null;
                let boxWatch = null;

                const loadTerminal = async () => {
                    try {
                        // LW May 2026 — local-first xterm assets; CDN fallback only when air-gap is off
                        const _airGap = (() => {
                            try { return localStorage.getItem('pegaprox-air-gap') === '1'; }
                            catch (_) { return false; }
                        })();

                        if (!document.getElementById('xterm-css')) {
                            const link = document.createElement('link');
                            link.id = 'xterm-css';
                            link.rel = 'stylesheet';
                            link.href = '/static/css/xterm.min.css';
                            link.onerror = () => {
                                if (_airGap) { console.error('[air-gap] xterm css missing; refusing CDN'); return; }
                                link.href = 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css';
                            };
                            document.head.appendChild(link);
                        }

                        if (!window.Terminal) {
                            await new Promise((resolve, reject) => {
                                const script = document.createElement('script');
                                script.src = '/static/js/xterm.min.js';
                                script.onload = resolve;
                                script.onerror = () => {
                                    if (_airGap) {
                                        console.error('[air-gap] xterm.js missing; refusing CDN');
                                        reject(new Error('xterm missing in air-gap mode'));
                                        return;
                                    }
                                    script.src = 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js';
                                    if (SRI_HASHES['xterm@5.3.0']) {
                                        script.integrity = SRI_HASHES['xterm@5.3.0'];
                                        script.crossOrigin = 'anonymous';
                                    }
                                    script.onload = resolve;
                                    script.onerror = reject;
                                };
                                document.head.appendChild(script);
                            });
                        }

                        if (!window.FitAddon) {
                            await new Promise((resolve, reject) => {
                                const script = document.createElement('script');
                                script.src = '/static/js/xterm-addon-fit.min.js';
                                script.onload = resolve;
                                script.onerror = () => {
                                    if (_airGap) {
                                        console.error('[air-gap] xterm-addon-fit missing; refusing CDN');
                                        reject(new Error('xterm-addon-fit missing in air-gap mode'));
                                        return;
                                    }
                                    script.src = 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js';
                                    if (SRI_HASHES['xterm-addon-fit@0.8.0']) {
                                        script.integrity = SRI_HASHES['xterm-addon-fit@0.8.0'];
                                        script.crossOrigin = 'anonymous';
                                    }
                                    script.onload = resolve;
                                    script.onerror = reject;
                                };
                                document.head.appendChild(script);
                            });
                        }

                        if (cleanup) return;

                        // Create terminal
                        term = new window.Terminal({
                            cursorBlink: true,
                            fontSize: 14,
                            fontFamily: 'Menlo, Monaco, "Courier New", monospace',
                            theme: {
                                background: '#1a1a2e',
                                foreground: '#e4e4e7',
                                cursor: '#e4e4e7',
                            }
                        });
                        termRef.current = term;

                        fitAddon = new window.FitAddon.FitAddon();
                        term.loadAddon(fitAddon);
                        term.open(terminalRef.current);
                        // not on a terminal the tab already disposed again (fit throws there)
                        setTimeout(() => !cleanup && fitAddon && fitAddon.fit(), 50);  // idk why 50ms but it works

                        setStatus('connecting');
                        term.write(`${t('connectingToServer')}\r\n`);
                        
                        // First, try to get the node IP via API
                        let nodeIp = '';
                        try {
                            term.write(`${t('nodeShellIpLookup')}\r\n`);
                            const ipResponse = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ip`, { credentials: 'include', headers: { 'X-Session-ID': sessionId }
                            });
                            if (ipResponse.ok) {
                                const ipData = await ipResponse.json();
                                // the connection host stands in there when the node's own
                                // address is unknown, and the shell does not open on it (#1143)
                                nodeIp = /_fallback$/.test(ipData.source || '') ? '' : (ipData.ip || '');
                                if (nodeIp) {
                                    term.write(`${incusT(t, 'nodeShellIpFound', { ip: nodeIp, source: ipData.source })}\r\n`);
                                }
                            }
                        } catch (e) {
                            console.log('Could not fetch node IP:', e);
                            term.write(`\x1b[33m${t('ipFetchFailed')}: ${e.message}\x1b[0m\r\n`);
                        }

                        // NS May 2026 — show the SSH auth dialog as soon as we
                        // know (or fail to know) the node IP, NOT when the
                        // WebSocket sends `need_credentials`. Air-gap deployments
                        // were hitting silent WS handshake failures (back then a
                        // self-signed cert on a port of its own, or a reverse proxy
                        // not forwarding it) - the prior flow gated
                        // the form on a server message that never arrived, so
                        // the user just saw a blank terminal with no way to
                        // enter credentials. Proactive form ⇒ always visible.
                        setNodeInfo({ node, ip: nodeIp || '' });
                        setShowLogin(true);
                        setStatus('login');

                        // NS: Mar 2026 - get short-lived WS token instead of exposing session in URL
                        let wsToken = '';
                        try {
                            const tokenResp = await fetch(`${API_URL}/ws/token`, { method: 'POST', credentials: 'include', headers: { 'X-Session-ID': sessionId } });
                            if (tokenResp.ok) {
                                const tokenData = await tokenResp.json();
                                wsToken = tokenData.token;
                            }
                        } catch(e) {
                            console.warn('WS token fetch failed, falling back');
                        }
                        // LW Oct 2026 (#1143) - closed while the two lookups ran: open no session
                        // that nothing shows and nothing closes
                        if (cleanup) return;

                        // LW Nov 2026 - the shell is a socket of the page's own address, port and all:
                        // the SSH console server on port+2 is gone
                        const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                        const sshPortNum = parseInt(window.location.port) || (window.location.protocol === 'https:' ? 443 : 80);
                        setSshPort(sshPortNum);
                        // no ?ip= any more: the server resolves the node and would not take one (#1143)
                        const wsUrl = fedConsoleUrl(clusterId, { token: wsToken, kind: 'shell', node })
                            || `${wsProtocol}//${window.location.host}/api/clusters/${clusterId}/nodes/${node}/shellws?token=${encodeURIComponent(wsToken)}`;
                        
                        term.write(`${t('connectingWs')}...\r\n`);
                        // NS: Mar 2026 - don't log wsUrl, contains session token
                        
                        ws = new WebSocket(wsUrl);
                        wsRef.current = ws;
                        
                        ws.onopen = () => {
                            console.log('SSH WebSocket connected');
                            term.write(`${t('wsConnected')}\r\n`);
                            // NS May 2026 — if the user already submitted creds
                            // while we were still handshaking, send them now.
                            if (pendingCredsRef.current) {
                                _flushAuth(pendingCredsRef.current);
                            }
                        };

                        ws.onmessage = (event) => {
                            const data = event.data;
                            
                            // Check for JSON status messages
                            if (typeof data === 'string') {
                                // Try to parse as JSON
                                if (data.startsWith('{')) {
                                    try {
                                        const msg = JSON.parse(data);
                                        // console.log('ws msg:', msg);  // very spammy
                                        
                                        if (msg.status === 'need_credentials') {
                                            // NS May 2026 — dialog may already be visible (we open
                                            // it proactively after IP fetch). Refresh metadata.
                                            // LW Oct 2026 (#1143) - the server's address is the
                                            // one the shell logs in at, so it replaces ours
                                            setNodeInfo({ node: msg.node, ip: msg.ip || '' });
                                            setShowLogin(true);
                                            setStatus('login');
                                            return;
                                        } else if (msg.status === 'connecting') {
                                            term.write(`${t('sshConnecting')}\r\n`);
                                            return;
                                        } else if (msg.status === 'connected') {
                                            setStatus('connected');
                                            statusRef.current = 'connected';
                                            term.clear();
                                            // the PTY starts at 120x40, tell it the real size
                                            if (handleResize) handleResize();
                                            return;
                                        } else if (msg.status === 'error') {
                                            term.write(`\r\n\x1b[31m${msg.message}\x1b[0m\r\n`);
                                            // a refusal before the login (no address for the node, say)
                                            // stays readable instead of under the open dialog
                                            setShowLogin(false);
                                            setStatus('error');
                                            // Show login again on auth failure
                                            if (msg.message.includes('Login') || msg.message.includes('auth') || msg.message.includes('Host')) {
                                                setTimeout(() => {
                                                    setShowLogin(true);
                                                    setStatus('login');
                                                }, 1500);
                                            }
                                            return;
                                        }
                                    } catch (e) {
                                        // Not valid JSON, write to terminal
                                        term.write(data);
                                    }
                                } else {
                                    // Regular string data
                                    term.write(data);
                                }
                            } else if (data instanceof ArrayBuffer) {
                                term.write(new TextDecoder().decode(data));
                            } else if (data instanceof Blob) {
                                data.arrayBuffer().then(buf => {
                                    term.write(new TextDecoder().decode(buf));
                                });
                            }
                        };

                        ws.onerror = (err) => {
                            console.error('WebSocket error:', err);
                            if (!cleanup) {
                                // same origin as the page: no certificate of another port to accept
                                const errorTitle = t('wsConnectionFailed');
                                const checkLogs = t('checkServerLogs');
                                
                                term.write('\r\n\x1b[31m═══════════════════════════════════════════\x1b[0m\r\n');
                                term.write(`\x1b[31m  ${errorTitle}\x1b[0m\r\n`);
                                term.write('\x1b[31m═══════════════════════════════════════════\x1b[0m\r\n\r\n');
                                term.write(`\x1b[90m${checkLogs}\x1b[0m\r\n`);
                                setStatus('error');
                            }
                        };

                        ws.onclose = (event) => {
                            console.log('WebSocket closed:', event.code, event.reason);
                            if (!cleanup) {
                                // Different messages based on close code
                                let msg = t('connectionClosed');
                                if (event.code === 1006) {
                                    msg = t('connectionLostUnexpected');
                                } else if (event.code === 1011) {
                                    msg = 'Server-Fehler';
                                } else if (event.reason) {
                                    msg = event.reason;
                                }
                                term.write(`\r\n\x1b[33m${msg}\x1b[0m\r\n`);
                                term.write(`\x1b[90m(${t('switchTabToReconnect') || 'Switch tab and back to reconnect'})\x1b[0m\r\n`);
                                setStatus('disconnected');
                            }
                        };

                        // Terminal input -> WebSocket (only when connected)
                        term.onData((data) => {
                            if (ws && ws.readyState === WebSocket.OPEN && statusRef.current === 'connected') {
                                ws.send(data);
                            }
                        });

                        // handle resize
                        // LW Oct 2026 (#1143) - also when only the box changes: fullscreen of the
                        // panel around it resizes no window. The PTY hears of a new size once.
                        let sentSize = '';
                        handleResize = () => {
                            if (fitAddon && term) {
                                try { fitAddon.fit(); } catch (e) { return; }
                                const size = `${term.cols}x${term.rows}`;
                                if (ws && ws.readyState === WebSocket.OPEN && statusRef.current === 'connected' && size !== sentSize) {
                                    sentSize = size;
                                    ws.send(JSON.stringify({
                                        type: 'resize',
                                        cols: term.cols,
                                        rows: term.rows
                                    }));
                                }
                            }
                        };
                        window.addEventListener('resize', handleResize);
                        if (window.ResizeObserver && terminalRef.current) {
                            boxWatch = new ResizeObserver(() => handleResize && handleResize());
                            boxWatch.observe(terminalRef.current);
                        }

                    } catch (err) {
                        console.error('Terminal error:', err);
                        setStatus('error');
                    }
                };

                loadTerminal();

                return () => {
                    cleanup = true;
                    if (handleResize) window.removeEventListener('resize', handleResize);
                    handleResize = null;
                    if (boxWatch) boxWatch.disconnect();
                    if (ws) ws.close();
                    if (term) term.dispose();
                };
            }, [node, clusterId]);

            return(
                <div className="w-full h-full relative">
                    <div ref={terminalRef} className="w-full h-full" />
                    
                    {/* Loading overlay */}
                    {status === 'loading' && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/80">
                            <div className="text-center">
                                <div className="animate-spin w-8 h-8 border-2 border-proxmox-orange border-t-transparent rounded-full mx-auto mb-2"></div>
                                <span className="text-gray-400">Lade Terminal...</span>
                            </div>
                        </div>
                    )}
                    
                    {/* Login form overlay - use fixed for reliable centering */}
                    {showLogin && (
                        <div data-shell-login className="fixed inset-0 flex items-center justify-center bg-black/90 z-[100] p-4">
                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6 w-full max-w-md shadow-2xl max-h-[85vh] overflow-y-auto">
                                <h3 className="text-white font-semibold mb-4 flex items-center gap-2">
                                    <Icons.Terminal />
                                    SSH Login - {nodeInfo.node}
                                </h3>
                                
                                {/* Host/IP - LW Oct 2026 (#1143) shown, not chosen: the server
                                    opens the shell on the node's own address */}
                                <div className="mb-4">
                                    <label className="block text-gray-400 text-sm mb-1">
                                        Host / IP
                                    </label>
                                    <input
                                        type="text"
                                        value={nodeInfo.ip || ''}
                                        readOnly
                                        data-shell-host
                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-400 focus:outline-none font-mono cursor-default"
                                        placeholder={t('nodeShellAddressFromServer')}
                                    />
                                </div>
                                
                                {/* Auth method tabs */}
                                <div className="flex mb-4 bg-proxmox-dark rounded-lg p-1">
                                    <button
                                        onClick={() => setCredentials({...credentials, authMethod: 'password'})}
                                        className={`flex-1 py-2 px-3 rounded-md text-sm font-medium transition-colors ${
                                            credentials.authMethod === 'password'
                                                ? 'bg-proxmox-orange text-white'
                                                : 'text-gray-400 hover:text-white'
                                        }`}
                                    >
                                        <Icons.Key className="inline w-4 h-4 mr-1" />
                                        Password
                                    </button>
                                    <button
                                        onClick={() => setCredentials({...credentials, authMethod: 'key'})}
                                        className={`flex-1 py-2 px-3 rounded-md text-sm font-medium transition-colors ${
                                            credentials.authMethod === 'key'
                                                ? 'bg-proxmox-orange text-white'
                                                : 'text-gray-400 hover:text-white'
                                        }`}
                                    >
                                        <Icons.FileKey className="inline w-4 h-4 mr-1" />
                                        SSH Key
                                    </button>
                                </div>
                                
                                <div className="space-y-3">
                                    <div>
                                        <label className="block text-gray-400 text-sm mb-1">Username</label>
                                        <input
                                            type="text"
                                            value={credentials.username}
                                            onChange={(e) => setCredentials({...credentials, username: e.target.value})}
                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:border-proxmox-orange focus:outline-none"
                                            placeholder="root"
                                        />
                                    </div>
                                    
                                    {credentials.authMethod === 'password' ? (
                                        <div>
                                            <label className="block text-gray-400 text-sm mb-1">Password</label>
                                            <input
                                                type="password"
                                                value={credentials.password}
                                                onChange={(e) => setCredentials({...credentials, password: e.target.value})}
                                                onKeyDown={(e) => e.key === 'Enter' && credentials.password && sendCredentials()}
                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:border-proxmox-orange focus:outline-none"
                                                placeholder="••••••••"
                                            />
                                        </div>
                                    ) : (
                                        <>
                                            <div>
                                                <label className="block text-gray-400 text-sm mb-1">
                                                    Private Key
                                                    <span className="text-gray-500 ml-1 text-xs">(id_rsa, id_ed25519, etc.)</span>
                                                </label>
                                                
                                                {/* File upload area */}
                                                <div 
                                                    className="mb-2 border-2 border-dashed border-proxmox-border rounded-lg p-4 text-center cursor-pointer hover:border-proxmox-orange transition-colors"
                                                    onClick={() => document.getElementById('ssh-key-file-input').click()}
                                                    onDragOver={(e) => { e.preventDefault(); e.currentTarget.classList.add('border-proxmox-orange'); }}
                                                    onDragLeave={(e) => { e.preventDefault(); e.currentTarget.classList.remove('border-proxmox-orange'); }}
                                                    onDrop={(e) => {
                                                        e.preventDefault();
                                                        e.currentTarget.classList.remove('border-proxmox-orange');
                                                        const file = e.dataTransfer.files[0];
                                                        if (file) {
                                                            const reader = new FileReader();
                                                            reader.onload = (ev) => setCredentials({...credentials, privateKey: ev.target.result});
                                                            reader.readAsText(file);
                                                        }
                                                    }}
                                                >
                                                    <div className="w-8 h-8 mx-auto mb-2 text-gray-500">
                                                        <svg className="w-full h-full" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12" />
                                                        </svg>
                                                    </div>
                                                    <span className="text-gray-400 text-sm">{t('dropKeyFileHere') || 'Drop key file here or click'}</span>
                                                    <input
                                                        id="ssh-key-file-input"
                                                        type="file"
                                                        className="hidden"
                                                        onChange={(e) => {
                                                            const file = e.target.files[0];
                                                            if (file) {
                                                                const reader = new FileReader();
                                                                reader.onload = (ev) => setCredentials({...credentials, privateKey: ev.target.result});
                                                                reader.readAsText(file);
                                                            }
                                                        }}
                                                    />
                                                </div>
                                                
                                                {/* Textarea for paste/edit */}
                                                <textarea
                                                    value={credentials.privateKey}
                                                    onChange={(e) => setCredentials({...credentials, privateKey: e.target.value})}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:border-proxmox-orange focus:outline-none font-mono text-xs resize-y"
                                                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAA...&#10;-----END OPENSSH PRIVATE KEY-----"
                                                    rows={8}
                                                    style={{minHeight: '120px'}}
                                                />
                                                {credentials.privateKey && (
                                                    <p className="text-xs text-green-400 mt-1">
                                                        ✓ {t('keyLoaded') || 'Key loaded'} ({credentials.privateKey.split('\n').length} {t('lines') || 'lines'})
                                                    </p>
                                                )}
                                            </div>
                                            <div>
                                                <label className="block text-gray-400 text-sm mb-1">
                                                    {t('keyPassphrase') || 'Key Passphrase'} <span className="text-gray-500">({t('optional') || 'optional'})</span>
                                                </label>
                                                <input
                                                    type="password"
                                                    value={credentials.password}
                                                    onChange={(e) => setCredentials({...credentials, password: e.target.value})}
                                                    onKeyDown={(e) => e.key === 'Enter' && credentials.privateKey && sendCredentials()}
                                                    className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white focus:border-proxmox-orange focus:outline-none"
                                                    placeholder={t('ifKeyEncrypted') || 'If key is encrypted...'}
                                                />
                                            </div>
                                        </>
                                    )}
                                    
                                    <div className="flex gap-2 pt-2">
                                        <button
                                            onClick={() => {
                                                setShowLogin(false);
                                                setStatus('disconnected');
                                                if (wsRef.current) wsRef.current.close();
                                                if (termRef.current) termRef.current.write('\r\n\x1b[33mCancelled\x1b[0m\r\n');
                                            }}
                                            className="flex-1 py-2 bg-gray-600 text-white rounded-lg hover:bg-gray-500 transition-colors"
                                        >
                                            {t('cancel') || 'Cancel'}
                                        </button>
                                        <button
                                            onClick={sendCredentials}
                                            disabled={credentials.authMethod === 'password' ? !credentials.password : !credentials.privateKey}
                                            className="flex-1 py-2 bg-proxmox-orange text-white rounded-lg hover:bg-orange-600 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                                        >
                                            {t('connect') || 'Connect'}
                                        </button>
                                    </div>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        // LW Oct 2026 (#1143) - the node shell tab with its fullscreen. Fullscreen used to mount
        // a second NodeShellTerminal on top: a second WebSocket and SSH login, the credentials
        // asked again, no scrollback, and the first session left open underneath. Now the one
        // terminal's box fills the window, as that overlay did, and the terminal refits itself
        // to it (ResizeObserver). Not the browser's fullscreen: that keeps Escape for itself,
        // and a shell needs it (vim, less). Escape stays the shell's, the button leaves.
        function NodeShellPanel({ node, clusterId, addToast }) {
            const { t } = useTranslation();
            const [full, setFull] = useState(false);

            // same tree in both states, so React keeps the terminal and its session
            return (
                <div data-node-shell={full ? 'window' : 'tab'}
                    className={full ? 'fixed inset-0 z-[70] bg-black flex flex-col' : 'h-full flex flex-col'}>
                    <div className={full ? 'flex items-center justify-between px-4 py-2 bg-proxmox-dark border-b border-proxmox-border' : 'flex items-center justify-between mb-4'}>
                        <div className="flex items-center gap-3">
                            <Icons.Terminal />
                            <span className="text-white font-medium">{full ? `${node} - Shell` : 'Node Shell'}</span>
                        </div>
                        <button
                            onClick={() => setFull(f => !f)}
                            data-node-shell-toggle
                            title={full ? t('exitFullscreen') : t('fullscreen')}
                            className="flex items-center gap-2 px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-300 hover:text-white text-sm"
                        >
                            {full ? <Icons.Minimize /> : <Icons.Maximize />}
                            {full ? t('exitFullscreen') : t('fullscreen')}
                        </button>
                    </div>
                    <div className={full ? 'flex-1 bg-black overflow-hidden' : 'flex-1 bg-black rounded-lg border border-proxmox-border overflow-hidden min-h-[400px]'}
                        style={full ? { minHeight: 0 } : undefined}>
                        <NodeShellTerminal node={node} clusterId={clusterId} addToast={addToast} />
                    </div>
                </div>
            );
        }

        // NS May 2026 — Proxmox termproxy terminal (xterm.js native).
        // Connects directly via PVE's built-in termproxy — no second SSH login.
        // The PegaProx session is already authorized to act as the cluster
        // user, so the backend WS proxy fetches a termproxy ticket and does
        // the `user:ticket\n` handshake on our behalf.
        //
        // Wire protocol:
        //   client → server: raw xterm input as text
        //                    {type:'resize',cols,rows} as JSON for resize
        //   server → client: raw TTY bytes (already framed by PVE → server)
        //                    {status:'connected'|'error', ...} for control
        function PveTermProxyTerminal({ vm, clusterId, addToast }) {
            const { t } = useTranslation();
            const containerRef = useRef(null);
            const initRef = useRef(false);
            const [status, setStatus] = useState('loading');
            const wsRef = useRef(null);
            const termRef = useRef(null);
            const { sessionId } = useAuth();

            useEffect(() => {
                if (initRef.current || !containerRef.current) return;
                initRef.current = true;
                // LW Dec 2026 - closed means closed: the resize listener goes with the terminal (each
                // closed one kept its listener, the disposed xterm and its scrollback until a reload),
                // and a terminal closed while it still connects opens no socket afterwards
                let term = null, ws = null, fitAddon = null, cleanup = false, handleResize = null;

                const _airGap = (() => {
                    try { return localStorage.getItem('pegaprox-air-gap') === '1'; }
                    catch (_) { return false; }
                })();

                const loadXterm = async () => {
                    if (!document.getElementById('xterm-css')) {
                        const link = document.createElement('link');
                        link.id = 'xterm-css'; link.rel = 'stylesheet';
                        link.href = '/static/css/xterm.min.css';
                        link.onerror = () => {
                            if (!_airGap) link.href = 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css';
                        };
                        document.head.appendChild(link);
                    }
                    if (!window.Terminal) {
                        await new Promise((res, rej) => {
                            const s = document.createElement('script');
                            s.src = '/static/js/xterm.min.js';
                            s.onload = res;
                            s.onerror = () => {
                                if (_airGap) { rej(new Error('xterm missing in air-gap mode')); return; }
                                s.src = 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js';
                                if (SRI_HASHES['xterm@5.3.0']) {
                                    s.integrity = SRI_HASHES['xterm@5.3.0'];
                                    s.crossOrigin = 'anonymous';
                                }
                                s.onload = res; s.onerror = rej;
                            };
                            document.head.appendChild(s);
                        });
                    }
                    if (!window.FitAddon) {
                        await new Promise((res, rej) => {
                            const s = document.createElement('script');
                            s.src = '/static/js/xterm-addon-fit.min.js';
                            s.onload = res;
                            s.onerror = () => {
                                if (_airGap) { rej(new Error('xterm-addon-fit missing in air-gap mode')); return; }
                                s.src = 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js';
                                if (SRI_HASHES['xterm-addon-fit@0.8.0']) {
                                    s.integrity = SRI_HASHES['xterm-addon-fit@0.8.0'];
                                    s.crossOrigin = 'anonymous';
                                }
                                s.onload = res; s.onerror = rej;
                            };
                            document.head.appendChild(s);
                        });
                    }
                };

                const start = async () => {
                    try {
                        await loadXterm();
                        if (cleanup) return;

                        term = new window.Terminal({
                            cursorBlink: true,
                            fontSize: 14,
                            fontFamily: 'Menlo, Monaco, "Courier New", monospace',
                            theme: { background: '#1a1a2e', foreground: '#e4e4e7', cursor: '#e4e4e7' },
                        });
                        termRef.current = term;
                        fitAddon = new window.FitAddon.FitAddon();
                        term.loadAddon(fitAddon);
                        term.open(containerRef.current);
                        setTimeout(() => fitAddon && fitAddon.fit(), 50);
                        term.write(`${t('connectingWs') || 'Connecting'}...\r\n`);

                        // Step 1: get PVE termproxy ticket via main app (server-side login)
                        let termInfo = null;
                        try {
                            const r = await fetch(`${API_URL}/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/termproxy`, {
                                method: 'POST', credentials: 'include',
                                headers: { 'X-Session-ID': sessionId },
                            });
                            if (!r.ok) {
                                const e = await r.json().catch(() => ({}));
                                throw new Error(e.error || `HTTP ${r.status}`);
                            }
                            termInfo = await r.json();
                            if (!termInfo.success) throw new Error(termInfo.error || 'termproxy failed');
                        } catch (e) {
                            if (cleanup) return;
                            term.write(`\r\n\x1b[31mFailed to get termproxy ticket: ${e.message}\x1b[0m\r\n`);
                            setStatus('error');
                            return;
                        }
                        if (cleanup) return;

                        // Step 2: get short-lived WS token (avoids leaking session in URL)
                        let wsToken = '';
                        try {
                            const r = await fetch(`${API_URL}/ws/token`, {
                                method: 'POST', credentials: 'include',
                                headers: { 'X-Session-ID': sessionId }
                            });
                            if (r.ok) wsToken = (await r.json()).token;
                        } catch (_) {}
                        if (cleanup) return;

                        // Step 3: open the WS on the page's own address. LW Nov 2026 - the
                        // terminal used to live on the SSH console server at port+2 only, so a
                        // proxy that sends everything to one port had none (#539 was half of it)
                        const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                        // NS 2026-06-05 (C-1): auth_ticket (cluster PVEAuthCookie) is
                        // no longer passed through the browser — the WS server fetches
                        // it server-side from the cluster context. Only the scoped
                        // termproxy ticket travels here.
                        const params = new URLSearchParams({
                            token: wsToken,
                            ticket: termInfo.ticket,
                            port: String(termInfo.port),
                            host: termInfo.host,
                            user: termInfo.user || '',
                        }).toString();
                        const wsUrl = fedConsoleUrl(clusterId, { token: wsToken, kind: 'term', node: vm.node, type: vm.type, vmid: String(vm.vmid),
                                                                 ticket: termInfo.ticket, port: String(termInfo.port), host: termInfo.host, user: termInfo.user || '' })
                            || `${wsProto}//${window.location.host}/api/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/termwebsocket?${params}`;

                        ws = new WebSocket(wsUrl);
                        wsRef.current = ws;

                        ws.onopen = () => { /* server will send 'connected' status JSON */ };
                        ws.onmessage = (ev) => {
                            const data = ev.data;
                            // Try JSON status first
                            if (typeof data === 'string' && data.length > 0 && data[0] === '{') {
                                try {
                                    const msg = JSON.parse(data);
                                    if (msg.status === 'connected') {
                                        setStatus('connected');
                                        term.clear();
                                        // initial resize
                                        if (fitAddon && ws.readyState === WebSocket.OPEN) {
                                            fitAddon.fit();
                                            ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
                                        }
                                        return;
                                    }
                                    if (msg.status === 'error') {
                                        term.write(`\r\n\x1b[31m${msg.message || 'Error'}\x1b[0m\r\n`);
                                        setStatus('error');
                                        return;
                                    }
                                } catch (_) { /* fall through, raw bytes */ }
                            }
                            // Raw TTY data → write to xterm
                            if (typeof data === 'string') term.write(data);
                            else if (data instanceof ArrayBuffer) term.write(new TextDecoder().decode(data));
                            else if (data instanceof Blob) data.arrayBuffer().then(b => term.write(new TextDecoder().decode(b)));
                        };
                        ws.onerror = (ev) => {
                            if (cleanup) return;
                            console.error('[term] ws error:', ev);
                            term.write('\r\n\x1b[31mWebSocket error\x1b[0m\r\n');
                            setStatus('error');
                        };
                        ws.onclose = (ev) => {
                            if (cleanup) return;
                            // NS May 2026 — surface close code so debugging
                            // a silent close (cert / route / auth) doesn't
                            // require pulling browser devtools open every time.
                            const code = ev && ev.code ? ev.code : '?';
                            const reason = ev && ev.reason ? ` — ${ev.reason}` : '';
                            term.write(`\r\n\x1b[33mSession ended (code ${code}${reason})\x1b[0m\r\n`);
                            if (code === 1006) {
                                term.write('\x1b[90m  → 1006 = abnormal closure. Likely route mismatch, untrusted cert, or backend exception.\x1b[0m\r\n');
                            }
                            setStatus('disconnected');
                        };

                        // Terminal input → PVE termproxy via server
                        term.onData((d) => {
                            if (ws.readyState === WebSocket.OPEN) ws.send(d);
                        });
                        handleResize = () => {
                            if (!fitAddon) return;
                            fitAddon.fit();
                            if (ws.readyState === WebSocket.OPEN) {
                                ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
                            }
                        };
                        window.addEventListener('resize', handleResize);
                    } catch (err) {
                        console.error('[term] startup error:', err);
                        setStatus('error');
                    }
                };
                start();
                return () => {
                    cleanup = true;
                    if (handleResize) window.removeEventListener('resize', handleResize);
                    handleResize = null;
                    if (ws) try { ws.close(); } catch (_) {}
                    if (term) try { term.dispose(); } catch (_) {}
                };
            }, [vm.vmid, vm.node, vm.type, clusterId]);

            return (
                <div className="w-full h-full relative">
                    <div ref={containerRef} className="w-full h-full" />
                    {status === 'loading' && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/80">
                            <div className="text-center">
                                <div className="animate-spin w-8 h-8 border-2 border-proxmox-orange border-t-transparent rounded-full mx-auto mb-2"></div>
                                <span className="text-gray-400">{t('connectingWs') || 'Connecting'}…</span>
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        // NS May 2026 — LXC container terminal modal. Uses Proxmox's built-in
        // termproxy → no second login. Falls through to the same xterm.js the
        // node shell uses, just over a different transport.
        function LxcShellModal({ vm, clusterId, onClose, addToast }) {
            const { t } = useTranslation();
            const { isCorporate } = useLayout();
            if (!vm || vm.type !== 'lxc') return null;
            const title = vm.name ? `${vm.name} (CT ${vm.vmid})` : `CT ${vm.vmid}`;
            return (
                <div className={isCorporate ? "corp-vm-modal-overlay" : "fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop bg-black/80"}>
                    <div className={isCorporate
                        ? "corp-vm-modal"
                        : "w-full max-w-5xl h-[80vh] bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden flex flex-col"}
                        style={isCorporate ? {maxWidth: '1280px', width: '100%', height: '82vh', maxHeight: '82vh'} : undefined}>
                        {isCorporate ? (
                            <div className="corp-vm-modal-header">
                                <div className="flex items-center gap-3 min-w-0 flex-1">
                                    <Icons.Terminal className="w-5 h-5" style={{color: 'var(--corp-accent, #49afd9)'}} />
                                    <div className="min-w-0">
                                        <div className="corp-vm-modal-title truncate">{title}</div>
                                        <div className="corp-vm-modal-meta">{t('lxcTerminal') || 'LXC Container Terminal'} · {vm.node}</div>
                                    </div>
                                </div>
                                <div className="corp-vm-modal-actions">
                                    <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost" title={t('close') || 'Close'}>
                                        <Icons.X />
                                    </button>
                                </div>
                            </div>
                        ) : (
                            <div className="flex items-center justify-between px-4 py-3 border-b border-proxmox-border bg-proxmox-dark">
                                <div className="flex items-center gap-3">
                                    <Icons.Terminal />
                                    <div>
                                        <h2 className="font-semibold text-white">{title}</h2>
                                        <p className="text-xs text-gray-400">{t('lxcTerminal') || 'LXC Container Terminal'} · {vm.node}</p>
                                    </div>
                                </div>
                                <button onClick={onClose} className="p-2 rounded-lg hover:bg-red-500/20 text-gray-400 hover:text-red-400">
                                    <Icons.X />
                                </button>
                            </div>
                        )}
                        <div className="flex-1 bg-black overflow-hidden" style={{minHeight: 0}}>
                            <PveTermProxyTerminal vm={vm} clusterId={clusterId} addToast={addToast} />
                        </div>
                    </div>
                </div>
            );
        }

        // LW Dec 2026 - xterm.js and its fit addon for the Incus terminal, from /static and from the
        // pinned CDN copy when the file is missing there (never in air-gap mode), as the termproxy one loads them
        const INCUS_XTERM = [
            ['Terminal', '/static/js/xterm.min.js', 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js', 'xterm@5.3.0'],
            ['FitAddon', '/static/js/xterm-addon-fit.min.js', 'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js', 'xterm-addon-fit@0.8.0'],
        ];
        async function incusXterm() {
            let airGap = false;
            try { airGap = localStorage.getItem('pegaprox-air-gap') === '1'; } catch (_) {}
            if (!document.getElementById('xterm-css')) {
                const link = document.createElement('link');
                link.id = 'xterm-css'; link.rel = 'stylesheet';
                link.href = '/static/css/xterm.min.css';
                link.onerror = () => { if (!airGap) link.href = 'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css'; };
                document.head.appendChild(link);
            }
            for (const [name, local, cdn, pin] of INCUS_XTERM) {
                if (window[name]) continue;
                await new Promise((res, rej) => {
                    const s = document.createElement('script');
                    s.src = local;
                    s.onload = res;
                    s.onerror = () => {
                        if (airGap) { rej(new Error(`${local} missing in air-gap mode`)); return; }
                        s.src = cdn;
                        if (SRI_HASHES[pin]) { s.integrity = SRI_HASHES[pin]; s.crossOrigin = 'anonymous'; }
                        s.onload = res; s.onerror = rej;
                    };
                    document.head.appendChild(s);
                });
            }
        }

        // LW Dec 2026 - the terminal of an Incus guest (#542, phase 2): its text console (a container's,
        // the serial one of a VM) or a shell run inside it (mode exec, vm.exec). No ticket: the socket goes
        // to termwebsocket with ?mode=, and the server opens the operation on Incus with its own certificate
        // (api/incus_console_api.py); no secret of it reaches the page. The framing is the termproxy
        // terminal's: input as text, {type:'resize'} as JSON, {status} frames from the server
        function IncusTerminal({ vm, clusterId, mode, force = false, onState }) {
            const { t } = useTranslation();
            const { sessionId } = useAuth();
            const boxRef = useRef(null);
            const [state, setState] = useState('loading');
            const onStateRef = useRef(onState);
            onStateRef.current = onState;

            useEffect(() => {
                if (!boxRef.current) return;
                let term = null, ws = null, fit = null, gone = false, onResize = null, last = 'loading';
                const say = (next, message = '') => {
                    if (gone) return;
                    last = next;
                    setState(next);
                    if (onStateRef.current) onStateRef.current(next, message);
                };
                const sendSize = () => {
                    if (!term || !fit) return;
                    try { fit.fit(); } catch (_) {}
                    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
                };
                (async () => {
                    try {
                        await incusXterm();
                    } catch (e) {
                        say('error', e.message);
                        return;
                    }
                    if (gone) return;
                    term = new window.Terminal({
                        cursorBlink: true, fontSize: 14, fontFamily: 'Menlo, Monaco, "Courier New", monospace',
                        theme: { background: '#1a1a2e', foreground: '#e4e4e7', cursor: '#e4e4e7' },
                    });
                    fit = new window.FitAddon.FitAddon();
                    term.loadAddon(fit);
                    term.open(boxRef.current);
                    try { fit.fit(); } catch (_) {}
                    term.write(`${t('connectingWs')}...\r\n`);
                    // a short-lived token, not the session, goes into the URL
                    let token = '';
                    try {
                        const r = await fetch(`${API_URL}/ws/token`, { method: 'POST', credentials: 'include', headers: { 'X-Session-ID': sessionId } });
                        if (r.ok) token = (await r.json()).token || '';
                    } catch (_) {}
                    if (gone) return;
                    const q = new URLSearchParams({ token, mode, cols: String(term.cols || 80), rows: String(term.rows || 24) });
                    if (force) q.set('force', '1');
                    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                    ws = new WebSocket(`${proto}//${window.location.host}/api/clusters/${encodeURIComponent(clusterId)}/vms/${encodeURIComponent(vm.node)}/${vm.type}/${vm.vmid}/termwebsocket?${q}`);
                    ws.onmessage = (ev) => {
                        const data = ev.data;
                        if (typeof data === 'string' && data[0] === '{') {
                            let msg = null;
                            try { msg = JSON.parse(data); } catch (_) {}
                            if (msg && msg.status === 'connected') { term.clear(); say('connected'); sendSize(); return; }
                            if (msg && msg.status === 'error') {
                                term.write(`\r\n\x1b[31m${msg.message || 'Error'}\x1b[0m\r\n`);
                                say('error', msg.message || '');
                                return;
                            }
                        }
                        // bytes go in whole, a character split between two frames stays one
                        if (typeof data === 'string') term.write(data);
                        else if (data instanceof ArrayBuffer) term.write(new Uint8Array(data));
                        else if (data instanceof Blob) data.arrayBuffer().then(b => { if (!gone) term.write(new Uint8Array(b)); });
                    };
                    ws.onclose = (ev) => {
                        if (gone) return;
                        term.write(`\r\n\x1b[33m${t('incusTermEnded')} (${ev.code || '?'}${ev.reason ? ` - ${ev.reason}` : ''})\x1b[0m\r\n`);
                        if (last !== 'error') say('ended');
                    };
                    term.onData(d => { if (ws && ws.readyState === WebSocket.OPEN) ws.send(d); });
                    onResize = sendSize;
                    window.addEventListener('resize', onResize);
                })();
                return () => {
                    gone = true;
                    if (onResize) window.removeEventListener('resize', onResize);
                    if (ws) try { ws.close(); } catch (_) {}
                    if (term) try { term.dispose(); } catch (_) {}
                };
            }, [clusterId, vm.node, vm.type, vm.vmid, mode, force]);

            return (
                <div className="w-full h-full relative" data-incus-term={mode} data-incus-term-state={state}>
                    <div ref={boxRef} className="w-full h-full" />
                    {state === 'loading' && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/80">
                            <span className="text-gray-400">{t('connectingWs')}…</span>
                        </div>
                    )}
                </div>
            );
        }

        // LW Dec 2026 - the console window of an Incus guest (#542, phase 2). Console is the text console
        // Incus has for each guest; Shell runs a login shell inside it and is offered only where the account
        // holds vm.exec on this guest (GET .../guest-permissions): an admin, or an explicit ACL row, no role.
        // Read or not, nothing here opens a shell the server would not: it asks again. A VM gets its shell
        // through the incus-agent. Only an admin takes over a console another client holds (force)
        // LW Dec 2026 - phase 3b: a VM has its graphical console as well (SPICE, spice_console.js) where the gate
        // serves it; it holds the same console lock as the text console. initialMode 'vga' opens on it
        function IncusConsoleModal({ vm, clusterId, onClose, hidden = false, initialMode = 'console', vgaAsk = 0 }) {
            const { t } = useTranslation();
            const { isCorporate } = useLayout();
            const { isAdmin, getAuthHeaders } = useAuth();
            const isQemu = vm.type === 'qemu';
            const mayVga = isQemu && incusCan({ cluster_type: 'incus' }, 'spice');
            const [mode, setMode] = useState(initialMode === 'vga' && mayVga ? 'vga' : 'console');
            const [mayExec, setMayExec] = useState(false);
            const [term, setTerm] = useState({ state: 'loading', message: '', code: '' });
            const [force, setForce] = useState(false);
            const [gen, setGen] = useState(0);

            useEffect(() => {
                let stale = false;
                setMayExec(false);
                fetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/guest-permissions?vmid=${encodeURIComponent(vm.vmid)}&type=${encodeURIComponent(vm.type)}`,
                      { credentials: 'include', headers: getAuthHeaders() })
                    .then(r => (r && r.ok ? r.json() : null))
                    .then(body => { if (!stale) setMayExec(!!(body && Array.isArray(body.permissions) && body.permissions.includes('vm.exec'))); })
                    .catch(() => {});
                return () => { stale = true; };
            }, [clusterId, vm.vmid, vm.type]);
            // a shell the answer does not allow is not kept open
            useEffect(() => { if (!mayExec && mode === 'exec') setMode('console'); }, [mayExec, mode]);
            // a tab of the console bar that comes back fits its terminal to the window again
            useEffect(() => { if (!hidden) window.dispatchEvent(new Event('resize')); }, [hidden]);

            const pick = (next) => { if (next !== mode) { setForce(false); setTerm({ state: 'loading', message: '', code: '' }); setMode(next); } };
            // LW Dec 2026 - the SPICE entry of this VM again while its window is open (vgaAsk counts them): to the
            // graphical console, initialMode is read only when the window opens
            useEffect(() => { if (vgaAsk && mayVga) pick('vga'); }, [vgaAsk]);
            const again = (withForce) => { setForce(!!withForce); setTerm({ state: 'loading', message: '', code: '' }); setGen(g => g + 1); };
            const held = term.state === 'error' && (mode === 'console' ? /already connected/i.test(term.message || '')
                : mode === 'vga' && incusSpiceHeld(term.code, term.message));
            const title = vm.name ? `${vm.name} (${vm.vmid})` : `${isQemu ? 'VM' : 'CT'} ${vm.vmid}`;
            const meta = `${t(mode === 'exec' ? 'incusShellTitle' : mode === 'vga' ? 'incusSpiceTitle' : 'incusConsoleTitle')} · ${vm.node}`;
            const note = mode === 'exec' ? (isQemu ? t('incusShellVmNote') : t('incusShellNote'))
                : mode === 'vga' ? t('incusSpiceNote') : isQemu ? t('incusConsoleVmNote') : '';
            const modeBtn = (id, label, icon) => (
                <button key={id} onClick={() => pick(id)} data-incus-mode={id} aria-pressed={mode === id}
                    className={isCorporate ? `corp-vm-btn ${mode === id ? 'corp-vm-btn-primary' : 'corp-vm-btn-ghost'}`
                        : `flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs ${mode === id ? 'bg-proxmox-orange text-white' : 'bg-proxmox-dark text-gray-300 hover:text-white'}`}>
                    {icon} {label}
                </button>
            );
            const modes = (
                <div className="flex items-center gap-1" data-incus-console-modes="">
                    {modeBtn('console', t('console'), <Icons.Monitor className="w-3.5 h-3.5" />)}
                    {mayVga && modeBtn('vga', t('incusSpiceMode'), <Icons.Monitor className="w-3.5 h-3.5" />)}
                    {mayExec && modeBtn('exec', t('shell'), <Icons.Terminal className="w-3.5 h-3.5" />)}
                </div>
            );
            const after = (term.state === 'ended' || term.state === 'error') && (
                <div className="flex items-center gap-2">
                    {held && isAdmin && (
                        <button onClick={() => again(true)} data-incus-console-force=""
                            className={isCorporate ? 'corp-vm-btn corp-vm-btn-ghost' : 'px-3 py-1.5 rounded-lg text-xs bg-yellow-600 text-white hover:bg-yellow-700'}>
                            {t('incusConsoleTakeOver')}
                        </button>
                    )}
                    <button onClick={() => again(false)} data-incus-console-again=""
                        className={isCorporate ? 'corp-vm-btn corp-vm-btn-ghost' : 'px-3 py-1.5 rounded-lg text-xs bg-proxmox-dark text-gray-300 hover:text-white'}>
                        <Icons.RefreshCw className="w-3.5 h-3.5 inline" /> {t('incusConsoleAgain')}
                    </button>
                </div>
            );
            return (
                <div className={isCorporate ? 'corp-vm-modal-overlay' : 'fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop bg-black/80'}
                    style={hidden ? { display: 'none' } : undefined} data-incus-console={vm.vmid}>
                    <div className={isCorporate
                        ? 'corp-vm-modal'
                        : 'w-full max-w-5xl h-[80vh] bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl overflow-hidden flex flex-col'}
                        style={isCorporate ? { maxWidth: '1280px', width: '100%', height: '82vh', maxHeight: '82vh' } : undefined}>
                        {isCorporate ? (
                            <div className="corp-vm-modal-header">
                                <div className="flex items-center gap-3 min-w-0 flex-1">
                                    <Icons.Terminal className="w-5 h-5" style={{color: 'var(--corp-accent, #49afd9)'}} />
                                    <div className="min-w-0">
                                        <div className="corp-vm-modal-title truncate">{title}</div>
                                        <div className="corp-vm-modal-meta">{meta}</div>
                                    </div>
                                </div>
                                <div className="corp-vm-modal-actions">
                                    {after}
                                    {modes}
                                    <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost" title={t('close')}>
                                        <Icons.X />
                                    </button>
                                </div>
                            </div>
                        ) : (
                            <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-proxmox-border bg-proxmox-dark">
                                <div className="flex items-center gap-3 min-w-0">
                                    <Icons.Terminal />
                                    <div className="min-w-0">
                                        <h2 className="font-semibold text-white truncate">{title}</h2>
                                        <p className="text-xs text-gray-400">{meta}</p>
                                    </div>
                                </div>
                                <div className="flex items-center gap-3">
                                    {after}
                                    {modes}
                                    <button onClick={onClose} className="p-2 rounded-lg hover:bg-red-500/20 text-gray-400 hover:text-red-400" title={t('close')}>
                                        <Icons.X />
                                    </button>
                                </div>
                            </div>
                        )}
                        {note && <div className="px-4 py-1.5 text-xs text-gray-400" data-incus-console-note={mode}>{note}</div>}
                        <div className="flex-1 bg-black overflow-hidden" style={{minHeight: 0}}>
                            {mode === 'vga' ? (
                                <IncusSpiceScreen key={`vga:${gen}`} vm={vm} clusterId={clusterId} force={force}
                                    onState={(state, message, code) => setTerm({ state, message, code: code || '' })} />
                            ) : (
                                <IncusTerminal key={`${mode}:${gen}`} vm={vm} clusterId={clusterId} mode={mode} force={force}
                                    onState={(state, message) => setTerm({ state, message, code: '' })} />
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        // LW Dec 2026 - one read of an Incus member (#542, phase 2): GET .../nodes/<member>/<what> and its rows,
        // or why there are none. No answer, or one that is no list, is an error and never "none" (the manager
        // answers an unread list with a 503). The rows of the last read stay while a refresh is out; only the
        // newest read lands
        function useIncusMemberRead(clusterId, node, what) {
            const { getAuthHeaders } = useAuth();
            const [read, setRead] = useState({ state: 'loading', rows: null, error: '' });
            const seq = useRef(0);
            const load = React.useCallback(async () => {
                const my = ++seq.current;
                setRead(r => ({ ...r, state: 'loading' }));
                let next;
                try {
                    const r = await fetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/nodes/${encodeURIComponent(node)}/${what}`,
                                          { credentials: 'include', headers: getAuthHeaders() });
                    const body = await r.json().catch(() => null);
                    next = r.ok && Array.isArray(body) ? { state: 'ok', rows: body, error: '' }
                        : { state: 'error', rows: null, error: (body && typeof body.error === 'string' && body.error) || `HTTP ${r.status}` };
                } catch (e) {
                    next = { state: 'error', rows: null, error: String((e && e.message) || e) };
                }
                if (my === seq.current) setRead(next);
            }, [clusterId, node, what]);
            useEffect(() => {
                setRead({ state: 'loading', rows: null, error: '' });
                load();
                return () => { seq.current++; };
            }, [load]);
            return { ...read, reload: load };
        }

        // the tabs of an Incus member that read it: its storage (the pools and disks of the member, the
        // routes of the create and pool features) and its networks (those of the create feature)
        function incusMemberTabs(kind) {
            const c = { cluster_type: kind };
            if (!incusCan(c, 'create')) return [];
            return [...(incusCan(c, 'pools') ? ['incus-storage'] : []), 'incus-network'];
        }

        // what the rows of the storage, disk and network reads of a member say, whichever of the names the
        // manager gives them (the PVE ones where it keeps those)
        const incusPoolRow = (r) => ({
            name: String(r.storage || r.name || ''), driver: String(r.type || r.driver || ''),
            // pool_status is Incus' own word (Created, Pending, Errored), status the PVE one
            status: String(r.pool_status || r.status || ''),
            used: typeof r.used === 'number' ? r.used : null, total: typeof r.total === 'number' ? r.total : null,
            shared: r.shared === 1 || r.shared === true,
        });
        const incusDiskRow = (r) => ({
            name: String(r.devpath || r.device || (r.id ? `/dev/${r.id}` : '') || r.name || ''),
            size: typeof r.size === 'number' ? r.size : null, model: String(r.model || ''), kind: String(r.type || ''),
            used: r.used === false || r.used === '' || r.used == null ? '' : r.used === true ? 'yes' : String(r.used),
            // LW Dec 2026 - in use by nothing PegaProx sees is not free yet: free is the server's word
            free: r.free === true,
        });
        const incusNetRow = (r) => ({
            name: String(r.iface || r.name || ''), kind: String(r.type || ''),
            managed: r.managed === true || r.managed === 1, status: String(r.status || (r.active ? 'active' : '')),
            address: String(r.cidr || r.address || r['ipv4.address'] || r.ipv4 || ''),
            description: String(r.description || r.comments || ''),
        });

        // the read of a member in the classic and Corporate node modal: a table, its error with a retry,
        // never an empty table for a read that failed
        function IncusMemberTable({ read, id, title, columns, rowOf, empty, actions }) {
            const { t } = useTranslation();
            const rows = Array.isArray(read.rows) ? read.rows.filter(r => r && typeof r === 'object').map(rowOf) : null;
            return (
                <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border" data-incus-member-read={id} data-incus-read-state={read.state}>
                    <div className="flex items-center justify-between mb-3">
                        <div className="text-sm font-medium text-white">{title}</div>
                        <div className="flex items-center gap-2">
                            {actions}
                            <button onClick={read.reload} disabled={read.state === 'loading'} title={t('refresh')}
                                className="p-1.5 rounded text-gray-400 hover:text-white disabled:opacity-50">
                                <Icons.RefreshCw className={`w-3.5 h-3.5 ${read.state === 'loading' ? 'animate-spin' : ''}`} />
                            </button>
                        </div>
                    </div>
                    {read.state === 'error' && (
                        <div className="flex items-center justify-between gap-3 p-3 mb-2 rounded-lg bg-yellow-500/10 border border-yellow-500/30 text-sm text-yellow-400" data-incus-read-error="">
                            <span>{t('incusMemberReadFailed')}: {read.error}</span>
                            <button onClick={read.reload} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-white">{t('retry')}</button>
                        </div>
                    )}
                    {rows === null ? (
                        <div className="text-sm text-gray-500">{read.state === 'loading' ? t('loading') : '-'}</div>
                    ) : rows.length === 0 ? (
                        <div className="text-sm text-gray-500" data-incus-read-empty="">{empty}</div>
                    ) : (
                        <table className="w-full text-sm">
                            <thead>
                                <tr className="text-left text-xs text-gray-500">
                                    {columns.map(c => <th key={c.k} className="pb-2 pr-3 font-medium">{c.label}</th>)}
                                </tr>
                            </thead>
                            <tbody>
                                {rows.map((r, i) => (
                                    <tr key={`${r.name}:${i}`} className="border-t border-proxmox-border" data-incus-row={r.name}>
                                        {columns.map(c => <td key={c.k} className={`py-1.5 pr-3 ${c.mono ? 'font-mono' : ''} text-gray-300`}>{c.cell(r) || '-'}</td>)}
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
            );
        }

        // the guided create of a pool or a network on every member, the dialogs of the datacenter views
        // (storage.js, networking.js): for whoever holds the permission of its route, not on a standby
        function useIncusMemberCreate(what) {
            const { isAdmin, user, haReadOnly } = useAuth();
            const [open, setOpen] = useState(false);
            const c = { cluster_type: 'incus' };
            const may = what === 'pool' ? incusCan(c, 'pools') && incusHolds(isAdmin, user, haReadOnly, 'storage.create')
                : incusCan(c, 'networks') && incusHolds(isAdmin, user, haReadOnly, 'node.network');
            return { may, open, setOpen };
        }

        // LW Dec 2026 - the Storage tab of an Incus member: its pools as the member has them and its block
        // devices. A new pool is one for the whole cluster, made with the guided dialog of the storage view
        function IncusMemberStorage({ clusterId, node }) {
            const { t } = useTranslation();
            const pools = useIncusMemberRead(clusterId, node, 'storage');
            const disks = useIncusMemberRead(clusterId, node, 'disks');
            const make = useIncusMemberCreate('pool');
            const bytes = (n) => (typeof n === 'number' ? formatBytes(n) : '');
            return (
                <div className="space-y-4" data-incus-member-storage={node}>
                    {make.open && <IncusPoolCreateDialog clusterId={clusterId} onClose={() => make.setOpen(false)}
                        onCreated={() => { pools.reload(); disks.reload(); }} />}
                    <IncusMemberTable read={pools} id="pools" title={t('incusStoragePools')} rowOf={incusPoolRow} empty={t('incusMemberNoPools')}
                        actions={make.may && <button onClick={() => make.setOpen(true)} data-incus-member-create="pool"
                            className="px-2 py-1 rounded text-xs bg-proxmox-orange text-white">{t('incusPoolCreate')}</button>}
                        columns={[
                            { k: 'name', label: t('name'), mono: true, cell: r => r.name },
                            { k: 'driver', label: t('incusPoolDriver'), cell: r => r.driver },
                            { k: 'status', label: t('status'), cell: r => r.status },
                            { k: 'usage', label: t('used'), cell: r => (r.used === null && r.total === null ? '' : `${bytes(r.used) || '-'} / ${bytes(r.total) || '-'}`) },
                        ]} />
                    <IncusMemberTable read={disks} id="disks" title={t('disks')} rowOf={incusDiskRow} empty={t('incusMemberNoDisks')}
                        columns={[
                            { k: 'name', label: t('incusDiskDevice'), mono: true, cell: r => r.name },
                            { k: 'size', label: t('size'), cell: r => bytes(r.size) },
                            { k: 'model', label: t('model'), cell: r => r.model },
                            { k: 'used', label: t('incusDiskInUse'), cell: r => r.used || (r.free ? t('incusDiskFree') : '') },
                        ]} />
                    <p className="text-xs text-gray-500">{t('incusMemberStorageNote')}</p>
                </div>
            );
        }

        // LW Dec 2026 - the Network tab of an Incus member: the networks it has, managed by Incus or not
        function IncusMemberNetworks({ clusterId, node }) {
            const { t } = useTranslation();
            // the networks Incus lists on the member, the host interfaces it does not manage too (.../networks
            // is the NIC dialogs' list, managed ones only)
            const nets = useIncusMemberRead(clusterId, node, 'network');
            const make = useIncusMemberCreate('network');
            return (
                <div className="space-y-4" data-incus-member-networks={node}>
                    {make.open && <IncusNetworkCreateDialog clusterId={clusterId} onClose={() => make.setOpen(false)} onCreated={() => nets.reload()} />}
                    <IncusMemberTable read={nets} id="networks" title={t('network')} rowOf={incusNetRow} empty={t('incusMemberNoNetworks')}
                        actions={make.may && <button onClick={() => make.setOpen(true)} data-incus-member-create="network"
                            className="px-2 py-1 rounded text-xs bg-proxmox-orange text-white">{t('incusNetCreate')}</button>}
                        columns={[
                            { k: 'name', label: t('name'), mono: true, cell: r => r.name },
                            { k: 'kind', label: t('type'), cell: r => r.kind },
                            { k: 'managed', label: t('incusNetManaged'), cell: r => (r.managed ? t('yes') : t('no')) },
                            { k: 'address', label: t('address'), mono: true, cell: r => r.address },
                            { k: 'status', label: t('status'), cell: r => r.status },
                        ]} />
                    <p className="text-xs text-gray-500">{t('incusMemberNetworkNote')}</p>
                </div>
            );
        }

        // LW Dec 2026 - phase 3a (#542): what an Incus member has over SSH, where the gate serves it: its shell
        // (the login the operator types, as on Proxmox VE) and its journal; since 4c its DNS, hosts and time
        function incusMemberSshTabs(kind) {
            const c = { cluster_type: kind };
            return [...(incusCan(c, 'nodeShell') ? ['shell'] : []), ...(incusCan(c, 'syslog') ? ['incus-syslog'] : []),
                    ...(incusCan(c, 'nodeSystem') ? ['incus-system'] : [])];
        }
        const INCUS_SYSLOG_LINES = 500;
        // a journal line as the route gives it ({n, t} as Proxmox VE has it, or a plain line)
        const incusSyslogLine = (l) => (l && typeof l === 'object' ? String(l.t != null ? l.t : (l.n != null ? l.n : '')) : String(l));

        // the journal of an Incus member: GET .../nodes/<member>/syslog over SSH, the newest line first. A read that
        // did not come (SSH switched off, the member does not answer, no such member) is said with its reason and a
        // retry, and shows no lines: it is no empty journal
        function IncusMemberSyslog({ clusterId, node }) {
            const { t } = useTranslation();
            const read = useIncusMemberRead(clusterId, node, `syslog?limit=${INCUS_SYSLOG_LINES}`);
            const lines = read.rows ? read.rows.map(incusSyslogLine) : null;
            return (
                <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border space-y-3" data-incus-member-syslog={node} data-incus-read-state={read.state}>
                    <div className="flex items-center justify-between">
                        <h3 className="text-sm font-medium text-white flex items-center gap-2"><Icons.FileText className="w-4 h-4" />{t('syslog')}</h3>
                        <button onClick={read.reload} disabled={read.state === 'loading'} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-gray-300 hover:text-white disabled:opacity-50" title={t('refresh')}>
                            <Icons.RefreshCw className={`w-3.5 h-3.5 ${read.state === 'loading' ? 'animate-spin' : ''}`} />
                        </button>
                    </div>
                    {read.state === 'error' && (
                        <div className="flex items-center justify-between gap-3 p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30 text-sm text-yellow-400" data-incus-read-error="">
                            <span>{t('incusSyslogReadFailed')}: {read.error}</span>
                            <button onClick={read.reload} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-gray-300 hover:text-white">{t('retry')}</button>
                        </div>
                    )}
                    {lines === null ? (read.state === 'loading' && <div className="text-sm text-gray-500">{t('loading')}</div>)
                        : lines.length === 0 ? <div className="text-sm text-gray-500" data-incus-syslog-empty="">{t('incusSyslogEmpty')}</div>
                        : <pre className="text-xs text-gray-300 font-mono whitespace-pre-wrap leading-relaxed max-h-96 overflow-y-auto" data-incus-syslog-lines={lines.length}>{lines.join('\n')}</pre>}
                    <p className="text-xs text-gray-500">{t('incusSyslogNote')}</p>
                </div>
            );
        }

        // LW Dec 2026 - phase 4c (#542): DNS, /etc/hosts and the time of an Incus member over SSH (GET and PUT/POST
        // .../nodes/<member>/dns|hosts|time). Each read answers the digest of what it read; a write sends back the
        // digest of the read its editor was opened on, and the member refuses it (409 INCUS_CHANGED) when the file
        // changed in between. A read that did not come is said with its reason, never an empty list, file or UTC
        const INCUS_SYS_DIGEST = /^[0-9a-f]{64}$/;
        const INCUS_SYS_ZONE = /^(?:UTC|(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)(?:\/[A-Za-z][A-Za-z0-9_+-]{0,39}){1,2})$/;
        const INCUS_SYS_FILE_MAX = 65536;
        const INCUS_SYS_LINE_MAX = 4096;
        const INCUS_DNS_KEYS = ['search', 'dns1', 'dns2', 'dns3'];
        const incusSysStr = (v) => (typeof v === 'string' ? v : '');
        const incusSysFlag = (v) => (v === true ? true : v === false ? false : null);
        // a read is an object with the digest of what it read, or one the server says may not be written
        // that has none (a resolv.conf or hosts that is no regular file); only a digest opens an editor
        const incusSysObj = (b) => b && typeof b === 'object' && !Array.isArray(b)
            && (INCUS_SYS_DIGEST.test(incusSysStr(b.digest)) || (b.digest === null && b.writable === false));
        // an IPv4 or IPv6 address (no zone) as the server takes it, Python's ipaddress.ip_address: four decimal octets
        // without a leading zero, or up to eight groups of 1-4 hex digits with one :: at most and an IPv4 tail
        function incusSysIsIp(v) {
            const octets = (x) => {
                const p = x.split('.');
                return p.length === 4 && p.every(o => /^(?:0|[1-9][0-9]{0,2})$/.test(o) && Number(o) <= 255);
            };
            const s = String(v == null ? '' : v);
            if (octets(s)) return true;
            if (!s.includes(':') || !/^[0-9A-Fa-f:.]+$/.test(s)) return false;
            const parts = s.split(':');
            if (parts.length < 3) return false;
            if (parts[parts.length - 1].includes('.')) {
                if (!octets(parts.pop())) return false;
                parts.push('0', '0');
            }
            if (parts.length > 9) return false;
            const gaps = parts.slice(1, -1).map((g, i) => (g === '' ? i + 1 : 0)).filter(Boolean);
            if (gaps.length > 1) return false;
            let hi = parts.length, lo = 0;
            if (gaps.length === 1) {
                hi = gaps[0];
                lo = parts.length - hi - 1;
                if (parts[0] === '' && --hi) return false;
                if (parts[parts.length - 1] === '' && --lo) return false;
                if (8 - (hi + lo) < 1) return false;
            } else if (parts.length !== 8) {
                return false;
            }
            return [...parts.slice(0, hi), ...parts.slice(parts.length - lo)].every(g => /^[0-9A-Fa-f]{1,4}$/.test(g));
        }
        // a hosts draft past the size the server takes: no diff and no scan of it, the size error says why
        // past the size the server takes, in characters or in UTF-8 bytes: no diff and no name scan of it
        const incusSysTooBig = (d) => typeof d === 'string'
            && (d.length > INCUS_SYS_FILE_MAX || new TextEncoder().encode(d).length > INCUS_SYS_FILE_MAX);
        // a count of bytes, without a decimal below a KiB
        const incusSysBytes = (n) => (n < 1024 ? `${n} B` : formatBytes(n));

        // the answers as the views draw them; null for anything that is not a read of the member
        function incusDnsModel(b) {
            if (!incusSysObj(b) || typeof b.writable !== 'boolean') return null;
            const manager = incusSysStr(b.manager) || null;
            const m = { digest: b.digest, exists: b.exists !== false, link: incusSysStr(b.link) || null, manager,
                        managerText: incusSysStr(b.manager_text), writable: b.writable === true && !manager };
            INCUS_DNS_KEYS.forEach(k => { m[k] = incusSysStr(b[k]).trim(); });
            m.servers = ['dns1', 'dns2', 'dns3'].map(k => m[k]).filter(Boolean);
            return m;
        }
        function incusHostsModel(b) {
            if (!incusSysObj(b) || typeof b.data !== 'string') return null;
            return { digest: b.digest, data: b.data, exists: b.exists !== false, link: incusSysStr(b.link) || null,
                     writable: b.writable === true, encoding: incusSysStr(b.encoding) || null,
                     cloudInit: incusSysFlag(b.cloud_init), cloudInitSource: incusSysStr(b.cloud_init_source),
                     size: typeof b.size === 'number' && b.size >= 0 ? b.size : null };
        }
        function incusTimeModel(b) {
            if (!incusSysObj(b) || !INCUS_SYS_DIGEST.test(incusSysStr(b.digest)) || typeof b.timezone !== 'string') return null;
            const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
            return { digest: b.digest, timezone: b.timezone.trim(), localtime: num(b.localtime), time: num(b.time),
                     ntpActive: incusSysFlag(b.ntp_active), ntpSync: incusSysFlag(b.ntp_synchronized), canNtp: incusSysFlag(b.can_ntp) };
        }
        // per part: its model, the method of its write, the editor's start from a read and the body it sends
        // (the digest is added from the read the editor was opened on)
        const INCUS_SYS = {
            dns: { model: incusDnsModel, method: 'PUT', draft: m => ({ search: m.search, dns1: m.dns1, dns2: m.dns2, dns3: m.dns3 }),
                   body: d => ({ search: String(d.search || '').trim().split(/\s+/).filter(Boolean).join(' '),
                                 dns1: String(d.dns1 || '').trim(), dns2: String(d.dns2 || '').trim(), dns3: String(d.dns3 || '').trim() }) },
            hosts: { model: incusHostsModel, method: 'POST', draft: m => m.data, body: d => ({ data: d }) },
            time: { model: incusTimeModel, method: 'PUT', draft: m => m.timezone, body: d => ({ timezone: String(d || '').trim() }) },
        };

        // what keeps a draft from being sent, as the server checks it: [{field, key}]
        function incusSysProblems(what, d) {
            const out = [];
            if (what === 'dns') {
                ['dns1', 'dns2', 'dns3'].forEach(k => {
                    const v = String(d[k] || '').trim();
                    if (v && !incusSysIsIp(v)) out.push({ field: k, key: 'incusSysBadIp' });
                });
                if (!['dns1', 'dns2', 'dns3'].some(k => String(d[k] || '').trim())) out.push({ field: 'dns1', key: 'incusSysNoServer' });
                const s = String(d.search || '');
                const names = s.trim().split(/\s+/).filter(Boolean);
                const label = (p) => /^[A-Za-z0-9-]{1,63}$/.test(p) && !p.startsWith('-') && !p.endsWith('-');
                if (s.length > 256 || names.length > 6 || !names.every(n => n.length <= 253 && n.split('.').every(label))) {
                    out.push({ field: 'search', key: 'incusSysBadSearch' });
                }
            } else if (what === 'hosts') {
                const s = typeof d === 'string' ? d : '';
                if (!s.trim()) out.push({ field: 'data', key: 'incusSysHostsBlank' });
                else if (s.length > INCUS_SYS_FILE_MAX || new TextEncoder().encode(s.endsWith('\n') ? s : `${s}\n`).length > INCUS_SYS_FILE_MAX) {
                    out.push({ field: 'data', key: 'incusSysHostsTooBig' });
                }
                if (/[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/.test(s)) out.push({ field: 'data', key: 'incusSysHostsCtrl' });
                // characters as the server counts them (code points, not UTF-16 units)
                if (s.split('\n').some(l => l.length > INCUS_SYS_LINE_MAX && [...l].length > INCUS_SYS_LINE_MAX)) out.push({ field: 'data', key: 'incusSysHostsLine' });
            } else if (!INCUS_SYS_ZONE.test(String(d || '').trim())) {
                out.push({ field: 'timezone', key: 'incusSysBadZone' });
            }
            return out;
        }
        function incusSysChanged(what, m, d) {
            if (!m || d === null || d === undefined) return false;
            if (what === 'dns') {
                const b = INCUS_SYS.dns.body(d);
                return INCUS_DNS_KEYS.some(k => b[k] !== m[k]);
            }
            return what === 'hosts' ? d !== m.data : String(d).trim() !== m.timezone;
        }

        // the outcome of a write: kind saved | readback | same (nothing to change) | stale (409 INCUS_CHANGED: the editor
        // keeps what was typed, Save waits for a new read) | unknown (no answer, an answer that is no JSON, a 504 or a 5xx
        // without a code: the editor closes and the member is read again, nothing is sent again) | refused (the server
        // said why; a manager or a link that showed up closes the editor and reads again, the rest keeps it)
        function incusSysOutcome(res) {
            const b = res && res.body && typeof res.body === 'object' && !Array.isArray(res.body) ? res.body : null;
            const code = b && typeof b.code === 'string' ? b.code : '';
            const text = b && typeof b.error === 'string' ? b.error : '';
            const status = res ? res.status : 0;
            if (!res || res.lost || !b || status === 504 || code === 'INCUS_WRITE_UNKNOWN' || (status >= 500 && !code)) {
                return { kind: 'unknown', text, code, close: true, reload: true };
            }
            if (status >= 200 && status < 300) {
                return { kind: b.changed === false ? 'same' : b.read_back === true ? 'readback' : 'saved', text: '', code, close: true, reload: true };
            }
            if (code === 'INCUS_CHANGED') return { kind: 'stale', text, code, close: false, reload: false };
            const gone = code === 'INCUS_DNS_MANAGED' || code === 'INCUS_FILE_LINK' || code === 'INCUS_FILE_NOT_UTF8';
            return { kind: 'refused', text: text || `HTTP ${status}`, code, close: gone, reload: gone };
        }
        function incusSysNoteText(note, t) {
            const why = note.text ? `: ${note.text}` : '';
            if (note.kind === 'saved') return t('incusSysSaved');
            if (note.kind === 'readback') return t('incusSysSavedReadBack');
            if (note.kind === 'same') return t('incusSysSame');
            if (note.kind === 'stale') return t('incusAdmStale');
            if (note.kind === 'unknown') return `${t('incusAdmUnknown')}${why}`;
            return `${t('incusSysNotSaved')}${why}`;
        }

        // the read and the editor of one part (dns, hosts or time) of a member, for both layouts. The editor is bound
        // to the digest of the read it was opened on (bound), never to a later one: a read that comes back with
        // another digest while it is open makes it stale as a 409 would
        function useIncusSystem(clusterId, node, what) {
            const { getAuthHeaders, isAdmin, user, haReadOnly } = useAuth();
            const spec = INCUS_SYS[what];
            const blank = { state: 'loading', model: null, error: '', code: '', status: 0 };
            const [read, setRead] = useState(blank);
            const [draft, setDraft] = useState(null);
            const [bound, setBound] = useState('');
            const [saving, setSaving] = useState(false);
            const [note, setNote] = useState(null);
            const seq = useRef(0);
            const gen = useRef(0);
            const url = `${API_URL}/clusters/${encodeURIComponent(clusterId)}/nodes/${encodeURIComponent(node)}/${what}`;
            const load = React.useCallback(async () => {
                const my = ++seq.current;
                setRead(r => ({ ...r, state: 'loading' }));
                let next;
                try {
                    const r = await fetch(url, { credentials: 'include', headers: getAuthHeaders() });
                    const body = await r.json().catch(() => null);
                    const model = r.ok ? spec.model(body) : null;
                    next = model ? { state: 'ok', model, error: '', code: '', status: r.status }
                        : { state: 'error', model: null, status: r.status, code: (body && typeof body.code === 'string' && body.code) || '',
                            error: (body && typeof body.error === 'string' && body.error) || (r.ok ? 'incusSysNotAnswer' : `HTTP ${r.status}`) };
                } catch (e) {
                    next = { state: 'error', model: null, status: 0, code: '', error: String((e && e.message) || e) };
                }
                if (my === seq.current) setRead(next);
            }, [url]);
            useEffect(() => {
                gen.current++;
                setRead(blank); setDraft(null); setBound(''); setNote(null); setSaving(false);
                load();
                return () => { seq.current++; gen.current++; };
            }, [load]);
            const m = read.state === 'ok' ? read.model : null;
            const editing = draft !== null;
            const stale = editing && ((note && note.kind === 'stale') || (!!m && m.digest !== bound));
            const problems = editing ? incusSysProblems(what, draft) : [];
            const changed = editing && incusSysChanged(what, read.model, draft);
            const may = incusHolds(isAdmin, user, haReadOnly, 'node.network');
            const start = () => {
                if (!m || !may || !INCUS_SYS_DIGEST.test(incusSysStr(m.digest))) return;
                setDraft(spec.draft(m)); setBound(m.digest); setNote(null);
            };
            const cancel = () => { setDraft(null); setBound(''); setNote(null); };
            const reread = () => { setDraft(null); setBound(''); setNote(null); load(); };
            const save = async () => {
                if (!editing || !bound || !m || stale || problems.length) return;
                setSaving(true);
                const my = gen.current;
                let res;
                try {
                    const r = await fetch(url, { method: spec.method, credentials: 'include',
                                                 headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
                                                 body: JSON.stringify({ ...spec.body(draft), digest: bound }) });
                    res = { status: r.status, body: await r.json().catch(() => null) };
                } catch (e) {
                    res = { status: 0, body: null, lost: true };
                }
                if (my !== gen.current) return;
                setSaving(false);
                const out = incusSysOutcome(res);
                setNote(out);
                if (out.close) { setDraft(null); setBound(''); }
                if (out.reload) load();
            };
            // the Save is drawn disabled while a write is out (!saving): one write at a time. And while the card
            // reads again (!m): that read may say the draft was made on a file that is no more
            return { read, m, draft, setDraft, editing, stale, problems, changed, saving, note, may,
                     canSave: editing && !!bound && !!m && !stale && !saving && changed && problems.length === 0,
                     start, cancel, reread, save, reload: load };
        }

        // the facts of a read for both layouts: rows [{k, label, value, none, mono}] (an empty value is said with none)
        // and notes [{id, tone, text}]. fmt formats a time of the member's wall clock in the layout's language. Who
        // manages a file, where a link goes and what tells cloud-init's part are rows, the notes say what follows
        function incusSysParts(what, m, t, node, fmt) {
            const notes = [];
            if (what === 'dns') {
                if (m.manager) notes.push({ id: 'managed', tone: 'info', text: t('incusSysDnsManaged') });
                if (m.manager === 'systemd-resolved' && m.servers.includes('127.0.0.53')) notes.push({ id: 'stub', tone: 'info', text: t('incusSysDnsStub') });
                return { notes, rows: [
                    { k: 'servers', label: t('incusSysDnsServers'), value: m.servers.join(', '), mono: true,
                      none: m.exists ? t('incusSysDnsNone') : t('incusSysDnsNoFile') },
                    { k: 'search', label: t('crNcDnsSearch'), value: m.search, none: t('crNcNotSet') },
                    { k: 'manager', label: t('incusSysDnsManagedBy'), value: m.manager ? (m.managerText || m.manager) : '', none: t('incusSysDnsPlain') },
                ] };
            }
            if (what === 'hosts') {
                if (!m.writable) {
                    notes.push({ id: 'locked', tone: 'info',
                                 text: t(m.link ? 'incusSysHostsLink' : m.encoding === 'not-utf-8' ? 'incusSysHostsNotUtf8' : 'incusSysHostsOdd') });
                }
                if (m.cloudInit === true) notes.push({ id: 'cloud-init', tone: 'warning', text: t('incusSysCloudInit') });
                else if (m.cloudInit === null) notes.push({ id: 'cloud-init-unknown', tone: 'warning', text: t('incusSysCloudInitUnknown') });
                const lines = m.data ? m.data.replace(/\n$/, '').split('\n').length : 0;
                const ci = m.cloudInit === true ? (m.cloudInitSource && m.cloudInitSource !== 'header' ? m.cloudInitSource : t('incusSysCloudInitByHeader'))
                    : m.cloudInit === false ? t('incusSysCloudInitNo') : '';
                const empty = m.exists ? t('incusSysHostsEmptyFile') : t('incusSysHostsNoFile');
                return { notes, rows: [
                    { k: 'lines', label: t('incusSysHostsLines'), value: m.data ? String(lines) : '', none: empty },
                    { k: 'size', label: t('size'), value: m.data ? incusSysBytes(m.size == null ? m.data.length : m.size) : '', none: empty },
                    ...(m.link ? [{ k: 'link', label: t('incusSysLinkTo'), value: m.link, mono: true, none: '' }] : []),
                    { k: 'cloud-init', label: 'cloud-init', value: ci, mono: m.cloudInit === true && ci.startsWith('/'), none: t('incusSysNotKnown') },
                ] };
            }
            const onOff = (v, on, off) => (v === true ? on : v === false ? off : t('incusSysNotKnown'));
            if (m.ntpSync === false) notes.push({ id: 'unsynced', tone: 'warning', text: t('incusSysNtpUnsynced') });
            return { notes, rows: [
                { k: 'timezone', label: t('crNcTimezone'), value: m.timezone, none: t('incusSysTimeNoZone') },
                { k: 'local', label: t('crNcLocalTime'), value: m.localtime != null ? fmt(m.localtime) : '', none: t('incusSysNotKnown') },
                { k: 'utc', label: t('crNcUtcTime'), value: m.time != null ? fmt(m.time) : '', none: t('incusSysNotKnown') },
                { k: 'ntp', label: t('incusSysNtp'), value: onOff(m.ntpActive, t('incusSysOn'), t('incusSysOff')), state: m.ntpActive },
                { k: 'synced', label: t('incusSysNtpSync'), value: onOff(m.ntpSync, t('yes'), t('no')), state: m.ntpSync },
            ] };
        }
        // the words of a read that failed, by part; an answer that was no read says so
        function incusSysUnread(what, read, t) {
            const lead = { dns: 'incusSysDnsUnread', hosts: 'incusSysHostsUnread', time: 'incusSysTimeUnread' }[what];
            return `${t(lead)}: ${read.error === 'incusSysNotAnswer' ? t('incusSysNotAnswer') : read.error}`;
        }
        // the zones the time editor offers: the member's own (when it is one the server takes) and the list
        const incusSysZones = (cur) => (cur && INCUS_SYS_ZONE.test(cur) && !TIMEZONES.includes(cur) ? [cur, ...TIMEZONES] : TIMEZONES)
            .filter(z => INCUS_SYS_ZONE.test(z));
        const incusSysTime = (sec) => new Date(sec * 1000).toLocaleString(undefined, { timeZone: 'UTC' });
        const INCUS_SYS_TONE = {
            info: 'bg-blue-500/10 border-blue-500/30 text-blue-300', warning: 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400',
            ok: 'bg-green-500/10 border-green-500/30 text-green-400', error: 'bg-red-500/10 border-red-500/30 text-red-400',
        };
        const incusSysNoteTone = (kind) => (kind === 'unknown' ? 'error' : ['saved', 'readback', 'same'].includes(kind) ? 'ok' : 'warning');

        // one part in the Modern node modal (and in Cloud, which opens it): the read with Refresh, its facts, the
        // editor where the server says it may be written and the caller holds node.network, the outcome of the last write
        function IncusSysCard({ clusterId, node, what, title, desc, icon }) {
            const { t } = useTranslation();
            const s = useIncusSystem(clusterId, node, what);
            const m = s.read.model;
            const parts = m ? incusSysParts(what, m, t, node, incusSysTime) : null;
            const writable = !!m && (what === 'time' || m.writable);
            const Icon = icon;
            const field = (k) => s.problems.filter(p => p.field === k);
            const lostName = what === 'hosts' && s.editing && !!m && !incusSysTooBig(s.draft) && crNcHasName(m.data, node)
                && !crNcHasName(s.draft, node);
            const input = 'w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50';
            const fid = (k) => `incus-sys-${node}-${k}`;
            return (
                <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border space-y-3" data-incus-sys={what}
                    data-incus-read-state={s.read.state} data-incus-sys-editing={s.editing ? '' : undefined}>
                    <div className="flex items-center justify-between gap-2">
                        <h3 className="text-sm font-medium text-white flex items-center gap-2"><Icon className="w-4 h-4" />{title}</h3>
                        <div className="flex items-center gap-2">
                            {!s.editing && writable && s.may && (
                                <button onClick={s.start} disabled={s.read.state !== 'ok'} data-incus-sys-edit={what}
                                    className="px-2 py-1 rounded text-xs bg-proxmox-hover text-gray-300 hover:text-white disabled:opacity-50">{t('edit')}</button>
                            )}
                            <button onClick={s.reload} disabled={s.read.state === 'loading' || s.saving} title={t('refresh')} data-incus-sys-refresh={what}
                                className="p-1.5 rounded text-gray-400 hover:text-white disabled:opacity-50">
                                <Icons.RefreshCw className={`w-3.5 h-3.5 ${s.read.state === 'loading' ? 'animate-spin' : ''}`} />
                            </button>
                        </div>
                    </div>
                    <p className="text-xs text-gray-500">{desc}</p>
                    {s.read.state === 'error' && (
                        <div className={`flex items-center justify-between gap-3 p-3 rounded-lg border text-sm ${INCUS_SYS_TONE.warning}`} data-incus-sys-unread={s.read.code || s.read.status}>
                            <span>{incusSysUnread(what, s.read, t)}</span>
                            <button onClick={s.reload} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-white">{t('retry')}</button>
                        </div>
                    )}
                    {!m && s.read.state === 'loading' && <div className="text-sm text-gray-500">{t('loading')}</div>}
                    {s.note && (
                        <div className={`flex items-center justify-between gap-3 p-3 rounded-lg border text-sm ${INCUS_SYS_TONE[incusSysNoteTone(s.note.kind)]}`}
                            data-incus-sys-note={s.note.kind} role={s.note.kind === 'unknown' ? 'alert' : 'status'}>
                            <span>{incusSysNoteText(s.note, t)}</span>
                            {s.note.kind === 'stale' && <button onClick={s.reread} data-incus-sys-reread={what} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-white">{t('incusAdmReread')}</button>}
                        </div>
                    )}
                    {s.stale && (!s.note || s.note.kind !== 'stale') && (
                        <div className={`flex items-center justify-between gap-3 p-3 rounded-lg border text-sm ${INCUS_SYS_TONE.warning}`} data-incus-sys-note="stale">
                            <span>{t('incusAdmStale')}</span>
                            <button onClick={s.reread} data-incus-sys-reread={what} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-white">{t('incusAdmReread')}</button>
                        </div>
                    )}
                    {parts && parts.notes.map(n => (
                        <div key={n.id} className={`p-3 rounded-lg border text-sm ${INCUS_SYS_TONE[n.tone]}`} data-incus-sys-hint={n.id}>{n.text}</div>
                    ))}
                    {parts && (
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-sm" data-incus-sys-facts={what}>
                            {parts.rows.map(r => (
                                <div key={r.k} className="flex justify-between gap-3 py-1 border-b border-proxmox-border/40" data-incus-sys-fact={r.k}
                                    data-incus-sys-v={r.state === true ? 'yes' : r.state === false ? 'no' : r.state === null ? 'unknown' : undefined}>
                                    <span className="text-gray-500">{r.label}</span>
                                    <span className={r.value ? `text-gray-200 text-right${r.mono ? ' font-mono' : ''}` : 'text-gray-500 italic text-right'}>{r.value || r.none}</span>
                                </div>
                            ))}
                        </div>
                    )}
                    {what === 'hosts' && m && !s.editing && m.data && (
                        <pre className="text-xs text-gray-300 font-mono whitespace-pre-wrap leading-relaxed max-h-96 overflow-y-auto" data-incus-sys-text=""
                            tabIndex={0} aria-label={t('crNcHostsEditLabel')}>{m.data}</pre>
                    )}
                    {s.editing && (
                        <div className="space-y-3" data-incus-sys-editor={what}>
                            {what === 'dns' && (
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                    {INCUS_DNS_KEYS.map(k => (
                                        <div key={k}>
                                            <label htmlFor={fid(k)} className="block text-xs text-gray-400 mb-1">{k === 'search' ? t('crNcDnsSearch') : t('crNcDnsServer').replace('{n}', k.slice(3))}</label>
                                            <input id={fid(k)} type="text" value={s.draft[k]} spellCheck={false} disabled={s.saving} data-incus-sys-input={k}
                                                onChange={e => s.setDraft({ ...s.draft, [k]: e.target.value })} className={`${input}${k === 'search' ? '' : ' font-mono'}`} />
                                            {field(k).map(p => <p key={p.key} className="text-xs text-yellow-400 mt-1" data-incus-sys-problem={k}>{t(p.key)}</p>)}
                                        </div>
                                    ))}
                                </div>
                            )}
                            {what === 'hosts' && (
                                <div>
                                    <label htmlFor={fid('hosts')} className="block text-xs text-gray-400 mb-1">{t('crNcHostsEditLabel')}</label>
                                    <textarea id={fid('hosts')} value={s.draft} rows={12} spellCheck={false} disabled={s.saving} data-incus-sys-input="hosts"
                                        maxLength={INCUS_SYS_FILE_MAX * 2}
                                        onChange={e => s.setDraft(e.target.value)} className={`${input} font-mono`} />
                                    {field('data').map(p => <p key={p.key} className="text-xs text-yellow-400 mt-1" data-incus-sys-problem="data">{t(p.key)}</p>)}
                                    {lostName && <p className="text-xs text-yellow-400 mt-1" data-incus-sys-hint="lost-name">{t('crNcHostsLostName').replace('{node}', node)}</p>}
                                </div>
                            )}
                            {what === 'time' && (
                                <div>
                                    <label htmlFor={fid('timezone')} className="block text-xs text-gray-400 mb-1">{t('crNcTimezone')}</label>
                                    <input id={fid('timezone')} type="text" list={`incus-sys-zones-${node}`} value={s.draft} spellCheck={false} disabled={s.saving} data-incus-sys-input="timezone"
                                        placeholder="Europe/Vienna" onChange={e => s.setDraft(e.target.value)} className={`${input} font-mono`} />
                                    <datalist id={`incus-sys-zones-${node}`}>{incusSysZones(m && m.timezone).map(z => <option key={z} value={z} />)}</datalist>
                                    {field('timezone').map(p => <p key={p.key} className="text-xs text-yellow-400 mt-1" data-incus-sys-problem="timezone">{t(p.key)}</p>)}
                                    <p className="text-xs text-gray-500 mt-1">{t('incusSysTimeHint')}</p>
                                </div>
                            )}
                            <div className="flex justify-end gap-2">
                                <button onClick={s.cancel} disabled={s.saving} data-incus-sys-cancel={what}
                                    className="px-3 py-1 rounded text-sm bg-proxmox-hover text-gray-300 hover:text-white disabled:opacity-50">{t('cancel')}</button>
                                <button onClick={s.save} disabled={!s.canSave} data-incus-sys-save={what}
                                    className="px-3 py-1 rounded text-sm bg-proxmox-orange text-white hover:bg-orange-600 disabled:opacity-50">{s.saving ? t('loading') : t('save')}</button>
                            </div>
                        </div>
                    )}
                    {m && writable && !s.may && <p className="text-xs text-gray-500" data-incus-sys-readonly="">{t('incusSysReadOnly')}</p>}
                </div>
            );
        }

        function IncusMemberSystem({ clusterId, node }) {
            const { t } = useTranslation();
            return (
                <div className="space-y-4" data-incus-member-system={node}>
                    <IncusSysCard clusterId={clusterId} node={node} what="dns" title={t('dns')} desc={t('incusSysDnsDesc')} icon={Icons.Globe} />
                    <IncusSysCard clusterId={clusterId} node={node} what="hosts" title={t('hostsFile')} desc={t('incusSysHostsDesc')} icon={Icons.FileText} />
                    <IncusSysCard clusterId={clusterId} node={node} what="time" title={t('timeConfig')} desc={t('incusSysTimeDesc')} icon={Icons.Clock} />
                    <p className="text-xs text-gray-500" data-incus-sys-about="">{t('incusSysNote')}</p>
                </div>
            );
        }

        // LW Dec 2026 - phase 4b (#542): the hardware of an Incus member, as GET .../incus/members/<member>/hardware
        // gives it (incus_nodes.get_member_hardware): what Incus reports of its CPUs, memory, GPUs, NICs, disks, USB
        // and PCI devices and its board, read when the tab opens and on Refresh, never on a timer. No sensors and no
        // BMC: Incus has neither. An answer that is not the inventory is an error with its reason, never an empty
        // member, and a list the server cut short says how many rows it left out
        function useIncusHardware(clusterId, node) {
            const { getAuthHeaders } = useAuth();
            const [read, setRead] = useState({ state: 'loading', body: null, error: '', code: '', status: 0 });
            const seq = useRef(0);
            const load = React.useCallback(async () => {
                const my = ++seq.current;
                setRead(r => ({ ...r, state: 'loading' }));
                let next;
                try {
                    const r = await fetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/incus/members/${encodeURIComponent(node)}/hardware`,
                                          { credentials: 'include', headers: getAuthHeaders() });
                    const body = await r.json().catch(() => null);
                    next = r.ok && incusHwModel(body) ? { state: 'ok', body, error: '', code: '', status: r.status }
                        : { state: 'error', body: null, status: r.status, code: (body && typeof body.code === 'string' && body.code) || '',
                            error: (body && typeof body.error === 'string' && body.error) || `HTTP ${r.status}` };
                } catch (e) {
                    next = { state: 'error', body: null, status: 0, code: '', error: String((e && e.message) || e) };
                }
                if (my === seq.current) setRead(next);
            }, [clusterId, node]);
            useEffect(() => {
                setRead({ state: 'loading', body: null, error: '', code: '', status: 0 });
                load();
                return () => { seq.current++; };
            }, [load]);
            return { ...read, model: read.state === 'ok' ? incusHwModel(read.body) : null, reload: load };
        }

        // the answer as the two cards draw it; null for anything that is not the inventory of one member
        function incusHwModel(b) {
            if (!b || typeof b !== 'object' || b.success !== true || !b.cpu || typeof b.cpu !== 'object') return null;
            const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
            const list = (v) => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);
            const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
            const sys = obj(b.system);
            const cut = {};
            Object.entries(obj(b.cut)).forEach(([k, n]) => { if (num(n) > 0) cut[k] = n; });
            return {
                member: String(b.member || ''), at: num(b.read_at),
                cpu: { ...obj(b.cpu), sockets: list(b.cpu.sockets) }, memory: obj(b.memory),
                gpus: list(b.gpus), nics: list(b.nics).map(n => ({ ...n, ports: list(n.ports) })), disks: list(b.disks),
                usb: list(b.usb), pci: list(b.pci),
                system: { ...sys, firmware: obj(sys.firmware), motherboard: obj(sys.motherboard), chassis: obj(sys.chassis) },
                cut,
            };
        }

        // the facts and lists of the inventory for both cards: [{id, label, value}] and [{id, title, rows, cut, cols}];
        // the network cards with portsCut too, the ports the server left out of their port lists (cut.nic_ports)
        function incusHwParts(m, t) {
            const s = (v) => (v == null || v === '' ? '' : String(v));
            const join = (...xs) => xs.map(s).filter(Boolean).join(' ');
            const mhz = (v) => (typeof v === 'number' && v > 0 ? `${v} MHz` : '');
            const bytes = (v) => (typeof v === 'number' && v >= 0 ? formatBytes(v) : '');
            const ids = (r) => [s(r.vendor_id), s(r.product_id)].filter(Boolean).join(':');
            const mem = m.memory, sys = m.system;
            const facts = [
                { id: 'arch', label: t('incusArchitecture'), value: s(m.cpu.architecture) },
                { id: 'threads', label: t('incusHwThreads'), value: s(m.cpu.total) },
                { id: 'mem', label: t('memory'), value: bytes(mem.total) ? `${bytes(mem.used) || '-'} / ${bytes(mem.total)}` : '' },
                { id: 'hugepages', label: t('incusHwHugepages'), value: typeof mem.hugepages_total === 'number' && mem.hugepages_total > 0
                    ? `${bytes(mem.hugepages_used) || '-'} / ${bytes(mem.hugepages_total)}` : '' },
                { id: 'numa', label: t('incusHwNuma'), value: s(mem.numa_nodes) },
                { id: 'system', label: t('incusHwSystem'), value: join(sys.vendor, sys.product, sys.version) },
                { id: 'family', label: t('incusHwFamily'), value: join(sys.family, sys.type) },
                { id: 'firmware', label: t('incusHwFirmware'), value: join(sys.firmware.vendor, sys.firmware.version, sys.firmware.date && `(${sys.firmware.date})`) },
                { id: 'board', label: t('incusHwBoard'), value: join(sys.motherboard.vendor, sys.motherboard.product, sys.motherboard.version) },
                { id: 'chassis', label: t('incusHwChassis'), value: join(sys.chassis.vendor, sys.chassis.type, sys.chassis.version) },
            ];
            const port = (p) => [s(p.id), s(p.address), p.link_detected === true
                ? [t('incusHwLinkUp'), p.link_speed ? `${p.link_speed} Mbit/s` : '', s(p.link_duplex)].filter(Boolean).join(' ')
                : p.link_detected === false ? t('incusHwLinkDown') : ''].filter(Boolean).join(' ');
            const lists = [
                { id: 'sockets', title: t('incusHwSockets'), rows: m.cpu.sockets, cut: m.cut.cpu_sockets, key: r => s(r.socket), cols: [
                    { k: 'socket', label: '#', cell: r => s(r.socket) },
                    { k: 'name', label: t('model'), cell: r => join(r.vendor, r.name) },
                    { k: 'cores', label: t('incusHwCoresThreads'), cell: r => [s(r.cores), s(r.threads)].filter(Boolean).join(' / ') },
                    { k: 'freq', label: t('incusHwFrequency'), cell: r => [mhz(r.frequency), r.frequency_turbo ? `${t('incusHwTurbo')} ${mhz(r.frequency_turbo)}` : ''].filter(Boolean).join(', ') },
                ] },
                { id: 'gpus', title: t('incusHwGpus'), rows: m.gpus, cut: m.cut.gpus, key: r => s(r.pci_address), cols: [
                    { k: 'name', label: t('model'), cell: r => join(r.vendor, r.product) },
                    { k: 'driver', label: t('incusHwDriver'), cell: r => join(r.driver, r.driver_version) },
                    { k: 'pci', label: t('incusHwPciAddress'), mono: true, cell: r => s(r.pci_address) },
                    { k: 'numa', label: t('incusHwNuma'), cell: r => s(r.numa_node) },
                ] },
                { id: 'nics', title: t('incusHwNics'), rows: m.nics, cut: m.cut.nics, portsCut: m.cut.nic_ports, key: r => s(r.pci_address), cols: [
                    { k: 'name', label: t('model'), cell: r => join(r.vendor, r.product) },
                    { k: 'driver', label: t('incusHwDriver'), cell: r => s(r.driver) },
                    { k: 'pci', label: t('incusHwPciAddress'), mono: true, cell: r => s(r.pci_address) },
                    { k: 'ports', label: t('incusHwPorts'), cell: r => r.ports.map(port).join('; ') },
                ] },
                { id: 'disks', title: t('disks'), rows: m.disks, cut: m.cut.disks, key: r => s(r.id), cols: [
                    { k: 'id', label: t('incusDiskDevice'), mono: true, cell: r => s(r.id) },
                    { k: 'model', label: t('model'), cell: r => s(r.model) },
                    { k: 'size', label: t('size'), cell: r => bytes(r.size) },
                    { k: 'type', label: t('type'), cell: r => [s(r.type), typeof r.rpm === 'number' && r.rpm > 0 ? `${r.rpm} rpm` : ''].filter(Boolean).join(', ') },
                    { k: 'flags', label: t('incusHwDiskFlags'), cell: r => [r.removable === true ? t('incusHwRemovable') : '', r.read_only === true ? t('incusHwReadOnly') : ''].filter(Boolean).join(', ') },
                    { k: 'serial', label: t('incusHwSerial'), mono: true, cell: r => s(r.serial) || s(r.wwn) },
                ] },
                { id: 'usb', title: 'USB', rows: m.usb, cut: m.cut.usb, key: r => `${s(r.bus_address)}:${s(r.device_address)}`, cols: [
                    { k: 'name', label: t('model'), cell: r => join(r.vendor, r.product) },
                    { k: 'ids', label: 'ID', mono: true, cell: ids },
                    { k: 'bus', label: t('incusHwBus'), mono: true, cell: r => [s(r.bus_address), s(r.device_address)].filter(Boolean).join(':') },
                    { k: 'speed', label: t('incusHwSpeed'), cell: r => (typeof r.speed === 'number' && r.speed > 0 ? `${r.speed} Mbit/s` : s(r.speed)) },
                    { k: 'driver', label: t('incusHwDriver'), cell: r => s(r.driver) },
                ] },
                { id: 'pci', title: 'PCI', rows: m.pci, cut: m.cut.pci, key: r => s(r.pci_address), cols: [
                    { k: 'pci', label: t('incusHwPciAddress'), mono: true, cell: r => s(r.pci_address) },
                    { k: 'name', label: t('model'), cell: r => join(r.vendor, r.product) },
                    { k: 'ids', label: 'ID', mono: true, cell: ids },
                    { k: 'driver', label: t('incusHwDriver'), cell: r => s(r.driver) },
                    { k: 'iommu', label: t('incusHwIommu'), cell: r => s(r.iommu_group) },
                ] },
            ];
            return { facts, lists };
        }

        // the words of a hardware read that failed: a member Incus has offline is said as such, the rest with the
        // server's reason
        function incusHwError(read, t) {
            return `${t(read.code === 'INCUS_MEMBER_OFFLINE' ? 'incusHwOffline' : 'incusHwReadFailed')}: ${read.error}`;
        }
        // LW Dec 2026 - fmt formats in the layout's language: fmtDate in Modern, crFmtDate in Corporate Redesigned
        const incusHwAt = (m, t, fmt) => (m && m.at ? t('incusHwReadAt').replace('{time}', fmt(m.at)) : '');

        function IncusMemberHardware({ clusterId, node }) {
            const { t } = useTranslation();
            const read = useIncusHardware(clusterId, node);
            const m = read.model;
            const parts = m ? incusHwParts(m, t) : null;
            return (
                <div className="space-y-4" data-incus-member-hardware={node} data-incus-read-state={read.state}>
                    <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                        <div className="flex items-center justify-between mb-3">
                            <h3 className="text-sm font-medium text-white flex items-center gap-2"><Icons.Cpu className="w-4 h-4" />{t('hardware')}</h3>
                            <div className="flex items-center gap-2">
                                {m && m.at && <span className="text-xs text-gray-500" data-incus-hw-at="">{incusHwAt(m, t, fmtDate)}</span>}
                                <button onClick={read.reload} disabled={read.state === 'loading'} title={t('refresh')} data-incus-hw-refresh=""
                                    className="p-1.5 rounded text-gray-400 hover:text-white disabled:opacity-50">
                                    <Icons.RefreshCw className={`w-3.5 h-3.5 ${read.state === 'loading' ? 'animate-spin' : ''}`} />
                                </button>
                            </div>
                        </div>
                        {read.state === 'error' && (
                            <div className="flex items-center justify-between gap-3 p-3 mb-2 rounded-lg bg-yellow-500/10 border border-yellow-500/30 text-sm text-yellow-400"
                                data-incus-read-error={read.code || read.status}>
                                <span>{incusHwError(read, t)}</span>
                                <button onClick={read.reload} className="px-2 py-1 rounded text-xs bg-proxmox-hover text-white">{t('retry')}</button>
                            </div>
                        )}
                        {!parts ? (read.state === 'loading' && <div className="text-sm text-gray-500">{t('loading')}</div>) : (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-sm" data-incus-hw-facts="">
                                {parts.facts.map(f => (
                                    <div key={f.id} className="flex justify-between gap-3 py-1 border-b border-proxmox-border/40" data-incus-hw-fact={f.id}>
                                        <span className="text-gray-500">{f.label}</span>
                                        <span className={f.value ? 'text-gray-200 text-right' : 'text-gray-500 italic'}>{f.value || t('crNsNotReported')}</span>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>
                    {parts && parts.lists.map(l => (
                        <div key={l.id} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border" data-incus-hw-list={l.id} data-incus-hw-n={l.rows.length}>
                            <div className="text-sm font-medium text-white mb-2">{l.title} <span className="text-gray-500">({l.rows.length})</span></div>
                            {l.rows.length === 0 ? <div className="text-sm text-gray-500" data-incus-hw-none="">{t('incusHwNone')}</div> : (
                                <table className="w-full text-sm">
                                    <thead><tr className="text-left text-xs text-gray-500">{l.cols.map(c => <th key={c.k} className="pb-2 pr-3 font-medium">{c.label}</th>)}</tr></thead>
                                    <tbody>
                                        {l.rows.map((r, i) => (
                                            <tr key={`${l.key(r)}:${i}`} className="border-t border-proxmox-border" data-incus-hw-row={l.key(r)}>
                                                {l.cols.map(c => <td key={c.k} className={`py-1.5 pr-3 ${c.mono ? 'font-mono' : ''} text-gray-300`}>{c.cell(r) || '-'}</td>)}
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            )}
                            {l.cut > 0 && <div className="text-xs text-yellow-400 mt-2" data-incus-hw-cut={l.cut}>{t('incusHwCut').replace('{n}', l.cut)}</div>}
                            {l.portsCut > 0 && <div className="text-xs text-yellow-400 mt-2" data-incus-hw-ports-cut={l.portsCut}>{t('incusHwPortsCut').replace('{n}', l.portsCut)}</div>}
                        </div>
                    ))}
                    <p className="text-xs text-gray-500" data-incus-hw-note="">{t('incusHwNote')}</p>
                </div>
            );
        }

        // LW May 2026 — SMART data viewer modal. Replaces the alert(JSON.stringify(...))
        // call site that used to sit on every Disk row's SMART button. PVE returns
        // one of two shapes from /nodes/<n>/disks/smart:
        //   - SATA/SAS: { type: 'text'|'attributes', attributes: [...], health: 'PASSED' }
        //   - NVMe:     { health, critical_warning, temperature, percentage_used, ... }
        // We render both, with the raw blob in a collapsible <details> fallback.
        function SmartModal({ modal, onClose, formatBytes }) {
            const { t } = useTranslation();
            const { disk, loading, data, error } = modal;
            const health = data?.health || data?.attributes?.[0]?.health;
            const isNvme = !!(data?.critical_warning !== undefined || data?.percentage_used !== undefined);
            const attrs = Array.isArray(data?.attributes) ? data.attributes : [];

            // LW: PVE returns 'PASSED' for SATA SMART, 'OK' for some SCSI/QEMU
            // wrappers, 'FAILED' on actual fail. Anything else → yellow (unknown).
            const healthUp = String(health || '').toUpperCase();
            const healthColor = !health ? 'bg-gray-500/20 text-gray-400' :
                                (healthUp === 'PASSED' || healthUp === 'OK') ? 'bg-green-500/20 text-green-400' :
                                healthUp === 'FAILED' ? 'bg-red-500/20 text-red-400' :
                                'bg-yellow-500/20 text-yellow-400';

            // pick the few attribute IDs that operators actually look at first
            // Reallocated_Sector_Ct, Current_Pending_Sector, Temperature_Celsius, Power_On_Hours,
            // Wear_Leveling_Count (SSD), Media_Wearout_Indicator (Intel SSD), Reported_Uncorrect
            const KEY_ATTRS = new Set(['5','187','188','190','194','197','198','233','177','231','202']);
            const keyAttrs = attrs.filter(a => KEY_ATTRS.has(String(a.id)));
            const otherAttrs = attrs.filter(a => !KEY_ATTRS.has(String(a.id)));

            return (
                <div className="fixed inset-0 z-[60] bg-black/60 flex items-center justify-center p-4" onClick={onClose}>
                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-3xl max-h-[85vh] overflow-hidden flex flex-col" onClick={e => e.stopPropagation()}>
                        <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                            <div>
                                <h3 className="font-medium text-white flex items-center gap-2">
                                    <Icons.Activity />
                                    SMART — {disk.devpath}
                                </h3>
                                <div className="text-xs text-gray-500 mt-1">
                                    {disk.model || 'Unknown model'}{disk.size ? ` · ${formatBytes(disk.size)}` : ''}{disk.serial ? ` · S/N ${disk.serial}` : ''}
                                </div>
                            </div>
                            <button onClick={onClose} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white"><Icons.X /></button>
                        </div>

                        <div className="flex-1 overflow-y-auto p-4 space-y-4">
                            {loading && (
                                <div className="flex items-center justify-center h-32 text-gray-400">
                                    <Icons.RotateCw className="w-5 h-5 animate-spin mr-2" />
                                    {t('loading') || 'Loading…'}
                                </div>
                            )}

                            {!loading && error && (
                                <div className="bg-red-500/10 border border-red-500/30 rounded p-3 text-red-300 text-sm">
                                    {t('smartFetchError') || 'Failed to fetch SMART data'}: {error}
                                </div>
                            )}

                            {!loading && !error && data && (
                                <>
                                    <div className="flex items-center gap-4">
                                        <span className="text-sm text-gray-400">{t('health') || 'Health'}</span>
                                        <span className={`px-3 py-1 rounded text-sm font-medium ${healthColor}`}>
                                            {health || 'N/A'}
                                        </span>
                                        {isNvme && <span className="px-2 py-0.5 rounded text-xs bg-purple-500/20 text-purple-400">NVMe</span>}
                                    </div>

                                    {isNvme ? (
                                        <table className="w-full text-sm">
                                            <tbody>
                                                {data.critical_warning !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400 w-1/3">Critical warning</td><td className="p-2 font-mono">{data.critical_warning}</td></tr>
                                                )}
                                                {data.temperature !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Temperature</td><td className="p-2 font-mono">{data.temperature} °C</td></tr>
                                                )}
                                                {data.percentage_used !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Wear used</td><td className="p-2 font-mono">{data.percentage_used}%</td></tr>
                                                )}
                                                {data.power_on_hours !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Power-on hours</td><td className="p-2 font-mono">{data.power_on_hours} h</td></tr>
                                                )}
                                                {data.power_cycles !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Power cycles</td><td className="p-2 font-mono">{data.power_cycles}</td></tr>
                                                )}
                                                {data.unsafe_shutdowns !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Unsafe shutdowns</td><td className="p-2 font-mono">{data.unsafe_shutdowns}</td></tr>
                                                )}
                                                {data.media_errors !== undefined && (
                                                    <tr className="border-t border-proxmox-border"><td className="p-2 text-gray-400">Media errors</td><td className="p-2 font-mono" style={{color: data.media_errors > 0 ? '#f87171' : ''}}>{data.media_errors}</td></tr>
                                                )}
                                            </tbody>
                                        </table>
                                    ) : (
                                        <>
                                            {keyAttrs.length > 0 && (
                                                <div>
                                                    <div className="text-sm font-medium text-white mb-2">{t('keyAttributes') || 'Key attributes'}</div>
                                                    <SmartAttrTable rows={keyAttrs} />
                                                </div>
                                            )}
                                            {otherAttrs.length > 0 && (
                                                <details>
                                                    <summary className="cursor-pointer text-sm text-gray-400 hover:text-white py-1">
                                                        {t('allAttributes') || 'All attributes'} ({otherAttrs.length})
                                                    </summary>
                                                    <div className="mt-2"><SmartAttrTable rows={otherAttrs} /></div>
                                                </details>
                                            )}
                                            {!attrs.length && data?.type === 'text' && data?.text && (
                                                <pre className="text-xs bg-proxmox-dark p-3 rounded overflow-x-auto whitespace-pre-wrap text-gray-300">{data.text}</pre>
                                            )}
                                        </>
                                    )}

                                    <details className="text-xs">
                                        <summary className="cursor-pointer text-gray-500 hover:text-gray-300">Raw JSON</summary>
                                        <pre className="mt-2 bg-proxmox-dark p-3 rounded overflow-x-auto text-gray-400">{JSON.stringify(data, null, 2)}</pre>
                                    </details>
                                </>
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        function SmartAttrTable({ rows }) {
            return (
                <table className="w-full text-sm">
                    <thead className="bg-proxmox-dark text-xs text-gray-400">
                        <tr>
                            <th className="text-left p-2">ID</th>
                            <th className="text-left p-2">Attribute</th>
                            <th className="text-right p-2">Value</th>
                            <th className="text-right p-2">Worst</th>
                            <th className="text-right p-2">Thresh</th>
                            <th className="text-left p-2">Raw</th>
                            <th className="text-left p-2">Flag</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows.map((a, idx) => {
                            // colour pending / reallocated counts when > 0
                            const isCount = ['5','197','198'].includes(String(a.id));
                            const rawNum = parseInt(a.raw || '0', 10);
                            const danger = isCount && !isNaN(rawNum) && rawNum > 0;
                            return (
                                <tr key={a.id || idx} className="border-t border-proxmox-border">
                                    <td className="p-2 text-gray-500 font-mono">{a.id}</td>
                                    <td className="p-2 text-white">{a.name || a.attrname || '-'}</td>
                                    <td className="p-2 text-right font-mono">{a.value ?? '-'}</td>
                                    <td className="p-2 text-right font-mono text-gray-400">{a.worst ?? '-'}</td>
                                    <td className="p-2 text-right font-mono text-gray-400">{a.threshold ?? a.thresh ?? '-'}</td>
                                    <td className="p-2 font-mono" style={{color: danger ? '#f87171' : ''}}>{a.raw ?? '-'}</td>
                                    <td className="p-2 text-xs text-gray-500">{a.flags || a.flag || ''}</td>
                                </tr>
                            );
                        })}
                    </tbody>
                </table>
            );
        }

        // LW Oct 2026 - one ZFS pool in full, from GET .../disks/zfs/<pool>: the devices with
        // their state and error counts, the last scrub and the data errors. Modern opens it as
        // a dialog over the node, Corporate as a panel under its pool table
        function zfsTone(state) {
            const s = String(state || '').toUpperCase();
            if (s === 'ONLINE') return 'ok';
            if (s === 'AVAIL' || s === 'INUSE') return 'idle';
            if (s === 'DEGRADED') return 'warn';
            return s ? 'bad' : 'none';
        }

        function ZfsPoolDetail({ clusterId, node, pool, corporate = false, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const key = `${clusterId}/${node}/${pool}`;
            const [view, setView] = useState({ key, loading: true, data: null, error: null });
            const [reloads, setReloads] = useState(0);

            useEffect(() => {
                // an answer belongs to the pool it was asked for; a refresh keeps the last one up
                let current = true;
                setView(v => ({ key, loading: true, data: v.key === key ? v.data : null, error: null }));
                const url = `${API_URL}/clusters/${encodeURIComponent(clusterId)}/nodes/${encodeURIComponent(node)}/disks/zfs/${encodeURIComponent(pool)}`;
                fetch(url, { credentials: 'include', headers: getAuthHeaders() })
                    .then(async res => {
                        const body = await res.json().catch(() => ({}));
                        if (!current) return;
                        if (res.ok) setView({ key, loading: false, data: body, error: null });
                        else setView({ key, loading: false, data: null, error: body.error || `HTTP ${res.status}` });
                    })
                    .catch(e => { if (current) setView({ key, loading: false, data: null, error: e.message || String(e) }); });
                return () => { current = false; };
            }, [key, reloads]);

            const d = view.key === key ? view.data : null;
            const tones = corporate
                ? { ok: 'corp-badge corp-badge-online', warn: 'corp-badge corp-badge-maintenance', bad: 'corp-badge corp-badge-offline', idle: 'corp-badge corp-badge-stopped', none: '' }
                : { ok: 'bg-green-500/20 text-green-400', warn: 'bg-yellow-500/20 text-yellow-400', bad: 'bg-red-500/20 text-red-400', idle: 'bg-gray-500/20 text-gray-400', none: '' };
            const badge = (s) => s
                ? <span data-zfs-state={s} className={corporate ? tones[zfsTone(s)] : `px-2 py-0.5 rounded text-xs font-medium ${tones[zfsTone(s)]}`}>{s}</span>
                : null;
            const red = corporate ? '#f54f47' : '#f87171';
            const label = corporate ? 'text-[11px] mb-1' : 'text-xs text-gray-400 mb-1';
            const labelStyle = corporate ? { color: 'var(--corp-text-secondary)' } : undefined;
            const count = (n) => (n === null || n === undefined) ? '' : <span style={n > 0 ? { color: red, fontWeight: 600 } : undefined}>{n}</span>;

            const scan = d ? d.scan || {} : {};
            const scanKind = scan.kind === 'resilver' ? t('zfsResilver') : t('zfsScrub');
            const scanSays = {
                finished: 'zfsScanFinished', running: 'zfsScanRunning', paused: 'zfsScanPaused', canceled: 'zfsScanCanceled',
            }[scan.state];
            const scanLine = !scan.state || scan.state === 'none' ? t('zfsScanNone')
                : scanSays ? t(scanSays).replace('{kind}', scanKind).replace('{when}', scan.when || '?')
                : (scan.text || '-');

            const rows = [];
            const walk = (list, depth) => (list || []).forEach(v => { rows.push({ v, depth }); walk(v.children, depth + 1); });
            if (d) walk(d.vdevs, 0);
            const cell = corporate ? '' : 'p-2';

            const body = (
                <div className={corporate ? 'space-y-3 text-[12px]' : 'space-y-4 text-sm'} data-zfs-pool={pool}>
                    {view.loading && !d && (
                        <div className="flex items-center justify-center h-24 gap-2" style={labelStyle}>
                            <Icons.RotateCw /> {t('loading')}
                        </div>
                    )}
                    {view.error && (
                        <div data-zfs-error className={corporate ? 'p-2' : 'bg-red-500/10 border border-red-500/30 rounded p-3 text-red-300'}
                            style={corporate ? { color: red, border: '1px solid rgba(245,79,71,0.3)' } : undefined}>
                            {t('zfsPoolUnreadable')}: {view.error}
                        </div>
                    )}
                    {d && (
                        <>
                            <div className="flex items-center gap-3 flex-wrap">
                                {badge(d.state)}
                                {(d.devices || []).length > 0 && (
                                    <span data-zfs-problems style={{ color: red }}>{t('zfsProblemDevices').replace('{n}', d.devices.length)}</span>
                                )}
                            </div>
                            {d.status && (
                                <div>
                                    <div className={label} style={labelStyle}>{t('status')}</div>
                                    <div data-zfs-status>{d.status}</div>
                                </div>
                            )}
                            {d.action && (
                                <div>
                                    <div className={label} style={labelStyle}>{t('zfsPoolAction')}</div>
                                    <div>{d.action}</div>
                                </div>
                            )}
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                <div data-zfs-scan>
                                    <div className={label} style={labelStyle}>{t('zfsLastScan')}</div>
                                    <div title={scan.text || ''}>{scanLine}</div>
                                    {scan.state === 'finished' && (
                                        <div className={corporate ? 'mt-1' : 'mt-1 text-xs text-gray-400'} style={scan.errors > 0 ? { color: red } : labelStyle}>
                                            {t('zfsScanResult').replace('{repaired}', scan.repaired || '0B').replace('{errors}', scan.errors ?? 0).replace('{duration}', scan.duration || '?')}
                                        </div>
                                    )}
                                    {scan.state === 'running' && typeof scan.progress === 'number' && (
                                        <div className="mt-2 flex items-center gap-2">
                                            <div className="flex-1 h-2 rounded-full overflow-hidden" style={{ background: corporate ? 'var(--corp-surface-2)' : 'rgba(255,255,255,0.08)' }}>
                                                <div className="h-full rounded-full bg-blue-500" style={{ width: `${Math.max(0, Math.min(100, scan.progress))}%` }} />
                                            </div>
                                            <span className="text-xs" style={labelStyle}>{scan.progress}%</span>
                                        </div>
                                    )}
                                </div>
                                <div data-zfs-data-errors>
                                    <div className={label} style={labelStyle}>{t('zfsDataErrors')}</div>
                                    {d.data_errors
                                        ? <div style={{ color: red }}>{d.data_errors}</div>
                                        : <div style={{ color: corporate ? '#60b515' : '#4ade80' }}>{t('zfsNoDataErrors')}</div>}
                                </div>
                            </div>
                            <div>
                                <div className={label} style={labelStyle}>{t('zfsDevices')}</div>
                                <div className="overflow-x-auto">
                                    <table className={corporate ? 'corp-datagrid' : 'w-full text-sm'}>
                                        <thead className={corporate ? '' : 'bg-proxmox-dark text-xs text-gray-400'}>
                                            <tr>
                                                <th className={corporate ? '' : 'text-left p-2'}>{t('name')}</th>
                                                <th className={corporate ? '' : 'text-left p-2'}>{t('zfsColState')}</th>
                                                <th className={corporate ? '' : 'text-right p-2'}>{t('zfsColRead')}</th>
                                                <th className={corporate ? '' : 'text-right p-2'}>{t('zfsColWrite')}</th>
                                                <th className={corporate ? '' : 'text-right p-2'}>{t('zfsColChecksum')}</th>
                                                <th className={corporate ? '' : 'text-left p-2'}>{t('zfsColNote')}</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {rows.map(({ v, depth }, i) => (
                                                <tr key={i} data-zfs-vdev={v.name} className={corporate ? '' : 'border-t border-proxmox-border'}>
                                                    <td className={cell} style={{ paddingLeft: `${8 + depth * 16}px` }}>
                                                        <span className="font-mono text-xs" style={!v.state ? labelStyle || { color: '#9ca3af' } : undefined}>{v.name}</span>
                                                    </td>
                                                    <td className={cell}>{badge(v.state)}</td>
                                                    <td className={`${cell} text-right font-mono`}>{count(v.read)}</td>
                                                    <td className={`${cell} text-right font-mono`}>{count(v.write)}</td>
                                                    <td className={`${cell} text-right font-mono`}>{count(v.cksum)}</td>
                                                    <td className={`${cell} text-xs`} style={labelStyle}>{v.msg}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                                {d.truncated && <div className="mt-2 text-xs" style={labelStyle}>{t('zfsTruncated')}</div>}
                            </div>
                        </>
                    )}
                </div>
            );

            if (corporate) return (
                <div data-zfs-panel className="mt-3" style={{ background: 'var(--corp-surface-1)', border: '1px solid var(--corp-border-medium)' }}>
                    <div className="flex items-center justify-between px-3 py-2" style={{ borderBottom: '1px solid var(--corp-border-medium)' }}>
                        <span className="text-[13px] font-medium" style={{ color: 'var(--color-text)' }}>ZFS {pool} <span style={labelStyle}>({node})</span></span>
                        <div className="flex items-center gap-2">
                            <button onClick={() => setReloads(n => n + 1)} disabled={view.loading} title={t('refresh')}
                                className="px-2 py-1 text-[11px] flex items-center gap-1 disabled:opacity-40" style={{ color: '#49afd9', border: '1px solid #485764' }}>
                                <Icons.RefreshCw /> {t('refresh')}
                            </button>
                            <button onClick={onClose} title={t('close')} className="px-2 py-1 text-[11px]" style={{ color: 'var(--corp-text-secondary)', border: '1px solid #485764' }}>
                                <Icons.X />
                            </button>
                        </div>
                    </div>
                    <div className="p-3">{body}</div>
                </div>
            );
            return (
                <div className="fixed inset-0 z-[60] bg-black/60 flex items-center justify-center p-4" onClick={onClose}>
                    <div data-zfs-panel className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-4xl max-h-[85vh] overflow-hidden flex flex-col" onClick={e => e.stopPropagation()}>
                        <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                            <div>
                                <h3 className="font-medium text-white flex items-center gap-2">
                                    <Icons.Database />
                                    ZFS {pool}
                                </h3>
                                <div className="text-xs text-gray-500 mt-1">{node}</div>
                            </div>
                            <div className="flex items-center gap-1">
                                <button onClick={() => setReloads(n => n + 1)} disabled={view.loading} title={t('refresh')}
                                    className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white disabled:opacity-40">
                                    <Icons.RefreshCw />
                                </button>
                                <button onClick={onClose} title={t('close')} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white"><Icons.X /></button>
                            </div>
                        </div>
                        <div className="flex-1 overflow-y-auto p-4">{body}</div>
                    </div>
                </div>
            );
        }

        // LW Oct 2026 - the QDevice of a cluster set up and removed from here, and the QNetd hosts it
        // votes through (api/qnetd.py). All of it runs as root on the nodes and on the QNetd host, so
        // the server keeps it to administrators no tenant confines. The buttons only show where GET
        // /qnetd/hosts answers (such an admin, on a server that has the routes) and this instance
        // acts. A login goes out once and never comes back: the list only says has_password /
        // has_ssh_key, and the fields start empty.
        const QDEV_POLL_MS = 2000;
        const QDEV_CARD = 'bg-proxmox-dark border border-proxmox-border rounded-xl p-4 space-y-3';
        const QDEV_FIELD = 'w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded text-sm text-white disabled:opacity-50';
        const QDEV_GHOST = 'flex items-center gap-2 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed bg-proxmox-card border border-proxmox-border text-gray-300 hover:text-white hover:border-gray-500';
        const QDEV_PRIMARY = 'flex items-center gap-2 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed bg-proxmox-orange hover:bg-orange-600 text-white';
        const QDEV_DANGER = 'flex items-center gap-2 px-3 py-1.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed bg-red-600 hover:bg-red-700 text-white';
        const QDEV_NOTE = {
            ok: 'rounded-lg p-3 text-sm border bg-green-500/10 border-green-500/30 text-green-300',
            bad: 'rounded-lg p-3 text-sm border bg-red-500/10 border-red-500/30 text-red-300',
            warn: 'rounded-lg p-3 text-sm border bg-yellow-500/10 border-yellow-500/40 text-yellow-200',
            info: 'rounded-lg p-3 text-sm border bg-blue-500/10 border-blue-500/30 text-gray-300',
        };
        // the same allowlists the server has; it checks again whatever is sent
        const QDEV_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
        const QDEV_USER_RE = /^[a-z_][a-z0-9_.-]{0,31}$/;
        const QDEV_HOST_ID_RE = /^[0-9a-f]{12}$/;
        const QDEV_JOB_RE = /^[0-9a-f]{16}$/;

        // one request: {ok, status, data, error}, error being the server's own sentence
        async function qdevApi(getAuthHeaders, method, path, body, timeoutMs = 30000) {
            const ctrl = new AbortController();
            const timer = setTimeout(() => ctrl.abort(), timeoutMs);
            try {
                const res = await fetch(`${API_URL}${path}`, {
                    method, credentials: 'include', signal: ctrl.signal,
                    headers: { ...getAuthHeaders(), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
                    body: body !== undefined ? JSON.stringify(body) : undefined,
                });
                const data = await res.json().catch(() => null);
                const said = data && typeof data.error === 'string' ? data.error.trim() : '';
                return { ok: res.ok, status: res.status, data, error: said };
            } catch (e) {
                return { ok: false, status: 0, data: null, error: '', timedOut: !!(e && e.name === 'AbortError') };
            } finally {
                clearTimeout(timer);
            }
        }
        const qdevFailText = (t, r) => r.error || (r.timedOut ? t('qdevTimedOut') : t('qdevRequestFailed'));
        // a host with its port, an IPv6 address in brackets
        const qdevHostPort = (h, p) => `${String(h || '').includes(':') ? `[${h}]` : (h || '-')}:${p}`;
        // the classic layouts write a time in the browser's locale, the redesign in the UI language
        const qdevTime = (iso, redesigned) => {
            if (redesigned) return iso ? crFmtTime(iso) : '';
            const d = iso ? new Date(iso) : null;
            return d && !isNaN(d.getTime()) ? d.toLocaleTimeString() : '';
        };

        // whether this account may use the QNetd routes, asked once for every button on the page and
        // kept half a minute. 403 (an admin a tenant confines) and 404 (a server without the routes)
        // are a no; anything else is asked again the next time
        const qnetdAccess = { at: 0, value: null, pending: null };
        function qnetdProbe(getAuthHeaders) {
            if (qnetdAccess.value && Date.now() - qnetdAccess.at < 30000) return Promise.resolve(qnetdAccess.value);
            if (qnetdAccess.pending) return qnetdAccess.pending;
            qnetdAccess.pending = qdevApi(getAuthHeaders, 'GET', '/qnetd/hosts', undefined, 20000).then(r => {
                const value = { ok: r.ok, hosts: r.ok && Array.isArray(r.data?.hosts) ? r.data.hosts : [] };
                if (r.ok || r.status === 403 || r.status === 404) {
                    qnetdAccess.value = value;
                    qnetdAccess.at = Date.now();
                }
                qnetdAccess.pending = null;
                return value;
            });
            return qnetdAccess.pending;
        }
        function useQnetdAccess() {
            const { isAdmin, haReadOnly, getAuthHeaders } = useAuth();
            const [value, setValue] = useState(null);
            useEffect(() => {
                if (!isAdmin) return;
                let gone = false;
                qnetdProbe(getAuthHeaders).then(v => { if (!gone) setValue(v); });
                return () => { gone = true; };
            }, [isAdmin]);
            return isAdmin && !haReadOnly && value && value.ok ? value : null;
        }

        // a QDevice job, read every two seconds while it runs. lost: this instance forgot it (it
        // restarted, or the job aged out); stale: the last read got no answer
        function useQdevJob(getAuthHeaders, jobId) {
            const [view, setView] = useState({ job: null, lost: false, stale: false });
            useEffect(() => {
                setView({ job: null, lost: false, stale: false });
                if (!jobId || !QDEV_JOB_RE.test(jobId)) return;
                let gone = false, timer = null;
                const round = async () => {
                    const r = await qdevApi(getAuthHeaders, 'GET', `/qnetd/jobs/${jobId}`, undefined, 15000);
                    if (gone) return;
                    if (r.ok && r.data && typeof r.data === 'object' && r.data.id === jobId) {
                        setView({ job: r.data, lost: false, stale: false });
                        if (r.data.state !== 'running') return;
                    } else if (r.status === 404) {
                        setView(v => ({ ...v, lost: true, stale: false }));
                        return;
                    } else {
                        setView(v => ({ ...v, stale: true }));
                    }
                    timer = setTimeout(round, r.ok ? QDEV_POLL_MS : QDEV_POLL_MS * 3);
                };
                round();
                return () => { gone = true; clearTimeout(timer); };
            }, [jobId]);
            return view;
        }

        const QDEV_CHECK_KEYS = {
            busy: 'qdevChkBusy', cluster_type: 'cluster', cluster_connected: 'cluster', cluster_status: 'cluster',
            node_count_even: 'qdevChkEven', nodes_online: 'qdevChkOnline', quorate: 'qdevChkQuorate',
            not_a_node: 'qdevChkNotANode', qnetd_ready: 'qdevChkQnetd', node_access: 'qdevChkNodeAccess',
            packages: 'qdevChkPackages', qnetd_port: 'qdevChkPort', old_store: 'qdevChkOldStore',
            corosync_conf: 'qdevChkConf', cluster_name: 'qdevChkName', no_qdevice: 'qdevChkNoQdevice',
            two_node: 'qdevChkTwoNode', name_unique: 'qdevChkNameUnique', not_own_vm: 'qdevChkNotOwnVm',
            firewall: 'qdevChkFirewall', cert_on_file: 'qdevChkCertOnFile',
        };
        const QDEV_STEP_KEYS = {
            preflight: 'qdevStepPreflight', packages: 'qdevStepPackages', qnetd_init: 'qdevStepQnetdInit',
            qnetd_ca: 'qdevStepQnetdCa', node_store_reset: 'qdevStepStoreReset', node_ca: 'qdevStepNodeCa',
            node_crq: 'qdevStepNodeCrq', qnetd_sign: 'qdevStepSign', node_crt: 'qdevStepNodeCrt',
            node_p12: 'qdevStepNodeP12', corosync_conf: 'qdevStepConf', qdevice_start: 'qdevStepStart',
            corosync_reload: 'qdevStepReload', rollback: 'qdevStepRollback', remove: 'qdevStepRemove',
            plan: 'qdevStepPlan', qnetd_host: 'qdevStepQnetdHost', firewall: 'qdevStepFirewall',
        };
        const qdevStep = (t, step) => QDEV_STEP_KEYS[step] ? t(QDEV_STEP_KEYS[step]) : String(step || '-');
        // the states of a job, of one cluster in it and of a logged step
        const QDEV_STATES = {
            running: ['running', 'text-blue-300'], ok: ['done', 'text-green-400'], done: ['done', 'text-green-400'],
            failed: ['failed', 'text-red-400'], partial: ['qdevPartial', 'text-yellow-300'],
            waiting: ['qdevWaiting', 'text-gray-400'], skipped: ['qdevSkipped', 'text-gray-400'],
            warning: ['warning', 'text-yellow-300'],
        };
        function QdevState({ state }) {
            const { t } = useTranslation();
            const [key, cls] = QDEV_STATES[state] || [null, 'text-gray-400'];
            return <span data-qdev-state={state} className={cls}>{key ? t(key) : String(state || '-')}</span>;
        }

        // the guest check could not tell (no SMBIOS uuid, the configs unreadable): the one thing an
        // admin may confirm. Read from the checks themselves, not from needs_confirmation: a guest
        // check that failed (the QNetd host is a VM of the cluster, or has a node's uuid) is never
        // offered, whatever else the report says, and neither is one a plan leaves to the run
        // (deferred: the helper is not on the QNetd host yet)
        function qdevMayConfirm(report) {
            const guest = (report && Array.isArray(report.checks) ? report.checks : []).filter(c => c && c.id === 'not_own_vm');
            return guest.length > 0 && guest.every(c => c.ok === null && !c.deferred);
        }
        // every blocking check passed; one that could not tell whether the QNetd host is a guest of
        // the cluster only once the admin confirmed it is not. The server decides the same again.
        function qdevPasses(report, confirmed) {
            const checks = report && Array.isArray(report.checks) ? report.checks : [];
            const mayConfirm = qdevMayConfirm(report);
            return checks.length > 0 && checks.every(c => c && (c.ok === true || c.blocking === false
                || (c.id === 'not_own_vm' && c.ok === null && mayConfirm && !!confirmed)));
        }
        // the QNetd host holds a certificate for the cluster's name from an earlier setup: the sign
        // step would refuse it half way through the run, so the plan says so first
        const qdevCertHeld = (report) => (report && Array.isArray(report.checks) ? report.checks : [])
            .some(c => c && c.id === 'cert_on_file' && c.ok === false);
        // what that means, and the way out: the replace option, which reads the plan again (and so
        // takes the agreement back, as every option does)
        function QdevCertHeld({ onReplace, disabled }) {
            const { t } = useTranslation();
            return (
                <div className="space-y-2 mt-1" data-qdev-cert-held="">
                    <div className="text-xs text-yellow-200" style={{ overflowWrap: 'anywhere' }}>{t('qdevCertOnFile')}</div>
                    {onReplace && (
                        <button type="button" className={QDEV_GHOST} disabled={disabled} onClick={onReplace} data-qdev-cert-replace="">
                            <Icons.RefreshCw />{t('qdevCertReplace')}
                        </button>
                    )}
                </div>
            );
        }

        // over everything, the settings and the QDevice view it opens from included. Through a portal:
        // a fixed box inside a transformed parent would be placed by that parent
        function QdevDialog({ title, sub, wide = false, onClose, footer, data, children }) {
            const { t } = useTranslation();
            return ReactDOM.createPortal(
                <div className="fixed inset-0 z-[70] bg-black/60 flex items-center justify-center p-4" onClick={e => e.stopPropagation()}>
                    <div {...(data || {})} role="dialog" aria-modal="true"
                        className={`bg-proxmox-card border border-proxmox-border rounded-xl w-full ${wide ? 'max-w-4xl' : 'max-w-3xl'} max-h-[90vh] overflow-hidden flex flex-col`}>
                        <div className="p-4 border-b border-proxmox-border flex items-center justify-between gap-3">
                            <div className="min-w-0">
                                <h3 className="font-medium text-white flex items-center gap-2"><Icons.Scale />{title}</h3>
                                {sub && <div className="text-xs text-gray-500 mt-1 truncate">{sub}</div>}
                            </div>
                            <button type="button" onClick={onClose} title={t('close')} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white"><Icons.X /></button>
                        </div>
                        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-sm">{children}</div>
                        {footer && <div className="p-4 border-t border-proxmox-border flex flex-wrap items-center justify-end gap-2">{footer}</div>}
                    </div>
                </div>,
                document.body
            );
        }

        function QdevSpinner() {
            return <span className="animate-spin inline-flex"><Icons.Loader /></span>;
        }

        // what the checks of a setup found, each with the server's reason, and the nodes one by one.
        // passes: the verdict of a plan, where what the run fixes itself is no failure
        function QdevPreflight({ report, confirmed, onConfirm, onReplaceCert, disabled, passes: verdict }) {
            const { t } = useTranslation();
            const checks = Array.isArray(report?.checks) ? report.checks : [];
            const nodes = Array.isArray(report?.nodes) ? report.nodes : [];
            const passes = typeof verdict === 'boolean' ? verdict : qdevPasses(report, confirmed);
            const yesNo = (v) => v === true ? <span className="text-green-400">{t('yes')}</span>
                : v === false ? <span className="text-red-400">{t('no')}</span> : <span className="text-gray-500">-</span>;
            return (
                <div className="space-y-3" data-qdev-preflight={passes ? 'pass' : 'fail'}>
                    <div className={passes ? QDEV_NOTE.ok : QDEV_NOTE.bad}>{t(passes ? 'qdevPassed' : 'qdevNotPassed')}</div>
                    <ul className="space-y-1.5">
                        {checks.map((c, i) => {
                            // deferred: a plan leaves the check to the run, which makes it once the QNetd host is set up
                            const tone = c.ok === true ? 'ok' : c.deferred === true ? 'deferred' : c.blocking === false ? 'info' : c.ok === null ? 'unknown' : 'bad';
                            const color = { ok: 'text-green-400', bad: 'text-red-400', unknown: 'text-yellow-300', info: 'text-blue-300', deferred: 'text-gray-400' }[tone];
                            return (
                                <li key={`${c.id}-${i}`} data-qdev-check={c.id} data-qdev-check-tone={tone} className="flex items-start gap-2">
                                    <span className={`mt-0.5 flex-shrink-0 ${color}`}>
                                        {tone === 'ok' ? <Icons.CheckCircle /> : tone === 'bad' ? <Icons.XCircle /> : tone === 'unknown' ? <Icons.AlertTriangle />
                                            : tone === 'deferred' ? <Icons.Clock /> : <Icons.Info />}
                                    </span>
                                    <div className="min-w-0">
                                        <div className="text-gray-200">
                                            {QDEV_CHECK_KEYS[c.id] ? t(QDEV_CHECK_KEYS[c.id]) : String(c.id || '')}
                                            {tone === 'deferred' && <span className="ml-2 text-xs text-gray-500">{t('qdevChkDeferred')}</span>}
                                        </div>
                                        {c.id === 'cert_on_file' && c.ok === false ? <QdevCertHeld onReplace={onReplaceCert} disabled={disabled} />
                                            : c.message && <div className="text-xs text-gray-400" style={{ overflowWrap: 'anywhere' }}>{String(c.message)}</div>}
                                        {c.id === 'node_count_even' && c.ok === false && (
                                            <div data-qdev-odd="" className="text-xs text-red-300 mt-1">{t('qdevOddExplain')}</div>
                                        )}
                                    </div>
                                </li>
                            );
                        })}
                    </ul>
                    {qdevMayConfirm(report) && (
                        <label className="flex items-start gap-2 text-sm text-yellow-200 cursor-pointer">
                            <input type="checkbox" className="w-4 h-4 mt-0.5" checked={!!confirmed} disabled={disabled}
                                onChange={e => onConfirm(e.target.checked)} data-qdev-confirm-guest="" />
                            <span>{t('qdevConfirmNotGuest')}</span>
                        </label>
                    )}
                    {nodes.length > 0 && (
                        <div className="overflow-x-auto">
                            <table className="w-full text-xs">
                                <thead className="bg-proxmox-dark text-gray-400">
                                    <tr>
                                        <th className="text-left p-2">{t('node')}</th>
                                        <th className="text-left p-2">{t('online')}</th>
                                        <th className="text-left p-2">{t('qdevColSsh')}</th>
                                        <th className="text-left p-2">{t('qdevColPackage')}</th>
                                        <th className="text-left p-2">{t('qdevColPort')}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {nodes.map(n => (
                                        <React.Fragment key={n.node}>
                                            <tr data-qdev-node={n.node} className="border-t border-proxmox-border">
                                                <td className="p-2 text-gray-200">{n.node}</td>
                                                <td className="p-2">{yesNo(n.online)}</td>
                                                <td className="p-2">{yesNo(n.ssh)}</td>
                                                <td className="p-2">{yesNo(n.packages)}</td>
                                                <td className="p-2">{yesNo(n.port_open)}</td>
                                            </tr>
                                            {n.error && (
                                                <tr><td colSpan={5} className="px-2 pb-2 text-red-300" style={{ overflowWrap: 'anywhere' }}>{String(n.error)}</td></tr>
                                            )}
                                        </React.Fragment>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </div>
            );
        }

        // the step log of a job as the server keeps it (no secrets in it); names: cluster id -> label
        function QdevJobLog({ job, names }) {
            const { t } = useTranslation();
            const { isCorpRedesigned } = useLayout();
            const box = useRef(null);
            const steps = job && Array.isArray(job.steps) ? job.steps : [];
            const many = !!job && Array.isArray(job.cluster_ids) && job.cluster_ids.length > 1;
            useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; }, [steps.length]);
            return (
                <div ref={box} data-qdev-log="" className="max-h-64 overflow-y-auto rounded-lg border border-proxmox-border bg-black/30 p-2 font-mono text-xs space-y-1">
                    {steps.length === 0 && <div className="text-gray-500">{t('qdevLogEmpty')}</div>}
                    {steps.map((s, i) => (
                        <div key={i} data-qdev-step={s.step} data-qdev-step-state={s.state} className="flex flex-wrap gap-2">
                            <span className="text-gray-500">{qdevTime(s.at, isCorpRedesigned)}</span>
                            {many && <span className="text-gray-400">{(names && names[s.cluster_id]) || s.cluster_id}</span>}
                            <span className="text-gray-200">{qdevStep(t, s.step)}</span>
                            <QdevState state={s.state} />
                            {s.message && <span className="text-gray-400" style={{ overflowWrap: 'anywhere' }}>{String(s.message)}</span>}
                        </div>
                    ))}
                </div>
            );
        }

        // how one cluster came out of a job: done, or the step that failed and whether the nodes were
        // put back. name_exists: the QNetd host holds a certificate of that name from an earlier setup
        function QdevOutcome({ row, kind, hostName, onReplace, busy }) {
            const { t } = useTranslation();
            if (!row || row.state === 'running' || row.state === 'waiting') return null;
            if (row.state === 'done') return (
                <div className={QDEV_NOTE.ok} data-qdev-outcome="done">
                    {kind === 'remove' ? t('qdevRemoveDone') : t('qdevSetupDone').replace('{host}', () => hostName || '-')}
                </div>
            );
            if (row.state === 'skipped') return (
                <div className={QDEV_NOTE.warn} data-qdev-outcome="skipped">{t('qdevSkipped')}{row.error ? `: ${row.error}` : ''}</div>
            );
            return (
                <div className={`${QDEV_NOTE.bad} space-y-2`} data-qdev-outcome="failed" style={{ overflowWrap: 'anywhere' }}>
                    <div>{t('qdevFailedAt').replace('{step}', () => qdevStep(t, row.failed_step)).replace('{error}', () => row.error || '-')}</div>
                    {kind !== 'remove' && (row.rolled_back === true ? <div className="text-gray-300" data-qdev-rolled-back="">{t('qdevRolledBack')}</div>
                        : row.rolled_back === false ? <div className="text-yellow-200" data-qdev-rollback-incomplete="">{t('qdevRollbackIncomplete')}</div>
                        : <div className="text-gray-300" data-qdev-unchanged="">{t('qdevNothingChanged')}</div>)}
                    {row.code === 'plan_changed' && <div className="text-yellow-200" data-qdev-plan-changed="">{t('qdevPlanChanged')}</div>}
                    {row.code === 'name_exists' && onReplace && (
                        <div className="space-y-2" data-qdev-name-exists="">
                            <div className="text-gray-300">{t('qdevNameExists')}</div>
                            <button type="button" className={QDEV_GHOST} disabled={busy} onClick={onReplace} data-qdev-replace="">
                                <Icons.RefreshCw />{t('qdevReplaceCert')}
                            </button>
                        </div>
                    )}
                </div>
            );
        }

        // the state line of a job that runs or ran in a dialog
        function QdevJobState({ job, lost, stale, running }) {
            const { t } = useTranslation();
            return (
                <>
                    <div className="flex items-center gap-2" data-qdev-job={job ? job.state : 'loading'}>
                        {running && <span className="text-blue-300"><QdevSpinner /></span>}
                        <span className="text-gray-400">{t('status')}:</span>
                        {job ? <QdevState state={job.state} /> : <span className="text-gray-500">{t('loading')}</span>}
                    </div>
                    {lost && <div className={QDEV_NOTE.warn} data-qdev-lost="">{t('qdevJobLost')}</div>}
                    {stale && !lost && <div className="text-xs text-yellow-300">{t('qdevJobStale')}</div>}
                </>
            );
        }

        // LW Oct 2026 - the plan of a setup (GET /clusters/<id>/qdevice/plan): what the server will do
        // for exactly the options on screen, item by item, and the digest of it. The admin agrees to
        // that plan per cluster and Start sends its digest; the server refuses a setup without one and
        // stops one whose plan changed in between. The plan read itself changes nothing anywhere.
        const QDEV_DIGEST_RE = /^[0-9a-f]{64}$/;
        // the firewalls PegaProx opens the QNetd port with itself; any other one it only reads
        const QDEV_FW_MANAGED = ['ufw', 'firewalld'];
        const QDEV_ITEM_KEYS = {
            qnetd_helper_install: 'qdevItemHelperInstall', qnetd_helper_update: 'qdevItemHelperUpdate',
            qnetd_packages: 'qdevItemQnetdPackages', qnetd_ca: 'qdevItemQnetdCa', qnetd_tls: 'qdevItemQnetdTls',
            qnetd_start: 'qdevItemQnetdStart', firewall_open: 'qdevItemFirewallOpen', node_packages: 'qdevItemNodePackages',
            node_certs: 'qdevItemNodeCerts', corosync_conf: 'qdevItemConf', qdevice_service: 'qdevItemService',
            corosync_reload: 'qdevItemReload', votes: 'qdevItemVotes', cert_replace: 'qdevItemCertReplace',
            node_store_reset: 'qdevItemStoreReset',
        };
        // the helper is not on the QNetd host yet: what its init does there, each only where needed
        const QDEV_ITEM_IF_NEEDED = {
            qnetd_packages: 'qdevItemQnetdPackagesIfNeeded', qnetd_ca: 'qdevItemQnetdCaIfNeeded',
            qnetd_tls: 'qdevItemQnetdTlsIfNeeded', qnetd_start: 'qdevItemQnetdStartIfNeeded',
        };
        function qdevItemKey(entry) {
            const p = entry.params && typeof entry.params === 'object' ? entry.params : {};
            if (p.if_needed === true && QDEV_ITEM_IF_NEEDED[entry.id]) return QDEV_ITEM_IF_NEEDED[entry.id];
            // which of ufw and firewalld is known once the helper answers there
            if (entry.id === 'firewall_open' && !p.backend) return 'qdevItemFirewallOpenAny';
            return QDEV_ITEM_KEYS[entry.id];
        }
        const QDEV_WARN_KEYS = {
            ha_group_local: 'qdevWarnHaLocal', unverified_host: 'qdevWarnUnverified',
            firewall_manual: 'qdevFwUnmanaged', ha_resources: 'qdevWarnHaResources',
        };
        const qdevPlanOk = (d) => !!d && typeof d === 'object' && !!d.plan && typeof d.plan === 'object'
            && Array.isArray(d.plan.items) && QDEV_DIGEST_RE.test(String(d.plan.digest || ''));
        // a plan parameter as text: a list joined, anything that is no plain value left out
        const qdevParam = (v) => Array.isArray(v) ? v.filter(x => typeof x === 'string' || typeof x === 'number').join(', ')
            : (typeof v === 'string' || typeof v === 'number') ? String(v) : '';
        // an item or a warning in this language, its params put in. The server's English sentence
        // where the id is one this page does not know, or a param the sentence needs is missing
        function qdevPlanText(t, key, entry) {
            const fallback = typeof entry.text === 'string' && entry.text ? entry.text : String(entry.id || '');
            if (!key) return fallback;
            const params = entry.params && typeof entry.params === 'object' ? entry.params : {};
            let missing = false;
            const out = t(key).replace(/\{([a-z_]+)\}/g, (mark, name) => {
                const v = qdevParam(params[name]);
                if (!v) missing = true;
                return v;
            });
            return missing ? fallback : out;
        }
        // what the firewall of the QNetd host means for Open port: sidecar (Docker publishes the port),
        // managed (ufw or firewalld, PegaProx adds the rules), unmanaged (another one, opened by hand),
        // none (nothing active) or unknown (the helper there cannot tell yet)
        function qdevFirewallState(kind, fw) {
            if (kind === 'sidecar') return 'sidecar';
            if (!fw || typeof fw !== 'object' || typeof fw.backend !== 'string' || !fw.backend) return 'unknown';
            if (fw.backend === 'none') return 'none';
            return fw.managed === true && QDEV_FW_MANAGED.includes(fw.backend) ? 'managed' : 'unmanaged';
        }
        // opened by default only where PegaProx opens it itself and the firewall is known to block it
        const qdevFirewallDefault = (kind, fw) => qdevFirewallState(kind, fw) === 'managed' && fw.blocking === true;
        const qdevPlanQuery = (o) => {
            const q = new URLSearchParams({ qnetd_id: o.qnetd_id });
            ['install_packages', 'open_firewall', 'confirm_unverified_host', 'replace_certificate'].forEach(k => { if (o[k]) q.set(k, '1'); });
            return q.toString();
        };

        // the lines an admin runs (or puts into host.fw) on the QNetd host, with a copy button
        function QdevManual({ text }) {
            const { t } = useTranslation();
            const lines = typeof text === 'string' ? text.trim().slice(0, 8000) : '';
            if (!lines) return null;
            return (
                <div className="rounded-lg border border-proxmox-border bg-black/30" data-qdev-manual="">
                    <div className="flex items-center justify-between gap-2 px-2 py-1 border-b border-proxmox-border">
                        <span className="text-xs text-gray-400">{t('qdevManualTitle')}</span>
                        <span className="flex items-center gap-1 text-xs text-gray-400" data-qdev-copy="">
                            <CopyButton value={lines} title={t('qdevCopy')} />{t('qdevCopy')}
                        </span>
                    </div>
                    <pre className="p-2 text-xs text-gray-200 font-mono whitespace-pre-wrap" style={{ overflowWrap: 'anywhere' }}>{lines}</pre>
                </div>
            );
        }

        // Open port on the QNetd host for the cluster nodes, and why it is ticked or not. fw is the
        // firewall of the plan: undefined while none was read, null where the server could not tell
        function QdevFirewall({ kind, fw, port, value, onChange, disabled }) {
            const { t } = useTranslation();
            const state = qdevFirewallState(kind, fw);
            if (state === 'sidecar') return <div className={QDEV_NOTE.info} data-qdev-fw="sidecar">{t('qdevFwSidecar')}</div>;
            const backend = fw && typeof fw.backend === 'string' ? fw.backend : '';
            const shown = fw && Number.isInteger(fw.port) ? fw.port : (port || 5403);
            const sources = fw && Array.isArray(fw.sources) ? fw.sources.filter(s => typeof s === 'string') : [];
            const say = (key) => t(key).replace('{backend}', () => backend);
            const why = fw === undefined ? ''
                : state === 'managed' ? say(fw.blocking === true ? 'qdevFwBlocks' : fw.blocking === false ? 'qdevFwPasses' : 'qdevFwMaybe')
                : state === 'none' ? t('qdevFwNone') : state === 'unmanaged' ? say('qdevFwUnmanaged') : t('qdevFwUnknown');
            const can = state === 'managed' || state === 'unknown';
            return (
                <div className="space-y-2" data-qdev-fw={fw === undefined ? 'unread' : state}>
                    <label className="flex items-start gap-2 cursor-pointer">
                        <input type="checkbox" className="w-4 h-4 mt-0.5" checked={can && !!value} disabled={disabled || !can}
                            onChange={e => onChange(e.target.checked)} data-qdev-firewall="" />
                        <span>
                            <span className="text-gray-200 flex items-center gap-2"><Icons.Shield />{t('qdevFwOpen').replace('{port}', () => String(shown))}</span>
                            {why && <span className="block text-xs text-gray-400 mt-1" data-qdev-fw-why="">{why}</span>}
                            {can && sources.length > 0 && (
                                <span className="block text-xs text-gray-500 mt-1 font-mono" data-qdev-fw-sources="" style={{ overflowWrap: 'anywhere' }}>
                                    {t('qdevFwSources').replace('{sources}', () => sources.join(', '))}
                                </span>
                            )}
                        </span>
                    </label>
                    {state === 'unmanaged' && <QdevManual text={fw.manual} />}
                </div>
            );
        }

        // what a setup is going to do, grouped by where: the QNetd host, each node, the cluster; then
        // what the admin should know before agreeing
        const QDEV_WHERE_RANK = { qnetd: 0, node: 1, nodes: 2, cluster: 3 };
        function QdevPlan({ data, hostName, clusterName }) {
            const { t } = useTranslation();
            const items = (Array.isArray(data?.plan?.items) ? data.plan.items : []).filter(i => i && typeof i === 'object' && typeof i.id === 'string');
            const warnings = (Array.isArray(data?.warnings) ? data.warnings : []).filter(w => w && typeof w === 'object' && typeof w.id === 'string');
            const groups = [];
            items.forEach(i => {
                const node = i.where === 'node' && typeof i.node === 'string' && i.node ? i.node : '';
                const key = i.where === 'qnetd' ? 'qnetd' : i.where === 'node' ? (node ? `node:${node}` : 'nodes') : 'cluster';
                let g = groups.find(x => x.key === key);
                if (!g) {
                    g = { key, rank: QDEV_WHERE_RANK[node ? 'node' : key], items: [],
                          title: key === 'qnetd' ? t('qdevWhereQnetd').replace('{host}', () => hostName || '-')
                              : node ? t('qdevWhereNode').replace('{node}', () => node)
                              : key === 'nodes' ? t('qdevWhereNodes') : t('qdevWhereCluster').replace('{cluster}', () => clusterName || '-') };
                    groups.push(g);
                }
                g.items.push(i);
            });
            // the QNetd host first, the cluster last; within each the order of the server
            groups.sort((a, b) => a.rank - b.rank);
            return (
                <div className="space-y-3" data-qdev-plan={data?.plan?.digest || ''}>
                    <div className="text-gray-200 font-medium">{t('qdevPlanTitle')}</div>
                    {groups.length === 0 && <div className="text-gray-500">{t('qdevPlanEmpty')}</div>}
                    {groups.map(g => (
                        <div key={g.key} className="rounded-lg border border-proxmox-border bg-proxmox-dark p-3" data-qdev-plan-group={g.key}>
                            <div className="text-xs text-gray-400 mb-1 flex items-center gap-2">{g.key === 'cluster' ? <Icons.Database /> : <Icons.Server />}{g.title}</div>
                            <ul className="space-y-1">
                                {g.items.map((i, n) => (
                                    <li key={`${i.id}-${n}`} data-qdev-item={i.id} className="flex items-start gap-2 text-gray-200" style={{ overflowWrap: 'anywhere' }}>
                                        <span className="mt-0.5 flex-shrink-0 text-proxmox-orange"><Icons.ChevronRight /></span>
                                        <span>{qdevPlanText(t, qdevItemKey(i), i)}</span>
                                    </li>
                                ))}
                            </ul>
                        </div>
                    ))}
                    {warnings.map((w, n) => (
                        <div key={`${w.id}-${n}`} data-qdev-warning={w.id} className={`${QDEV_NOTE.warn} space-y-2`} style={{ overflowWrap: 'anywhere' }}>
                            <div className="flex items-start gap-2"><span className="flex-shrink-0"><Icons.AlertTriangle /></span><span>{qdevPlanText(t, QDEV_WARN_KEYS[w.id], w)}</span></div>
                            {w.id === 'firewall_manual' && <QdevManual text={w.params && w.params.manual} />}
                        </div>
                    ))}
                </div>
            );
        }

        const QDEV_WIZARD = [['where', 'qdevWizWhere'], ['options', 'qdevWizOptions'], ['review', 'qdevWizReview']];
        function QdevSteps({ step }) {
            const { t } = useTranslation();
            const at = QDEV_WIZARD.findIndex(([s]) => s === step);
            return (
                <ol className="flex flex-wrap items-center gap-2 text-xs" data-qdev-steps={step}>
                    {QDEV_WIZARD.map(([s, key], i) => (
                        <li key={s} className="flex items-center gap-2">
                            {i > 0 && <span className="text-gray-500"><Icons.ChevronRight /></span>}
                            <span className={`px-2 py-0.5 rounded-full border ${i === at ? 'bg-proxmox-orange border-proxmox-orange text-white'
                                : i < at ? 'border-green-500/30 text-green-400' : 'border-proxmox-border text-gray-500'}`}>{`${i + 1}. ${t(key)}`}</span>
                        </li>
                    ))}
                </ol>
            );
        }

        // Set up QDevice for one cluster: Where (a QNetd host PegaProx knows, or a new one saved here
        // first, as a record only), Options, Review (the plan, the checks and the admin's yes for this
        // cluster), then the job with its log. Every option change asks for the plan again and takes
        // the yes back. Closing the window leaves the job running; opening it again follows it.
        function QdeviceSetupDialog({ clusterId, clusterName, nodeCount, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [hosts, setHosts] = useState(null);
            const [meta, setMeta] = useState({});
            const [loadError, setLoadError] = useState('');
            const [step, setStep] = useState('where');
            const [choice, setChoice] = useState('');          // a host id, or new:ssh / new:local / new:sidecar
            const [install, setInstall] = useState(true);
            const [openFw, setOpenFw] = useState(false);
            const [confirmed, setConfirmed] = useState(false);
            const [replace, setReplace] = useState(false);
            const [plan, setPlan] = useState(null);            // {opts, data, last, error, loading}
            const [consent, setConsent] = useState(false);
            const [refused, setRefused] = useState('');
            const [starting, setStarting] = useState(false);
            const [jobId, setJobId] = useState(null);
            const { job, lost, stale } = useQdevJob(getAuthHeaders, jobId);
            const seq = useRef(0);
            // the host whose firewall default is decided: once per host, never over the admin's own tick
            const fwSettled = useRef('');
            const odd = Number.isInteger(nodeCount) && nodeCount % 2 === 1;
            const cid = encodeURIComponent(clusterId);
            const hostId = QDEV_HOST_ID_RE.test(choice) ? choice : '';
            const host = (hosts || []).find(h => h.id === (job ? job.qnetd_id : hostId)) || null;
            const kind = host ? host.kind : choice.startsWith('new:') ? choice.slice(4) : '';
            const opts = { qnetd_id: hostId, install_packages: install, open_firewall: kind !== 'sidecar' && openFw,
                           confirm_unverified_host: confirmed, replace_certificate: replace };

            const takeHosts = (h) => {
                if (!h.ok) { setLoadError(qdevFailText(t, h)); setHosts(prev => prev || []); return null; }
                const list = (Array.isArray(h.data?.hosts) ? h.data.hosts : []).filter(x => x && QDEV_HOST_ID_RE.test(x.id || ''));
                setLoadError('');
                setHosts(list);
                setMeta({ transports: h.data.transports, port: h.data.default_port,
                          members: Number.isInteger(h.data.ha_members) ? h.data.ha_members : 1 });
                return list;
            };
            useEffect(() => {
                let gone = false;
                (async () => {
                    const [h, j] = await Promise.all([qdevApi(getAuthHeaders, 'GET', '/qnetd/hosts'),
                                                      qdevApi(getAuthHeaders, 'GET', '/qnetd/jobs')]);
                    if (gone) return;
                    // a setup of this cluster that still runs (the window was closed meanwhile): follow it
                    const runs = j.ok && Array.isArray(j.data?.jobs) ? j.data.jobs : [];
                    const run = runs.find(x => x && x.state === 'running' && x.kind !== 'remove'
                        && Array.isArray(x.cluster_ids) && x.cluster_ids.includes(clusterId) && QDEV_JOB_RE.test(x.id || ''));
                    if (run) {
                        setJobId(run.id);
                        if (QDEV_HOST_ID_RE.test(run.qnetd_id || '')) setChoice(run.qnetd_id);
                    }
                    const list = takeHosts(h);
                    if (!run && list && list.length === 1) setChoice(list[0].id);
                })();
                return () => { gone = true; };
            }, [clusterId]);

            const fetchPlan = async (o) => {
                const mine = ++seq.current;
                setConsent(false);
                if (!QDEV_HOST_ID_RE.test(o.qnetd_id || '')) { setPlan(null); return; }
                // what was read for this host stays on screen (the firewall above all) until the new answer
                setPlan(prev => ({ opts: o, data: null, error: '', loading: true,
                                   last: prev && prev.opts.qnetd_id === o.qnetd_id ? (prev.data || prev.last) : null }));
                // read-only, but it asks the QNetd host and logs in to every node: minutes on a slow cluster
                const r = await qdevApi(getAuthHeaders, 'GET', `/clusters/${cid}/qdevice/plan?${qdevPlanQuery(o)}`, undefined, 240000);
                if (mine !== seq.current) return;
                const good = r.ok && qdevPlanOk(r.data);
                if (good && fwSettled.current !== o.qnetd_id) {
                    fwSettled.current = o.qnetd_id;
                    const k = ((hosts || []).find(h => h.id === o.qnetd_id) || {}).kind;
                    if (!o.open_firewall && qdevFirewallDefault(k, r.data.firewall)) {
                        // the plan with the port opened comes next; this one is never shown
                        setPlan(prev => ({ ...prev, last: r.data }));
                        setOpenFw(true);
                        return;
                    }
                }
                setPlan(prev => ({ opts: o, data: good ? r.data : null, last: prev ? prev.last : null,
                                   error: good ? '' : qdevFailText(t, r), loading: false }));
            };
            useEffect(() => { if (!jobId) fetchPlan(opts); }, [hostId, install, openFw, confirmed, replace, jobId]);

            const pick = (next) => {
                setChoice(next);
                setOpenFw(false);
                setConfirmed(false);
                setReplace(false);
                setRefused('');
            };
            // a host saved from the form here: a record only, nothing ran on it yet
            const created = async (rec) => {
                qnetdAccess.at = 0;
                const id = rec && QDEV_HOST_ID_RE.test(rec.id || '') ? rec.id : '';
                const list = takeHosts(await qdevApi(getAuthHeaders, 'GET', '/qnetd/hosts')) || [];
                if (!id) return;
                if (!list.some(h => h.id === id)) setHosts(prev => [...(prev || []), rec]);
                pick(id);
                setStep('options');
            };
            const start = async () => {
                const p = plan;
                if (!p || p.loading || !p.data || p.data.ok !== true || !consent || !QDEV_HOST_ID_RE.test(p.opts.qnetd_id)) return;
                setStarting(true);
                setRefused('');
                // the options this plan was made with, and its digest: what the admin agreed to
                const r = await qdevApi(getAuthHeaders, 'POST', `/clusters/${cid}/qdevice/setup`, {
                    ...p.opts, consent: { accepted: true, digest: p.data.plan.digest } });
                setStarting(false);
                if (!r.ok || !QDEV_JOB_RE.test(r.data?.job_id || '')) {
                    setRefused(qdevFailText(t, r));
                    if (r.data && r.data.code === 'consent_required') fetchPlan(p.opts);
                    return;
                }
                setJobId(r.data.job_id);
            };
            const again = (withReplace) => {
                if (withReplace) setReplace(true);
                setRefused('');
                setStep('review');
                setJobId(null);
            };

            const row = job && job.clusters ? job.clusters[clusterId] : null;
            const finished = !!job && job.state !== 'running';
            const running = !!jobId && !lost && !finished;
            const loading = !!plan && plan.loading;
            const data = plan ? plan.data : null;
            const fw = data ? data.firewall : plan && plan.last ? plan.last.firewall : undefined;
            const busy = loading || starting;
            const canNext = step === 'where' ? !!hostId : !!data && !loading;
            const canAgree = !!data && !loading && data.ok === true;
            const canStart = !jobId && !starting && canAgree && consent;
            const newKinds = ['ssh', 'local', 'sidecar'].filter(k => k === 'ssh' || (meta.transports && meta.transports[k]
                && meta.transports[k].available === true && !(hosts || []).some(h => h.kind === k)));
            const planState = (
                <>
                    {loading && <div className="flex items-center gap-2 text-gray-400" data-qdev-checking=""><QdevSpinner />{t('qdevChecking')}</div>}
                    {plan && plan.error && <div role="alert" className={QDEV_NOTE.bad} data-qdev-plan-error="" style={{ overflowWrap: 'anywhere' }}>{plan.error}</div>}
                </>
            );
            return (
                <QdevDialog data={{ 'data-qdev-setup': clusterId, 'data-qdev-step': jobId ? 'job' : step }} title={t('qdevSetup')} sub={clusterName} onClose={onClose}
                    footer={<>
                        {running && <span className="text-xs text-gray-400 mr-auto">{t('qdevRunsInBackground')}</span>}
                        {!jobId && step !== 'where' && (
                            <button type="button" className={QDEV_GHOST} disabled={starting} onClick={() => setStep(step === 'review' ? 'options' : 'where')} data-qdev-back="">
                                <Icons.ChevronLeft />{t('back')}
                            </button>
                        )}
                        {!jobId && step !== 'where' && hostId && (
                            <button type="button" className={QDEV_GHOST} disabled={busy} onClick={() => fetchPlan(opts)} data-qdev-recheck="">
                                <Icons.RefreshCw />{t('qdevCheckAgain')}
                            </button>
                        )}
                        {finished && row && row.state !== 'done' && (
                            <button type="button" className={QDEV_GHOST} disabled={starting} onClick={() => again(false)} data-qdev-again="">
                                <Icons.RefreshCw />{t('qdevCheckAgain')}
                            </button>
                        )}
                        {!jobId && step !== 'review' && (
                            <button type="button" className={QDEV_PRIMARY} disabled={!canNext} onClick={() => setStep(step === 'where' ? 'options' : 'review')} data-qdev-next="">
                                {t('qdevNext')}<Icons.ChevronRight />
                            </button>
                        )}
                        {!jobId && step === 'review' && (
                            <button type="button" className={QDEV_PRIMARY} disabled={!canStart} onClick={start} data-qdev-start="">
                                {starting ? <QdevSpinner /> : <Icons.Play />}{t('qdevStart')}
                            </button>
                        )}
                        <button type="button" className={QDEV_GHOST} onClick={onClose}>{t('close')}</button>
                    </>}>
                    {!jobId && <QdevSteps step={step} />}
                    {odd && (
                        <div data-qdev-odd-hint="" className={QDEV_NOTE.warn}>
                            {t('qdevOddNodes').replace('{n}', () => String(nodeCount))} {t('qdevOddExplain')}
                        </div>
                    )}
                    {!jobId && step === 'where' && (hosts === null ? <div className="text-gray-400">{t('loading')}</div> : (
                        <div className="space-y-2" data-qdev-where="">
                            <div className="text-xs text-gray-400">{t('qdevPickHost')}</div>
                            {loadError && <div className={QDEV_NOTE.bad} role="alert">{loadError}</div>}
                            {hosts.length === 0 && !loadError && <div className="text-gray-500" data-qdev-no-hosts="">{t('qnetdNoHosts')}</div>}
                            {hosts.map(h => {
                                const st = qnetdHostState(h.status);
                                const [stKey, stCls] = QNETD_STATE[st];
                                return (
                                    <label key={h.id} data-qdev-where-host={h.id}
                                        className={`flex items-start gap-3 rounded-lg border p-3 cursor-pointer ${choice === h.id ? 'border-proxmox-orange bg-proxmox-dark' : 'border-proxmox-border'}`}>
                                        <input type="radio" name="qdev-where" className="mt-1" checked={choice === h.id} disabled={starting} onChange={() => pick(h.id)} />
                                        <span className="min-w-0 flex-1">
                                            <span className="flex flex-wrap items-center gap-2">
                                                <span className="text-white font-medium">{h.name}</span>
                                                <span className="px-2 py-0.5 rounded-full border text-xs bg-proxmox-card border-proxmox-border text-gray-300">
                                                    {QNETD_KIND_KEYS[h.kind] ? t(QNETD_KIND_KEYS[h.kind]) : String(h.kind || '-')}
                                                </span>
                                                <span className={`px-2 py-0.5 rounded-full border text-xs ${stCls}`} data-qdev-where-state={st}>{t(stKey)}</span>
                                            </span>
                                            <span className="block text-xs text-gray-400 font-mono mt-1">{qdevHostPort(h.address, h.port)}</span>
                                        </span>
                                    </label>
                                );
                            })}
                            {newKinds.map(k => (
                                <label key={k} data-qdev-where-new={k}
                                    className={`flex items-start gap-3 rounded-lg border p-3 cursor-pointer ${choice === `new:${k}` ? 'border-proxmox-orange bg-proxmox-dark' : 'border-proxmox-border'}`}>
                                    <input type="radio" name="qdev-where" className="mt-1" checked={choice === `new:${k}`} disabled={starting} onChange={() => pick(`new:${k}`)} />
                                    <span className="min-w-0 flex-1">
                                        <span className="flex items-center gap-2 text-white"><Icons.Plus />{t(k === 'ssh' ? 'qdevWizNewSsh' : QNETD_KIND_KEYS[k])}</span>
                                        <span className="block text-xs text-gray-400 mt-1">{t(QNETD_KIND_DESC[k])}</span>
                                    </span>
                                </label>
                            ))}
                            {(kind === 'local' || kind === 'sidecar') && meta.members > 1 && (
                                <div className={QDEV_NOTE.warn} data-qdev-ha-warn="">{t('qdevWarnHaLocal')}</div>
                            )}
                            {choice.startsWith('new:') && (
                                <div className="space-y-2">
                                    <p className="text-xs text-gray-400">{t('qdevWizNewHint')}</p>
                                    <QnetdHostForm key={choice} fixedKind={kind} transports={meta.transports} defaultPort={meta.port}
                                        onCancel={() => pick('')} onDone={(_edited, rec) => created(rec)} />
                                </div>
                            )}
                        </div>
                    ))}
                    {!jobId && step === 'options' && (
                        <div className="space-y-4" data-qdev-options="">
                            <div className="text-gray-400" data-qdev-wiz-host="">
                                {t('qdevWizHost').replace('{host}', () => host ? `${host.name} (${qdevHostPort(host.address, host.port)})` : '-')}
                            </div>
                            <label className="flex items-start gap-2 cursor-pointer">
                                <input type="checkbox" className="w-4 h-4 mt-0.5" checked={install} disabled={busy}
                                    onChange={e => setInstall(e.target.checked)} data-qdev-install="" />
                                <span>
                                    <span className="text-gray-200">{t('qdevInstallPackages')}</span>
                                    <span className="block text-xs text-gray-500">{t('qdevInstallHint')}</span>
                                </span>
                            </label>
                            <QdevFirewall kind={kind} fw={fw} port={host ? host.port : null} value={openFw} disabled={busy || !plan}
                                onChange={v => { fwSettled.current = hostId; setOpenFw(v); }} />
                            {planState}
                        </div>
                    )}
                    {!jobId && step === 'review' && (
                        <div className="space-y-4" data-qdev-review="">
                            <p className="text-gray-400">{t('qdevSetupIntro')}</p>
                            {planState}
                            {data && !loading && (
                                <>
                                    <QdevPlan data={data} hostName={host ? host.name : ''} clusterName={clusterName || clusterId} />
                                    <div>
                                        <div className="text-xs text-gray-400 mb-1">{t('qdevShowChecks')}</div>
                                        <QdevPreflight report={data.preflight} confirmed={confirmed} onConfirm={setConfirmed} disabled={busy} passes={data.ok === true}
                                            onReplaceCert={() => { setRefused(''); setReplace(true); }} />
                                    </div>
                                    <label className={`flex items-start gap-2 rounded-lg border p-3 ${canAgree ? 'cursor-pointer border-proxmox-orange' : 'border-proxmox-border opacity-50'}`}>
                                        <input type="checkbox" className="w-4 h-4 mt-0.5" checked={consent} disabled={!canAgree || starting}
                                            onChange={e => setConsent(e.target.checked)} data-qdev-consent="" />
                                        <span>
                                            <span className="text-white font-medium">{t('qdevConsent').replace('{cluster}', () => clusterName || clusterId)}</span>
                                            <span className="block text-xs text-gray-400 mt-1">{t('qdevConsentHint')}</span>
                                        </span>
                                    </label>
                                </>
                            )}
                        </div>
                    )}
                    {refused && <div role="alert" className={QDEV_NOTE.bad} data-qdev-refused="" style={{ overflowWrap: 'anywhere' }}>{refused}</div>}
                    {jobId && (
                        <div className="space-y-3">
                            <QdevJobState job={job} lost={lost} stale={stale} running={running} />
                            <QdevOutcome row={row} kind="setup" hostName={host ? host.name : ''} busy={starting}
                                onReplace={finished ? () => again(true) : null} />
                            <div>
                                <div className="text-xs text-gray-400 mb-1">{t('qdevLog')}</div>
                                <QdevJobLog job={job} />
                            </div>
                        </div>
                    )}
                </QdevDialog>
            );
        }

        // Remove QDevice: pvecm qdevice remove on one node, after the admin typed the word
        function QdeviceRemoveDialog({ clusterId, clusterName, attachment, onClose }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [typed, setTyped] = useState('');
            const [busy, setBusy] = useState(false);
            const [refused, setRefused] = useState('');
            const [jobId, setJobId] = useState(null);
            const { job, lost, stale } = useQdevJob(getAuthHeaders, jobId);
            useEffect(() => {
                let gone = false;
                qdevApi(getAuthHeaders, 'GET', '/qnetd/jobs').then(r => {
                    if (gone || !r.ok || !Array.isArray(r.data?.jobs)) return;
                    const run = r.data.jobs.find(x => x && x.state === 'running' && x.kind === 'remove'
                        && Array.isArray(x.cluster_ids) && x.cluster_ids.includes(clusterId) && QDEV_JOB_RE.test(x.id || ''));
                    if (run) setJobId(run.id);
                });
                return () => { gone = true; };
            }, [clusterId]);
            const remove = async () => {
                if (typed !== 'REMOVE') return;
                setBusy(true);
                setRefused('');
                const r = await qdevApi(getAuthHeaders, 'POST', `/clusters/${encodeURIComponent(clusterId)}/qdevice/remove`, {});
                setBusy(false);
                if (!r.ok || !QDEV_JOB_RE.test(r.data?.job_id || '')) { setRefused(qdevFailText(t, r)); return; }
                setTyped('');
                setJobId(r.data.job_id);
            };
            const row = job && job.clusters ? job.clusters[clusterId] : null;
            const running = !!jobId && !lost && (!job || job.state === 'running');
            return (
                <QdevDialog data={{ 'data-qdev-remove': clusterId }} title={t('qdevRemove')} sub={clusterName} onClose={onClose}
                    footer={<>
                        {running && <span className="text-xs text-gray-400 mr-auto">{t('qdevRunsInBackground')}</span>}
                        {!jobId && (
                            <button type="button" className={QDEV_DANGER} disabled={typed !== 'REMOVE' || busy} onClick={remove} data-qdev-remove-go="">
                                {busy ? <QdevSpinner /> : <Icons.Trash />}{t('qdevRemove')}
                            </button>
                        )}
                        <button type="button" className={QDEV_GHOST} onClick={onClose}>{jobId ? t('close') : t('cancel')}</button>
                    </>}>
                    <div className={QDEV_NOTE.warn}>{t('qdevRemoveDesc')}</div>
                    {attachment && (
                        <div className="text-gray-400" data-qdev-attached-to="">{t('qdevRemoveVia').replace('{host}', () => attachment.host || '-')}</div>
                    )}
                    {attachment && <div className="text-gray-400" data-qdev-remove-firewall="">{t('qdevRemoveFirewall')}</div>}
                    {!jobId && (
                        <div>
                            <label className="block text-xs text-gray-400 mb-1" htmlFor={`qdev-remove-${clusterId}`}>
                                {t('pgHaTypeToConfirm').replace('{word}', 'REMOVE')}
                            </label>
                            <input id={`qdev-remove-${clusterId}`} value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off"
                                spellCheck={false} placeholder="REMOVE" className={`${QDEV_FIELD} font-mono`} data-qdev-remove-typed="" />
                        </div>
                    )}
                    {refused && <div role="alert" className={QDEV_NOTE.bad} data-qdev-refused="" style={{ overflowWrap: 'anywhere' }}>{refused}</div>}
                    {jobId && (
                        <div className="space-y-3">
                            <QdevJobState job={job} lost={lost} stale={stale} running={running} />
                            <QdevOutcome row={row} kind="remove" />
                            <div>
                                <div className="text-xs text-gray-400 mb-1">{t('qdevLog')}</div>
                                <QdevJobLog job={job} />
                            </div>
                        </div>
                    )}
                </QdevDialog>
            );
        }

        // the Set up button next to the nodes of a cluster without a QDevice (q is what /qdevice
        // said). It stays while its window is open, also once the cluster has its QDevice; the
        // cluster's QDevice is read again when the window closes. While the notice of the cluster
        // shows (QdeviceHint, with a Set up button of its own) it gives way, and is back once the
        // notice is hidden.
        function QdeviceSetupButton({ clusterId, clusterName, q, nodeCount, corporate = false, onChanged }) {
            const { t } = useTranslation();
            const access = useQnetdAccess();
            const [open, setOpen] = useState(false);
            const hintHidden = useQdevHintHidden(clusterId);
            const absent = !!q && q.present === false && !q.refused;
            const hinted = qdevHintShows(access, q, nodeCount, hintHidden);
            if (!clusterId || (!open && (!access || !absent || hinted))) return null;
            const odd = Number.isInteger(nodeCount) && nodeCount % 2 === 1;
            const close = () => { setOpen(false); qnetdAccess.at = 0; if (onChanged) onChanged(); };
            return (
                <>
                    {(access && absent && !hinted) && (
                        <button type="button" data-qdev-setup-open={clusterId} onClick={() => setOpen(true)}
                            title={odd ? t('qdevOddNodes').replace('{n}', () => String(nodeCount)) : t('qdevSetupHint')}
                            className={corporate ? 'px-2 py-0.5 text-[11px] flex items-center gap-1'
                                : 'flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs text-gray-300 border border-proxmox-border hover:text-white hover:border-gray-500'}
                            style={corporate ? { color: '#49afd9', border: '1px solid #485764' } : undefined}>
                            <Icons.Scale className="w-3.5 h-3.5" />{t('qdevSetup')}
                        </button>
                    )}
                    {open && <QdeviceSetupDialog clusterId={clusterId} clusterName={clusterName} nodeCount={nodeCount} onClose={close} />}
                </>
            );
        }

        // the Remove button of the QDevice view, both layouts. It names the QNetd host where PegaProx
        // set the QDevice up; one set up by hand (pvecm) is removed the same way.
        function QdeviceRemoveButton({ clusterId, clusterName, present, corporate = false, onChanged }) {
            const { t } = useTranslation();
            const access = useQnetdAccess();
            const [open, setOpen] = useState(false);
            if (!clusterId || (!open && (!access || !present))) return null;
            let attachment = null;
            for (const h of (access ? access.hosts : [])) {
                const a = (Array.isArray(h.attachments) ? h.attachments : []).find(x => x && x.cluster_id === clusterId);
                if (a) { attachment = { ...a, host: h.name }; break; }
            }
            const close = () => { setOpen(false); qnetdAccess.at = 0; if (onChanged) onChanged(); };
            return (
                <>
                    {(access && present) && (
                        <button type="button" data-qdev-remove-open={clusterId} onClick={() => setOpen(true)}
                            className={corporate ? 'px-2 py-1 text-[11px] flex items-center gap-1'
                                : 'flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs text-red-300 border border-red-500/30 hover:bg-red-500/10'}
                            style={corporate ? { color: '#f54f47', border: '1px solid #485764' } : undefined}>
                            <Icons.Trash />{t('qdevRemove')}
                        </button>
                    )}
                    {open && <QdeviceRemoveDialog clusterId={clusterId} clusterName={clusterName} attachment={attachment} onClose={close} />}
                </>
            );
        }

        // LW Oct 2026 - the notice on the overview of a cluster with an even node count and no QDevice,
        // for an admin who may set one up. Hidden per cluster for 30 days in this browser: only the
        // time of the click is kept, under a key of its own
        const QDEV_HINT_DAYS = 30;
        const qdevHintKey = (cid) => `pegaprox-qdev-hint:${cid}`;
        // the Hide clicks of this page, which count also where the browser refuses the storage, and
        // the components that show or give way by them (the notice, the small Set up button)
        const qdevHintSeen = { at: {}, subs: new Set() };
        function qdevHintHidden(cid) {
            let at = Number(qdevHintSeen.at[cid]) || 0;
            try {
                at = Math.max(at, Number(window.localStorage.getItem(qdevHintKey(cid))) || 0);
            } catch (e) {
                /* storage refused: a click on this page still counts */
            }
            return Number.isFinite(at) && at > 0 && at <= Date.now() && Date.now() - at < QDEV_HINT_DAYS * 86400000;
        }
        function qdevHintHide(cid) {
            qdevHintSeen.at[cid] = Date.now();
            try { window.localStorage.setItem(qdevHintKey(cid), String(Date.now())); } catch (e) { /* storage refused: hidden for this view only */ }
            qdevHintSeen.subs.forEach(fn => fn());
        }
        // whether the notice of a cluster is hidden here, read again when Hide is pressed anywhere
        function useQdevHintHidden(cid) {
            const [hidden, setHidden] = useState(() => qdevHintHidden(cid));
            useEffect(() => {
                const sync = () => setHidden(qdevHintHidden(cid));
                sync();
                qdevHintSeen.subs.add(sync);
                return () => { qdevHintSeen.subs.delete(sync); };
            }, [cid]);
            return hidden;
        }
        // the notice shows to an admin who may manage QNetd hosts, on a cluster of an even node count
        // whose QDevice was read as absent, unless hidden here
        function qdevHintShows(access, q, nodeCount, hidden) {
            const even = Number.isInteger(nodeCount) && nodeCount >= 2 && nodeCount % 2 === 0;
            const absent = !!q && q.present === false && !q.refused && !q.stale;
            return !!access && absent && even && !hidden;
        }

        function QdeviceHint({ clusterId, clusterName, q, nodeCount, corporate = false, onChanged }) {
            const { t } = useTranslation();
            const access = useQnetdAccess();
            const hidden = useQdevHintHidden(clusterId);
            const [open, setOpen] = useState(false);
            const show = qdevHintShows(access, q, nodeCount, hidden);
            // the wizard stays while it is open, also once the cluster has its QDevice
            if (!clusterId || (!open && !show)) return null;
            const close = () => { setOpen(false); qnetdAccess.at = 0; if (onChanged) onChanged(); };
            const dialog = open ? <QdeviceSetupDialog clusterId={clusterId} clusterName={clusterName} nodeCount={nodeCount} onClose={close} /> : null;
            if (!show) return dialog;
            const text = nodeCount === 2 ? t('qdevHintTwo') : t('qdevHintEven').replace('{n}', () => String(nodeCount));
            const hide = () => qdevHintHide(clusterId);
            if (corporate) return (
                <div data-qdev-hint={clusterId} className="flex flex-wrap items-start gap-3 p-2 mb-2 text-[12px]"
                    style={{ border: '1px solid var(--corp-border-medium)', color: 'var(--corp-text-secondary)' }}>
                    <span className="flex flex-shrink-0 mt-0.5" style={{ color: '#49afd9' }}><Icons.Scale /></span>
                    <span className="min-w-0 flex-1">
                        <span className="block font-medium" style={{ color: 'var(--color-text)' }}>{t('qdevHintTitle')}</span>
                        <span className="block">{text}</span>
                    </span>
                    <span className="flex items-center gap-2">
                        <button type="button" onClick={() => setOpen(true)} data-qdev-hint-setup={clusterId}
                            className="px-2 py-0.5 text-[11px] flex items-center gap-1" style={{ color: '#49afd9', border: '1px solid #485764' }}>
                            <Icons.Scale />{t('qdevSetup')}
                        </button>
                        <button type="button" onClick={hide} data-qdev-hint-hide={clusterId}
                            className="px-2 py-0.5 text-[11px]" style={{ color: 'var(--corp-text-muted)', border: '1px solid #485764' }}>
                            {t('qdevHintHide')}
                        </button>
                    </span>
                    {dialog}
                </div>
            );
            return (
                <div data-qdev-hint={clusterId} className="flex flex-wrap items-start gap-3 mb-4 rounded-xl p-4 text-sm border bg-blue-500/10 border-blue-500/30 text-gray-300">
                    <span className="flex-shrink-0 mt-0.5 text-blue-300"><Icons.Scale /></span>
                    <span className="min-w-0 flex-1">
                        <span className="block text-white font-medium">{t('qdevHintTitle')}</span>
                        <span className="block mt-1">{text}</span>
                    </span>
                    <span className="flex items-center gap-2">
                        <button type="button" className={QDEV_PRIMARY} onClick={() => setOpen(true)} data-qdev-hint-setup={clusterId}>
                            <Icons.Scale />{t('qdevSetup')}
                        </button>
                        <button type="button" className={QDEV_GHOST} onClick={hide} data-qdev-hint-hide={clusterId}>{t('qdevHintHide')}</button>
                    </span>
                    {dialog}
                </div>
            );
        }

        // LW Oct 2026 - Set up QDevice next to Continue anyway of a rolling update held for its quorum,
        // where the cluster has no QDevice and an even node count. The gate counts the vote of a
        // connected QDevice, so the plain Continue goes on once it is set up.
        // LW Dec 2026 - cr: the button of the Corporate Redesigned updates page, in its kit
        function QdeviceQuorumButton({ clusterId, clusterName, held, onChanged, cr = false }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const access = useQnetdAccess();
            const [nodes, setNodes] = useState(null);
            const [open, setOpen] = useState(false);
            const absent = !!held && !!held.qdevice && typeof held.qdevice === 'object' && held.qdevice.present === false;
            useEffect(() => {
                if (!access || !absent || !clusterId) return;
                let gone = false;
                qdevApi(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(clusterId)}/nodes`, undefined, 20000).then(r => {
                    if (!gone) setNodes(r.ok && Array.isArray(r.data) ? r.data.length : null);
                });
                return () => { gone = true; };
            }, [clusterId, !!access, absent]);
            const even = Number.isInteger(nodes) && nodes >= 2 && nodes % 2 === 0;
            if (!clusterId || (!open && (!access || !absent || !even))) return null;
            const close = () => { setOpen(false); qnetdAccess.at = 0; if (onChanged) onChanged(); };
            return (
                <>
                    {access && absent && even && (cr ? (
                        <CrButton icon={<Icons.Scale />} onClick={() => setOpen(true)} title={t('qdevQuorumHint')} data-cr-upd-act="qdevice">
                            {t('qdevSetup')}
                        </CrButton>
                    ) : (
                        <button type="button" onClick={() => setOpen(true)} data-testid="rolling-qdevice-setup" title={t('qdevQuorumHint')}
                            className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 text-white rounded-lg text-sm font-medium flex items-center gap-2 transition-colors">
                            <Icons.Scale />{t('qdevSetup')}
                        </button>
                    ))}
                    {open && <QdeviceSetupDialog clusterId={clusterId} clusterName={clusterName} nodeCount={nodes} onClose={close} />}
                </>
            );
        }

        // Several clusters against one QNetd host: pick them (an odd node count, a cluster that votes
        // through a QNetd host already and one that is not connected cannot be picked, each says why),
        // check each, which reads its plan, agree to the plan of every picked cluster, then one job
        // sets them up one after the other. Any option change makes the plans anew.
        function QdeviceBulkDialog({ host, onClose, onChanged }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [rows, setRows] = useState(null);
            const [loadError, setLoadError] = useState('');
            const [picked, setPicked] = useState({});
            const [reports, setReports] = useState({});      // cluster id -> its plan, or {error}
            const [planned, setPlanned] = useState(null);    // the options those plans were made with
            const [consents, setConsents] = useState({});    // cluster id -> the digest agreed to
            const [checking, setChecking] = useState(false);
            const [install, setInstall] = useState(false);
            const [openFw, setOpenFw] = useState(false);
            const [confirmed, setConfirmed] = useState(false);
            const [replace, setReplace] = useState(false);
            const [refused, setRefused] = useState('');
            const [starting, setStarting] = useState(false);
            const [jobId, setJobId] = useState(null);
            const [shown, setShown] = useState({});
            const { job, lost, stale } = useQdevJob(getAuthHeaders, jobId);
            const seq = useRef(0);
            const told = useRef(null);
            // the firewall default is decided once, from the first plan, and never over the admin's tick
            const fwSettled = useRef(false);

            useEffect(() => {
                let gone = false;
                (async () => {
                    const [c, h, j] = await Promise.all([qdevApi(getAuthHeaders, 'GET', '/clusters'),
                                                         qdevApi(getAuthHeaders, 'GET', '/qnetd/hosts'),
                                                         qdevApi(getAuthHeaders, 'GET', '/qnetd/jobs')]);
                    if (gone) return;
                    const run = (j.ok && Array.isArray(j.data?.jobs) ? j.data.jobs : []).find(x => x && x.state === 'running'
                        && x.kind === 'bulk' && x.qnetd_id === host.id && QDEV_JOB_RE.test(x.id || ''));
                    if (run) setJobId(run.id);
                    if (!c.ok || !Array.isArray(c.data)) { setLoadError(qdevFailText(t, c)); setRows([]); return; }
                    const attached = {};
                    (h.ok && Array.isArray(h.data?.hosts) ? h.data.hosts : []).forEach(x =>
                        (Array.isArray(x.attachments) ? x.attachments : []).forEach(a => { if (a) attached[a.cluster_id] = x.name; }));
                    const list = c.data
                        .filter(x => x && typeof x.id === 'string' && (x.cluster_type || 'proxmox') === 'proxmox')
                        .map(x => ({ id: x.id, name: x.display_name || x.name || x.id, connected: x.connected !== false,
                                     nodes: null, attachedTo: attached[x.id] || null }))
                        .sort((a, b) => a.name.localeCompare(b.name));
                    setRows(list);
                    // how many nodes each has, four clusters at a time, one /nodes read each
                    const todo = list.filter(r => r.connected && !r.attachedTo);
                    let at = 0;
                    const worker = async () => {
                        while (!gone && at < todo.length) {
                            const r = todo[at++];
                            const res = await qdevApi(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(r.id)}/nodes`, undefined, 20000);
                            if (gone) return;
                            const n = res.ok && Array.isArray(res.data) ? res.data.length : null;
                            setRows(prev => (prev || []).map(x => x.id === r.id ? { ...x, nodes: n } : x));
                        }
                    };
                    await Promise.all([worker(), worker(), worker(), worker()]);
                })();
                return () => { gone = true; };
            }, [host.id]);

            const why = (r) => !r.connected ? t('qdevBulkOffline')
                : r.attachedTo ? t('qdevBulkAttached').replace('{host}', () => r.attachedTo)
                : (Number.isInteger(r.nodes) && r.nodes % 2 === 1) ? t('qdevBulkOdd').replace('{n}', () => String(r.nodes))
                : '';
            const names = Object.fromEntries((rows || []).map(r => [r.id, r.name]));
            const ids = (rows || []).filter(r => picked[r.id] && !why(r)).map(r => r.id);
            const opts = { qnetd_id: host.id, install_packages: install, open_firewall: host.kind !== 'sidecar' && openFw,
                           confirm_unverified_host: confirmed, replace_certificate: replace };
            const good = (id) => !!reports[id] && !reports[id].error && reports[id].ok === true;
            const agreed = (id) => good(id) && consents[id] === reports[id].plan.digest;
            // Start only once the plan of every picked cluster was agreed to
            const allAgreed = !!planned && ids.length > 0 && ids.every(agreed);
            const askConfirm = confirmed || ids.some(id => reports[id] && !reports[id].error && qdevMayConfirm(reports[id].preflight));
            const fw = Object.values(reports).map(r => r && !r.error ? r.firewall : undefined).find(x => x !== undefined);
            const finished = !!job && job.state !== 'running';
            const running = !!jobId && !lost && !finished;
            const locked = !!jobId || checking || starting;

            useEffect(() => {
                if (finished && told.current !== job.id) { told.current = job.id; qnetdAccess.at = 0; if (onChanged) onChanged(); }
            }, [finished, job && job.id]);

            const planOf = async (id, o) => {
                const r = await qdevApi(getAuthHeaders, 'GET', `/clusters/${encodeURIComponent(id)}/qdevice/plan?${qdevPlanQuery(o)}`, undefined, 240000);
                return r.ok && qdevPlanOk(r.data) ? r.data : { error: qdevFailText(t, r) };
            };
            const check = async (list, base) => {
                const mine = ++seq.current;
                let o = { ...base };
                setChecking(true);
                setRefused('');
                setReports({});
                setConsents({});
                setPlanned(null);
                if (!list.length) { setChecking(false); return; }
                // the first plan says which firewall the QNetd host runs, and so the default of Open port
                let first = await planOf(list[0], o);
                if (mine !== seq.current) return;
                if (!fwSettled.current && !first.error) {
                    fwSettled.current = true;
                    if (!o.open_firewall && qdevFirewallDefault(host.kind, first.firewall)) {
                        o = { ...o, open_firewall: true };
                        setOpenFw(true);
                        first = await planOf(list[0], o);
                        if (mine !== seq.current) return;
                    }
                }
                setPlanned(o);
                setReports({ [list[0]]: first });
                let at = 1;
                // two at a time: each logs in to every node of its cluster and asks the QNetd host
                const worker = async () => {
                    while (at < list.length && mine === seq.current) {
                        const id = list[at++];
                        const rep = await planOf(id, o);
                        if (mine !== seq.current) return;
                        setReports(prev => ({ ...prev, [id]: rep }));
                    }
                };
                await Promise.all([worker(), worker()]);
                if (mine === seq.current) setChecking(false);
            };
            // an option changed: plans made before say nothing about it, the agreements go with them
            const change = (patch, apply) => {
                apply();
                if (planned) { check(ids, { ...opts, ...patch }); return; }
                seq.current++;
                setReports({});
                setConsents({});
            };
            // the plan of a cluster does not depend on the others picked: they stay, a newly picked one
            // has none until Check. Plans made to replace certificates go with the retry they were for
            const repick = (next) => {
                setPicked(next);
                if (!replace) return;
                setReplace(false);
                seq.current++;
                setReports({});
                setConsents({});
                setPlanned(null);
                setChecking(false);
            };
            const start = async () => {
                if (!allAgreed || !QDEV_HOST_ID_RE.test(host.id)) return;
                const list = ids.slice();
                setStarting(true);
                setRefused('');
                const r = await qdevApi(getAuthHeaders, 'POST', `/qnetd/hosts/${host.id}/bulk-setup`, {
                    cluster_ids: list, install_packages: planned.install_packages, open_firewall: planned.open_firewall,
                    confirm_unverified_host: planned.confirm_unverified_host, replace_certificate: planned.replace_certificate,
                    consents: Object.fromEntries(list.map(id => [id, reports[id].plan.digest])),
                });
                setStarting(false);
                if (!r.ok || !QDEV_JOB_RE.test(r.data?.job_id || '')) { setRefused(qdevFailText(t, r)); return; }
                setJobId(r.data.job_id);
            };
            // a plan found a certificate of an earlier setup for the name of its cluster: every plan again
            // with the replace option. The server replaces only where a plan lists it, and every
            // agreement goes, as for any option
            const replaceCert = () => change({ replace_certificate: true }, () => setReplace(true));
            // the ones whose name the QNetd host still holds: their plans again with a new certificate,
            // and the admin agrees to those before anything runs
            const retryReplace = (list) => {
                setPicked(Object.fromEntries(list.map(id => [id, true])));
                setReplace(true);
                setJobId(null);
                check(list, { ...opts, replace_certificate: true });
            };
            const pickEven = () => {
                const next = { ...picked };
                (rows || []).forEach(r => { if (!why(r) && Number.isInteger(r.nodes) && r.nodes % 2 === 0) next[r.id] = true; });
                repick(next);
            };
            const jobRows = job && job.clusters && Array.isArray(job.cluster_ids) ? job.cluster_ids.filter(id => job.clusters[id]).map(id => [id, job.clusters[id]]) : [];
            const doneCount = jobRows.filter(([, v]) => v.state === 'done').length;
            const sameName = finished ? jobRows.filter(([, v]) => v.state === 'failed' && v.code === 'name_exists').map(([id]) => id) : [];
            const changed = finished && jobRows.some(([, v]) => v.code === 'plan_changed');

            return (
                <QdevDialog wide data={{ 'data-qdev-bulk': host.id }} title={t('qdevBulkTitle').replace('{host}', () => host.name)}
                    sub={qdevHostPort(host.address, host.port)} onClose={onClose}
                    footer={<>
                        {running && <span className="text-xs text-gray-400 mr-auto">{t('qdevRunsInBackground')}</span>}
                        {!jobId && (
                            <button type="button" className={QDEV_GHOST} disabled={locked || !ids.length} onClick={() => check(ids, opts)} data-qdev-bulk-check="">
                                {checking ? <QdevSpinner /> : <Icons.RefreshCw />}{t('qdevBulkCheck').replace('{n}', () => String(ids.length))}
                            </button>
                        )}
                        {!jobId && (
                            <button type="button" className={QDEV_PRIMARY} disabled={locked || !allAgreed} onClick={start} data-qdev-bulk-start="">
                                <Icons.Play />{t('qdevBulkStart').replace('{n}', () => String(ids.length))}
                            </button>
                        )}
                        {finished && (
                            <button type="button" className={QDEV_GHOST} onClick={() => { setJobId(null); setReports({}); setConsents({}); setPlanned(null); }} data-qdev-bulk-back="">
                                <Icons.ChevronLeft />{t('back')}
                            </button>
                        )}
                        <button type="button" className={QDEV_GHOST} onClick={onClose}>{t('close')}</button>
                    </>}>
                    <p className="text-gray-400">{t('qdevBulkIntro')}</p>
                    {!jobId && (
                        <>
                            {rows === null ? <div className="text-gray-400">{t('loading')}</div>
                                : loadError ? <div className={QDEV_NOTE.bad} role="alert">{loadError}</div>
                                : rows.length === 0 ? <div className="text-gray-500">{t('qdevBulkNoClusters')}</div>
                                : (
                                    <div className="space-y-2">
                                        <div className="flex flex-wrap items-center gap-2">
                                            <button type="button" className={QDEV_GHOST} disabled={locked} onClick={pickEven} data-qdev-bulk-even="">
                                                <Icons.Check />{t('qdevBulkPickEven')}
                                            </button>
                                            <label className="flex items-center gap-2 cursor-pointer text-gray-200">
                                                <input type="checkbox" className="w-4 h-4" checked={install} disabled={locked}
                                                    onChange={e => { const v = e.target.checked; change({ install_packages: v }, () => setInstall(v)); }} data-qdev-install="" />
                                                {t('qdevInstallPackages')}
                                            </label>
                                        </div>
                                        <QdevFirewall kind={host.kind} fw={fw} port={host.port} value={openFw} disabled={locked}
                                            onChange={v => { fwSettled.current = true; change({ open_firewall: v }, () => setOpenFw(v)); }} />
                                        <div className="max-h-96 overflow-y-auto rounded-lg border border-proxmox-border divide-y divide-proxmox-border">
                                            {rows.map(r => {
                                                const reason = why(r);
                                                const rep = reports[r.id];
                                                const verdict = !rep ? null : rep.error ? 'error' : rep.ok === true ? 'pass' : 'fail';
                                                const sel = !!picked[r.id] && !reason;
                                                const yes = agreed(r.id);
                                                const held = verdict === 'fail' && qdevCertHeld(rep.preflight);
                                                return (
                                                    <div key={r.id} data-qdev-bulk-row={r.id} data-qdev-bulk-verdict={verdict || ''} data-qdev-bulk-agreed={yes ? 'yes' : ''} className="p-2 space-y-2">
                                                        <div className="flex flex-wrap items-center gap-2">
                                                            <input type="checkbox" className="w-4 h-4" checked={sel} disabled={locked || !!reason}
                                                                onChange={e => repick({ ...picked, [r.id]: e.target.checked })} aria-label={r.name} />
                                                            <span className="text-gray-200 font-medium">{r.name}</span>
                                                            {Number.isInteger(r.nodes) && !reason && <span className="text-xs text-gray-500">{t('qdevBulkNodes').replace('{n}', () => String(r.nodes))}</span>}
                                                            {reason && <span className="text-xs text-yellow-300" data-qdev-bulk-why="">{reason}</span>}
                                                            {verdict && (
                                                                <span className="ml-auto flex items-center gap-2">
                                                                    {verdict === 'pass' ? <span className="text-xs text-green-400">{t('qdevPassed')}</span>
                                                                        : verdict === 'fail' ? <span className="text-xs text-red-300">{t('qdevNotPassed')}</span>
                                                                        : <span className="text-xs text-red-300" style={{ overflowWrap: 'anywhere' }}>{rep.error}</span>}
                                                                    {verdict !== 'error' && (
                                                                        <button type="button" className="text-xs text-gray-400 hover:text-white flex items-center gap-1" data-qdev-bulk-show={r.id}
                                                                            onClick={() => setShown(prev => ({ ...prev, [r.id]: !prev[r.id] }))}>
                                                                            {shown[r.id] ? <Icons.ChevronDown /> : <Icons.ChevronRight />}{t('qdevShowPlan')}
                                                                        </button>
                                                                    )}
                                                                </span>
                                                            )}
                                                        </div>
                                                        {held && !shown[r.id] && (
                                                            <div className="pl-5"><QdevCertHeld onReplace={replaceCert} disabled={locked} /></div>
                                                        )}
                                                        {verdict && verdict !== 'error' && shown[r.id] && (
                                                            <div className="pl-5 space-y-3">
                                                                <QdevPlan data={rep} hostName={host.name} clusterName={r.name} />
                                                                <QdevPreflight report={rep.preflight} confirmed={confirmed} disabled={locked} passes={rep.ok === true}
                                                                    onConfirm={v => change({ confirm_unverified_host: v }, () => setConfirmed(v))}
                                                                    onReplaceCert={held ? replaceCert : undefined} />
                                                            </div>
                                                        )}
                                                        {verdict && verdict !== 'error' && sel && (
                                                            <label className={`flex items-start gap-2 pl-5 ${verdict === 'pass' ? 'cursor-pointer' : 'opacity-50'}`}>
                                                                <input type="checkbox" className="w-4 h-4 mt-0.5" checked={yes} disabled={locked || verdict !== 'pass'}
                                                                    onChange={e => {
                                                                        const on = e.target.checked;
                                                                        setConsents(prev => {
                                                                            const next = { ...prev };
                                                                            if (on) next[r.id] = rep.plan.digest; else delete next[r.id];
                                                                            return next;
                                                                        });
                                                                    }} data-qdev-bulk-consent={r.id} />
                                                                <span className="text-gray-200">{t('qdevConsent').replace('{cluster}', () => r.name)}</span>
                                                            </label>
                                                        )}
                                                    </div>
                                                );
                                            })}
                                        </div>
                                        {askConfirm && (
                                            <label className="flex items-start gap-2 text-sm text-yellow-200 cursor-pointer">
                                                <input type="checkbox" className="w-4 h-4 mt-0.5" checked={confirmed} disabled={locked}
                                                    onChange={e => { const v = e.target.checked; change({ confirm_unverified_host: v }, () => setConfirmed(v)); }} data-qdev-confirm-guest="" />
                                                <span>{t('qdevConfirmNotGuest')}</span>
                                            </label>
                                        )}
                                        {planned && ids.length > 0 && !allAgreed && !checking && (
                                            <div className="text-xs text-gray-400" data-qdev-bulk-agree-all="">{t('qdevBulkAgreeAll')}</div>
                                        )}
                                    </div>
                                )}
                            {checking && <div className="flex items-center gap-2 text-gray-400" data-qdev-checking=""><QdevSpinner />{t('qdevChecking')}</div>}
                        </>
                    )}
                    {refused && <div role="alert" className={QDEV_NOTE.bad} data-qdev-refused="" style={{ overflowWrap: 'anywhere' }}>{refused}</div>}
                    {jobId && (
                        <div className="space-y-3">
                            <QdevJobState job={job} lost={lost} stale={stale} running={running} />
                            {jobRows.length > 0 && (
                                <div className="overflow-x-auto">
                                    <table className="w-full text-xs" data-qdev-bulk-results="">
                                        <thead className="bg-proxmox-dark text-gray-400">
                                            <tr>
                                                <th className="text-left p-2">{t('cluster')}</th>
                                                <th className="text-left p-2">{t('status')}</th>
                                                <th className="text-left p-2">{t('details')}</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {jobRows.map(([id, v]) => (
                                                <tr key={id} data-qdev-bulk-result={id} className="border-t border-proxmox-border">
                                                    <td className="p-2 text-gray-200">{names[id] || v.cluster_name || id}</td>
                                                    <td className="p-2"><QdevState state={v.state} /></td>
                                                    <td className="p-2 text-gray-400" style={{ overflowWrap: 'anywhere' }}>
                                                        {v.state === 'failed' && t('qdevFailedAt').replace('{step}', () => qdevStep(t, v.failed_step)).replace('{error}', () => v.error || '-')}
                                                        {v.state === 'failed' && v.rolled_back === true && <div>{t('qdevRolledBack')}</div>}
                                                        {v.state === 'failed' && v.rolled_back === false && <div className="text-yellow-200">{t('qdevRollbackIncomplete')}</div>}
                                                        {v.state === 'skipped' && (v.error || '')}
                                                    </td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                            {finished && <div className="text-gray-300" data-qdev-bulk-done={doneCount}>{t('qdevBulkResult').replace('{done}', () => String(doneCount)).replace('{n}', () => String(jobRows.length))}</div>}
                            {changed && <div className={QDEV_NOTE.warn} data-qdev-plan-changed="">{t('qdevPlanChanged')}</div>}
                            {sameName.length > 0 && (
                                <div className={`${QDEV_NOTE.warn} space-y-2`} data-qdev-name-exists="">
                                    <div>{t('qdevNameExists')}</div>
                                    <div className="text-xs">{sameName.map(id => names[id] || id).join(', ')}</div>
                                    <button type="button" className={QDEV_GHOST} disabled={starting} onClick={() => retryReplace(sameName)} data-qdev-replace="">
                                        <Icons.RefreshCw />{t('qdevBulkRetry')}
                                    </button>
                                </div>
                            )}
                            <div>
                                <div className="text-xs text-gray-400 mb-1">{t('qdevLog')}</div>
                                <QdevJobLog job={job} names={names} />
                            </div>
                        </div>
                    )}
                </QdevDialog>
            );
        }

        const QNETD_KINDS = ['local', 'ssh', 'sidecar'];
        const QNETD_KIND_KEYS = { local: 'qnetdKindLocal', ssh: 'qnetdKindSsh', sidecar: 'qnetdKindSidecar' };
        const QNETD_KIND_DESC = { local: 'qnetdKindLocalDesc', ssh: 'qnetdKindSshDesc', sidecar: 'qnetdKindSidecarDesc' };
        // what the last status read of a host says
        function qnetdHostState(st) {
            if (!st) return 'unknown';
            if (st.outdated) return 'outdated';
            if (st.ok && st.active) return 'ok';
            return st.ok ? 'inactive' : 'down';
        }
        const QNETD_STATE = {
            ok: ['running', 'bg-green-500/10 text-green-400 border-green-500/30'],
            inactive: ['qnetdStatusInactive', 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30'],
            outdated: ['qnetdStatusOutdated', 'bg-yellow-500/10 text-yellow-300 border-yellow-500/30'],
            down: ['qnetdStatusDown', 'bg-red-500/10 text-red-300 border-red-500/30'],
            unknown: ['qnetdStatusUnknown', 'bg-gray-500/20 text-gray-400 border-gray-500/30'],
        };

        // add or change a QNetd host. Password and key are typed, sent once and never shown again;
        // left empty on a change, the stored one stays. fixedKind: a new host of that kind only (the
        // setup wizard picked it already); onDone gets the saved record too
        function QnetdHostForm({ host, transports, defaultPort, fixedKind, onDone, onCancel }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const editing = !!host;
            const attached = editing && Array.isArray(host.attachments) && host.attachments.length > 0;
            const wasSsh = editing && host.kind === 'ssh';
            const [name, setName] = useState(editing ? host.name || '' : '');
            const [kind, setKind] = useState(editing ? host.kind : (QNETD_KINDS.includes(fixedKind) ? fixedKind : 'ssh'));
            const [address, setAddress] = useState(editing ? host.address || '' : '');
            const [port, setPort] = useState(String((editing && host.port) || defaultPort || 5403));
            const [sshHost, setSshHost] = useState(wasSsh && host.ssh_host && host.ssh_host !== host.address ? host.ssh_host : '');
            const [sshPort, setSshPort] = useState(String((wasSsh && host.ssh_port) || 22));
            const [sshUser, setSshUser] = useState((wasSsh && host.ssh_user) || 'root');
            const [auth, setAuth] = useState(wasSsh && host.has_ssh_key ? 'key' : 'password');
            const [password, setPassword] = useState('');
            const [sshKey, setSshKey] = useState('');
            const [resetPin, setResetPin] = useState(false);
            const [busy, setBusy] = useState(false);
            const [refused, setRefused] = useState('');
            const keptPw = wasSsh && !!host.has_password;
            const keptKey = wasSsh && !!host.has_ssh_key;
            // the stored login goes wherever SSH host and port point next: moved, the server wants
            // the password or key typed again (400 'stale'), so it never follows a new address alone
            const moved = () => {
                if (!wasSsh || kind !== 'ssh') return false;
                const to = (sshHost.trim() || address.trim()).replace(/^\[(.*)\]$/, '$1');
                return to !== String(host.ssh_host || host.address || '') || Number(sshPort) !== Number(host.ssh_port || 22);
            };

            const problem = () => {
                if (!QDEV_NAME_RE.test(name.trim())) return t('qnetdInvalidName');
                if (!address.trim() || /\s/.test(address.trim())) return t('qnetdNeedAddress');
                const p = Number(port);
                if (!Number.isInteger(p) || p < 1 || p > 65535) return t('qnetdInvalidPort');
                if (kind !== 'ssh') return '';
                const sp = Number(sshPort);
                if (!Number.isInteger(sp) || sp < 1 || sp > 65535) return t('qnetdInvalidPort');
                if (/\s/.test(sshHost.trim())) return t('qnetdNeedAddress');
                if (!QDEV_USER_RE.test(sshUser.trim())) return t('qnetdInvalidUser');
                if (auth === 'password' && !password && !keptPw) return t('qnetdNeedSecret');
                if (auth === 'key') {
                    const k = sshKey.trim();
                    if (!k && !keptKey) return t('qnetdNeedSecret');
                    if (k && (!k.includes('PRIVATE KEY-----') || k.length > 16384)) return t('qnetdInvalidKey');
                }
                if (moved() && !(auth === 'password' ? password : sshKey.trim())) return t('qnetdRetypeOnMove');
                return '';
            };

            const submit = async (e) => {
                e.preventDefault();
                const bad = problem();
                if (bad) { setRefused(bad); return; }
                const body = { name: name.trim(), kind, address: address.trim(), port: Number(port) };
                if (kind === 'ssh') {
                    body.ssh_host = sshHost.trim() || address.trim();
                    body.ssh_port = Number(sshPort);
                    body.ssh_user = sshUser.trim();
                    // only what was typed goes out; the other way of logging in is dropped once this one is set
                    const k = sshKey.trim();
                    if (auth === 'password') {
                        if (password) body.password = password;
                        if (keptKey) body.ssh_key = '';
                    } else {
                        if (k) body.ssh_key = `${k}\n`;
                        if (keptPw) body.password = '';
                    }
                }
                if (editing && resetPin) body.reset_ca_pin = true;
                setBusy(true);
                setRefused('');
                const r = await qdevApi(getAuthHeaders, editing ? 'PUT' : 'POST', editing ? `/qnetd/hosts/${host.id}` : '/qnetd/hosts', body);
                setBusy(false);
                if (!r.ok) {
                    if (r.status === 400 && Array.isArray(r.data?.stale)) { setRefused(t('qnetdRetypeOnMove')); return; }
                    const clusters = Array.isArray(r.data?.clusters) ? r.data.clusters.filter(x => typeof x === 'string').join(', ') : '';
                    setRefused(qdevFailText(t, r) + (clusters ? ` (${clusters})` : ''));
                    return;
                }
                setPassword('');
                setSshKey('');
                onDone(editing, r.data && typeof r.data.host === 'object' ? r.data.host : null);
            };

            const field = (id, label, input, hint) => (
                <div>
                    <label className="block text-xs text-gray-400 mb-1" htmlFor={id}>{label}</label>
                    {input}
                    {hint && <p className="text-xs text-gray-500 mt-1">{hint}</p>}
                </div>
            );
            return (
                <form onSubmit={submit} className="rounded-lg border border-proxmox-border bg-proxmox-card p-4 space-y-4" data-qnetd-form={editing ? 'edit' : 'add'} autoComplete="off">
                    <h5 className="font-medium text-white">{t(editing ? 'qnetdEditHost' : 'qnetdAddHost')}</h5>
                    {!(fixedKind && !editing) && <div>
                        <div className="text-xs text-gray-400 mb-1">{t('qnetdKind')}</div>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                            {QNETD_KINDS.map(k => {
                                const avail = k !== 'ssh' && transports && transports[k] && typeof transports[k] === 'object' ? transports[k] : null;
                                return (
                                    <label key={k} data-qnetd-kind-option={k}
                                        className={`rounded-lg border p-3 cursor-pointer ${kind === k ? 'border-proxmox-orange bg-proxmox-dark' : 'border-proxmox-border'}`}>
                                        <span className="flex items-center gap-2">
                                            <input type="radio" name="qnetd-kind" value={k} checked={kind === k} disabled={busy || attached}
                                                onChange={() => setKind(k)} />
                                            <span className="text-sm text-white">{t(QNETD_KIND_KEYS[k])}</span>
                                        </span>
                                        <span className="block text-xs text-gray-400 mt-1">{t(QNETD_KIND_DESC[k])}</span>
                                        {k === 'local' && <span className="block text-xs text-gray-500 mt-1" data-qnetd-local-ha="">{t('qnetdKindLocalHa')}</span>}
                                        {avail && (avail.available
                                            ? <span className="block text-xs text-green-400 mt-1" data-qnetd-available="">{t('qnetdAvailable')}</span>
                                            : <span className="block text-xs text-yellow-300 mt-1" data-qnetd-unavailable="" style={{ overflowWrap: 'anywhere' }}>
                                                {t('qnetdNotAvailable').replace('{reason}', () => avail.reason || '-')}
                                            </span>)}
                                    </label>
                                );
                            })}
                        </div>
                        {attached && <p className="text-xs text-yellow-300 mt-1">{t('qnetdLockedAttached')}</p>}
                    </div>}
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        {field('qnetd-name', t('name'), (
                            <input id="qnetd-name" className={QDEV_FIELD} value={name} maxLength={64} disabled={busy}
                                onChange={e => setName(e.target.value)} placeholder="witness" />
                        ))}
                        {field('qnetd-address', t('qnetdAddress'), (
                            <input id="qnetd-address" className={`${QDEV_FIELD} font-mono`} value={address} maxLength={253} disabled={busy || attached}
                                onChange={e => setAddress(e.target.value)} placeholder="10.0.0.9" spellCheck={false} />
                        ), t('qnetdAddressHint'))}
                        {field('qnetd-port', t('port'), (
                            <input id="qnetd-port" type="number" min={1} max={65535} className={QDEV_FIELD} value={port} disabled={busy || attached}
                                onChange={e => setPort(e.target.value)} />
                        ))}
                    </div>
                    {kind === 'ssh' && (
                        <div className="space-y-3" data-qnetd-ssh="">
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                                {field('qnetd-ssh-host', t('qnetdSshHost'), (
                                    <input id="qnetd-ssh-host" className={`${QDEV_FIELD} font-mono`} value={sshHost} maxLength={253} disabled={busy}
                                        onChange={e => setSshHost(e.target.value)} placeholder={address || ''} spellCheck={false} />
                                ), t('qnetdSshHostHint'))}
                                {field('qnetd-ssh-port', t('sshPort'), (
                                    <input id="qnetd-ssh-port" type="number" min={1} max={65535} className={QDEV_FIELD} value={sshPort} disabled={busy}
                                        onChange={e => setSshPort(e.target.value)} />
                                ))}
                                {field('qnetd-ssh-user', t('sshUser'), (
                                    <input id="qnetd-ssh-user" className={`${QDEV_FIELD} font-mono`} value={sshUser} maxLength={32} disabled={busy}
                                        onChange={e => setSshUser(e.target.value)} spellCheck={false} autoComplete="off" />
                                ), t('qnetdSshUserHint'))}
                            </div>
                            <div className="flex flex-wrap items-center gap-4 text-sm">
                                <span className="text-xs text-gray-400">{t('qnetdAuth')}</span>
                                <label className="flex items-center gap-2 cursor-pointer text-gray-200">
                                    <input type="radio" name="qnetd-auth" checked={auth === 'password'} disabled={busy} onChange={() => setAuth('password')} />
                                    {t('password')}
                                </label>
                                <label className="flex items-center gap-2 cursor-pointer text-gray-200">
                                    <input type="radio" name="qnetd-auth" checked={auth === 'key'} disabled={busy} onChange={() => setAuth('key')} />
                                    {t('sshPrivateKey')}
                                </label>
                            </div>
                            {auth === 'password' ? field('qnetd-password', t('password'), (
                                <input id="qnetd-password" type="password" className={QDEV_FIELD} value={password} maxLength={512} disabled={busy}
                                    autoComplete="new-password" onChange={e => setPassword(e.target.value)}
                                    placeholder={keptPw ? t('qnetdSecretKept') : ''} data-qnetd-secret="password" />
                            )) : field('qnetd-key', t('sshPrivateKey'), (
                                <textarea id="qnetd-key" rows={6} className={`${QDEV_FIELD} font-mono text-xs`} value={sshKey} disabled={busy}
                                    autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false}
                                    onChange={e => setSshKey(e.target.value)} data-qnetd-secret="key"
                                    placeholder={keptKey ? t('qnetdSecretKept') : '-----BEGIN OPENSSH PRIVATE KEY-----'} />
                            ), t('qnetdKeyHint'))}
                            <p className="text-xs text-gray-500 flex items-center gap-2"><Icons.Lock className="w-3.5 h-3.5" />{t('qnetdSecretNote')}</p>
                            {wasSsh && <p className="text-xs text-yellow-300" data-qnetd-retype="">{t('qnetdRetypeOnMove')}</p>}
                        </div>
                    )}
                    {editing && host.ca_sha256 && (
                        <label className="flex items-start gap-2 cursor-pointer">
                            <input type="checkbox" className="w-4 h-4 mt-0.5" checked={resetPin} disabled={busy} onChange={e => setResetPin(e.target.checked)} data-qnetd-reset-pin="" />
                            <span>
                                <span className="text-sm text-gray-200">{t('qnetdResetCaPin')}</span>
                                <span className="block text-xs text-gray-500">{t('qnetdResetCaPinHint')}</span>
                            </span>
                        </label>
                    )}
                    {refused && <div role="alert" className={QDEV_NOTE.bad} data-qnetd-refused="" style={{ overflowWrap: 'anywhere' }}>{refused}</div>}
                    <div className="flex flex-wrap items-center gap-2">
                        <button type="submit" className={QDEV_PRIMARY} disabled={busy} data-qnetd-save="">
                            {busy ? <QdevSpinner /> : <Icons.Check />}{editing ? t('save') : t('add')}
                        </button>
                        <button type="button" className={QDEV_GHOST} disabled={busy} onClick={onCancel}>{t('cancel')}</button>
                    </div>
                </form>
            );
        }

        // one QNetd host: kind, address, helper protocol, whether corosync-qnetd runs, the clusters
        // that vote through it with the nodes the QNetd sees connected, and what an admin can do
        function QnetdHostCard({ host, protocol, readOnly, addToast, onChanged, onEdit, onBulk }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [own, setOwn] = useState(null);         // a status this card read itself, with the raw text
            const [showRaw, setShowRaw] = useState(false);
            const [busy, setBusy] = useState('');
            const [checked, setChecked] = useState(null);
            const [deleting, setDeleting] = useState(false);
            const [asking, setAsking] = useState(false);
            const [refused, setRefused] = useState('');
            const spoke = useRef(false);
            const attachments = Array.isArray(host.attachments) ? host.attachments.filter(a => a && typeof a === 'object') : [];
            const listed = host.status && typeof host.status === 'object' ? host.status : null;
            // the newer of the two reads
            const st = own && (!listed || String(own.read_at || '') >= String(listed.read_at || '')) ? own : listed;

            const readStatus = async () => {
                setBusy('status');
                setRefused('');
                const r = await qdevApi(getAuthHeaders, 'GET', `/qnetd/hosts/${host.id}/status`, undefined, 120000);
                setBusy('');
                if (r.ok && r.data && r.data.status && typeof r.data.status === 'object') setOwn(r.data.status);
                else if (!r.ok) setRefused(qdevFailText(t, r));
            };
            // a host nobody read yet is read once when the list shows it (a standby that does not
            // forward refuses that read, it shows what it has)
            useEffect(() => { if (!listed && !readOnly) readStatus(); }, [host.id]);

            const check = async () => {
                setBusy('check');
                setRefused('');
                setChecked(null);
                // installing corosync-qnetd with apt can take minutes
                const r = await qdevApi(getAuthHeaders, 'POST', `/qnetd/hosts/${host.id}/check`, {}, 720000);
                setBusy('');
                if (!r.ok || !r.data) { setRefused(qdevFailText(t, r)); return; }
                if (r.data.ok && Number.isInteger(r.data.protocol) && r.data.protocol >= 2) spoke.current = true;
                setChecked(r.data);
                onChanged();
                readStatus();
            };
            // LW Oct 2026 - Check installs and starts things as root there. A host that never answered
            // with helper protocol 2 (or was never read) gets the list of what it does first
            const known = spoke.current || (!!st && st.ok === true && Number.isInteger(st.protocol) && st.protocol >= Math.max(2, Number(protocol) || 0));
            const askCheck = () => {
                setRefused('');
                if (known) { check(); return; }
                setAsking(true);
            };
            const checkDoes = [
                host.kind === 'ssh' && 'qnetdCheckDoesHelper',
                host.kind !== 'sidecar' && 'qnetdCheckDoesPackages',
                'qnetdCheckDoesCa', 'qnetdCheckDoesTls', 'qnetdCheckDoesStart',
            ].filter(Boolean);
            const remove = async () => {
                setBusy('delete');
                setRefused('');
                const r = await qdevApi(getAuthHeaders, 'DELETE', `/qnetd/hosts/${host.id}`);
                setBusy('');
                setDeleting(false);
                if (r.ok) { if (addToast) addToast(t('qnetdDeleted'), 'success'); onChanged(); return; }
                const clusters = Array.isArray(r.data?.clusters) ? r.data.clusters.filter(x => typeof x === 'string').join(', ') : '';
                setRefused(qdevFailText(t, r) + (clusters ? ` (${clusters})` : ''));
            };
            const askDelete = () => {
                setRefused('');
                if (attachments.length) {
                    setRefused(t('qnetdDeleteAttached').replace('{clusters}', () => attachments.map(a => a.cluster_name).join(', ')));
                    return;
                }
                setDeleting(true);
            };

            const state = qnetdHostState(st);
            const [stateKey, stateCls] = QNETD_STATE[state];
            const onHost = st && st.ok && Array.isArray(st.clusters) ? st.clusters : null;
            const ours = new Set(attachments.map(a => a.cluster_name));
            const others = onHost ? onHost.filter(c => c && !ours.has(c.name)).map(c => c.name) : [];
            const row = (label, value, key) => (
                <div className="flex items-start justify-between gap-4 text-sm" data-qnetd-field={key}>
                    <span className="text-gray-400 whitespace-nowrap">{label}</span>
                    <span className="text-gray-200 text-right min-w-0 break-all">{value}</span>
                </div>
            );
            return (
                <div className={QDEV_CARD} data-qnetd-host={host.id}>
                    <div className="flex flex-wrap items-center gap-2">
                        <span className="text-gray-300"><Icons.Server /></span>
                        <span className="font-medium text-white">{host.name}</span>
                        <span className="px-2 py-0.5 rounded-full border text-xs bg-proxmox-card border-proxmox-border text-gray-300" data-qnetd-kind={host.kind}>
                            {QNETD_KIND_KEYS[host.kind] ? t(QNETD_KIND_KEYS[host.kind]) : String(host.kind || '-')}
                        </span>
                        <span className={`px-2 py-0.5 rounded-full border text-xs ${stateCls}`} data-qnetd-state={state}>{t(stateKey)}</span>
                        {st && typeof st.age === 'number' && (
                            <span className="ml-auto text-xs text-gray-500">{t('qnetdReadAgo').replace('{n}', () => String(st.age))}</span>
                        )}
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {row(t('qnetdAddress'), <span className="font-mono text-xs">{qdevHostPort(host.address, host.port)}</span>, 'address')}
                        {host.kind === 'ssh' && row(t('qnetdSshLogin'), (
                            <span className="font-mono text-xs">{`${host.ssh_user || 'root'}@${qdevHostPort(host.ssh_host || host.address, host.ssh_port || 22)}`}
                                <span className="text-gray-500">{` (${host.has_ssh_key ? t('sshPrivateKey') : host.has_password ? t('password') : '-'})`}</span>
                            </span>
                        ), 'ssh')}
                        {row(t('qnetdProtocol'), st && Number.isInteger(st.protocol)
                            ? <span className={st.outdated ? 'text-yellow-300' : undefined}>{t('qnetdProtocolOf').replace('{have}', () => String(st.protocol)).replace('{want}', () => String(protocol))}</span>
                            : '-', 'protocol')}
                        {row(t('qnetdCaPin'), host.ca_sha256
                            ? <span className="font-mono text-xs" title={host.ca_sha256}>{`${String(host.ca_sha256).slice(0, 16)}...`}</span>
                            : '-', 'ca')}
                        {st && typeof st.tls_required === 'boolean' && row(t('qnetdTls'), st.tls_required
                            ? <span className="text-green-400">{t('qnetdTlsRequired')}</span>
                            : <span className="text-yellow-300">{t('qnetdTlsNotRequired')}</span>, 'tls')}
                    </div>
                    {st && st.tls_required === false && (
                        <div className={QDEV_NOTE.warn} data-qnetd-tls-warn="" style={{ overflowWrap: 'anywhere' }}>{t('qnetdTlsWarn')}</div>
                    )}
                    {st && st.error && <div className="text-xs text-red-300" data-qnetd-error="" style={{ overflowWrap: 'anywhere' }}>{st.error}</div>}
                    <div className="space-y-1.5" data-qnetd-attachments={attachments.length}>
                        <div className="text-xs text-gray-400">{t('qnetdAttached')}</div>
                        {attachments.length === 0 && <div className="text-xs text-gray-500">{t('qnetdNoneAttached')}</div>}
                        {attachments.map(a => {
                            const seen = onHost ? onHost.find(c => c && c.name === a.cluster_name) : null;
                            const nodes = seen && Array.isArray(seen.nodes) ? seen.nodes : [];
                            return (
                                <div key={a.cluster_id} data-qnetd-attachment={a.cluster_id} className="rounded-lg border border-proxmox-border bg-proxmox-card p-2">
                                    <div className="flex flex-wrap items-center gap-2 text-sm">
                                        <span className="text-gray-200 font-medium">{a.cluster_name}</span>
                                        {!onHost ? <span className="text-xs text-gray-500" data-qnetd-connected="">-</span>
                                            : nodes.length ? <span className="text-xs text-green-400" data-qnetd-connected={nodes.length}>{t('qnetdNodesConnected').replace('{n}', () => String(nodes.length))}</span>
                                            : <span className="text-xs text-red-300" data-qnetd-connected="0">{t('qnetdNoNodeConnected')}</span>}
                                    </div>
                                    {nodes.length > 0 && (
                                        <ul className="mt-1 space-y-0.5 text-xs text-gray-400">
                                            {nodes.map((n, i) => (
                                                <li key={i} data-qnetd-node={n.node_id}>
                                                    {`${t('qnetdNodeId').replace('{id}', () => String(n.node_id ?? '?'))} - ${n.addr || '-'} - ${t('qnetdVote')}: ${n.vote || '-'}`}
                                                </li>
                                            ))}
                                        </ul>
                                    )}
                                </div>
                            );
                        })}
                        {others.length > 0 && (
                            <div className="text-xs text-gray-500" data-qnetd-others="">{t('qnetdOtherClusters').replace('{names}', () => others.join(', '))}</div>
                        )}
                    </div>
                    {checked && (checked.ok
                        ? <div className={QDEV_NOTE.ok} data-qnetd-checked="ok">{t('qnetdCheckOk')}{checked.helper_installed ? ` - ${t('qnetdHelperInstalled')}` : ''}</div>
                        : <div className={QDEV_NOTE.bad} data-qnetd-checked="failed" style={{ overflowWrap: 'anywhere' }}>{t('qnetdCheckFailed').replace('{error}', () => checked.error || '-')}</div>)}
                    {busy === 'check' && <div className="flex items-center gap-2 text-sm text-gray-400"><QdevSpinner />{t('qnetdChecking')}</div>}
                    {refused && <div role="alert" className={QDEV_NOTE.bad} data-qnetd-refused="" style={{ overflowWrap: 'anywhere' }}>{refused}</div>}
                    {own && typeof own.raw === 'string' && (
                        <div>
                            <button type="button" className="text-xs text-gray-400 hover:text-white flex items-center gap-1" onClick={() => setShowRaw(v => !v)}>
                                {showRaw ? <Icons.ChevronDown /> : <Icons.ChevronRight />}{t('qnetdRaw')}
                            </button>
                            {showRaw && <pre className="mt-1 max-h-64 overflow-y-auto rounded bg-black/40 p-2 text-xs text-gray-300 whitespace-pre-wrap font-mono">{own.raw || '-'}</pre>}
                        </div>
                    )}
                    {!readOnly && !deleting && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                            <button type="button" className={QDEV_GHOST} disabled={!!busy || asking} onClick={askCheck} title={t('qnetdCheckHint')} data-qnetd-check="">
                                {busy === 'check' ? <QdevSpinner /> : <Icons.Check />}{t('qnetdCheck')}
                            </button>
                            <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={readStatus} data-qnetd-read="">
                                {busy === 'status' ? <QdevSpinner /> : <Icons.RefreshCw />}{t('qnetdReadStatus')}
                            </button>
                            <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={onBulk} data-qnetd-bulk="">
                                <Icons.Layers />{t('qnetdBulkSetup')}
                            </button>
                            <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={onEdit} data-qnetd-edit="">
                                <Icons.Edit />{t('edit')}
                            </button>
                            <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={askDelete} data-qnetd-delete="">
                                <Icons.Trash />{t('delete')}
                            </button>
                        </div>
                    )}
                    {!readOnly && asking && (
                        <div className={`${QDEV_NOTE.info} space-y-3`} data-qnetd-check-confirm="">
                            <p className="text-gray-200">{t('qnetdCheckConfirm')}</p>
                            <ul className="list-disc pl-5 space-y-1 text-gray-300">
                                {checkDoes.map(key => <li key={key} data-qnetd-check-does={key}>{t(key)}</li>)}
                            </ul>
                            <div className="flex flex-wrap items-center gap-2">
                                <button type="button" className={QDEV_PRIMARY} disabled={!!busy} onClick={() => { setAsking(false); check(); }} data-qnetd-check-go="">
                                    <Icons.Check />{t('qnetdCheck')}
                                </button>
                                <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={() => setAsking(false)}>{t('cancel')}</button>
                            </div>
                        </div>
                    )}
                    {!readOnly && deleting && (
                        <div className="rounded-lg p-3 space-y-3 border bg-red-500/10 border-red-500/30" data-qnetd-delete-confirm="">
                            <p className="text-sm text-red-300">{t('qnetdDeleteConfirm')}</p>
                            <div className="flex flex-wrap items-center gap-2">
                                <button type="button" className={QDEV_DANGER} disabled={!!busy} onClick={remove} data-qnetd-delete-go="">
                                    {busy === 'delete' ? <QdevSpinner /> : <Icons.Trash />}{t('delete')}
                                </button>
                                <button type="button" className={QDEV_GHOST} disabled={!!busy} onClick={() => setDeleting(false)}>{t('cancel')}</button>
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        // Settings > High Availability: the QNetd hosts. Nothing at all where the list is refused
        // (an admin a tenant confines) or the server has no such routes.
        function QnetdHostsPanel({ t, addToast, getAuthHeaders }) {
            const { haReadOnly } = useAuth();
            const [data, setData] = useState(null);
            const [state, setState] = useState('loading');   // loading | ok | error | absent
            const [error, setError] = useState('');
            const [form, setForm] = useState(null);          // {} to add, {host} to change one
            const [bulkFor, setBulkFor] = useState(null);
            const load = useCallback(async () => {
                const r = await qdevApi(getAuthHeaders, 'GET', '/qnetd/hosts');
                if (r.ok && r.data && Array.isArray(r.data.hosts)) {
                    setData(r.data);
                    setState('ok');
                    setError('');
                    qnetdAccess.value = { ok: true, hosts: r.data.hosts };
                    qnetdAccess.at = Date.now();
                } else if (r.status === 403 || r.status === 404) {
                    setState('absent');
                } else {
                    setState(s => s === 'ok' ? s : 'error');
                    setError(qdevFailText(t, r));
                }
            }, [getAuthHeaders]);
            useEffect(() => {
                load();
                const iv = setInterval(load, 30000);
                return () => clearInterval(iv);
            }, [load]);
            if (state === 'absent') return null;
            const hosts = state === 'ok' && Array.isArray(data?.hosts) ? data.hosts.filter(h => h && QDEV_HOST_ID_RE.test(h.id || '')) : [];
            return (
                <div className={`${QDEV_CARD} mt-6`} data-qnetd-panel="">
                    <div className="flex flex-wrap items-center gap-2">
                        <h4 className="font-medium text-white flex items-center gap-2"><Icons.Scale />{t('qnetdHostsTitle')}</h4>
                        <div className="ml-auto flex items-center gap-2">
                            <button type="button" className={QDEV_GHOST} onClick={load} title={t('refresh')}><Icons.RefreshCw /></button>
                            {!haReadOnly && !form && state === 'ok' && (
                                <button type="button" className={QDEV_PRIMARY} onClick={() => setForm({})} data-qnetd-add="">
                                    <Icons.Plus />{t('qnetdAddHost')}
                                </button>
                            )}
                        </div>
                    </div>
                    <p className="text-sm text-gray-400">{t('qnetdHostsIntro')}</p>
                    {haReadOnly && <HaSettingsOnActive />}
                    {state === 'loading' && <div className="text-sm text-gray-400">{t('loading')}</div>}
                    {state === 'error' && <div className={QDEV_NOTE.bad} role="alert">{error}</div>}
                    {form && !haReadOnly && (
                        <QnetdHostForm key={form.host ? form.host.id : 'new'} host={form.host || null} transports={data?.transports}
                            defaultPort={data?.default_port} onCancel={() => setForm(null)}
                            onDone={(edited) => { setForm(null); if (addToast) addToast(t(edited ? 'qnetdSaved' : 'qnetdAdded'), 'success'); load(); }} />
                    )}
                    {state === 'ok' && hosts.length === 0 && !form && <div className="text-sm text-gray-500" data-qnetd-empty="">{t('qnetdNoHosts')}</div>}
                    {hosts.map(h => (
                        <QnetdHostCard key={h.id} host={h} protocol={data.protocol} readOnly={haReadOnly} addToast={addToast}
                            onChanged={load} onEdit={() => setForm({ host: h })} onBulk={() => setBulkFor(h)} />
                    ))}
                    {bulkFor && !haReadOnly && <QdeviceBulkDialog host={bulkFor} onClose={() => setBulkFor(null)} onChanged={load} />}
                </div>
            );
        }

        // LW Oct 2026 (#1137) - the QDevice of a cluster as GET /clusters/<id>/qdevice has it: what
        // the QDevice daemon of each node PegaProx reaches says. It shows, on every instance; its one
        // action, Remove, is QdeviceRemoveButton's above, for an admin on an instance that acts.
        function qdeviceTone(q) {
            const answered = ((q && q.nodes) || []).filter(n => n.answered);
            // stale: the last read failed, what is kept says nothing about now
            if (!q || !q.present || q.stale || !answered.length) return 'none';
            const up = answered.filter(n => n.connected).length;
            return up === answered.length ? 'ok' : up === 0 ? 'bad' : 'warn';
        }
        const QDEVICE_TONES = { ok: '#60b515', warn: '#efc006', bad: '#f54f47', none: '#728b9a' };

        function qdeviceConnectedText(q, t) {
            if (q && q.stale) return t('qdeviceStale');
            const answered = ((q && q.nodes) || []).filter(n => n.answered);
            return t('qdeviceConnectedOf').replace('{up}', answered.filter(n => n.connected).length).replace('{n}', answered.length);
        }

        // the one next step for nodes without a daemon, by the node count of the cluster: set up
        // again only where Proxmox VE supports a QDevice. The buttons are named by their own labels,
        // and only for someone who has them (access: useQnetdAccess); anyone else is told who does
        function qdeviceMissingStep(t, count, access) {
            const even = count % 2 === 0;
            if (!access) return even ? t('qdeviceMissingEvenAdmin') : t('qdeviceMissingOddAdmin').replace('{n}', () => String(count));
            const removeLabel = () => t('qdevRemove');
            if (even) {
                return t('qdeviceMissingEven').replace('{remove}', removeLabel).replace('{setup}', () => t('qdevSetup'))
                    .replace('{install}', () => t('qdevInstallPackages'));
            }
            return t('qdeviceMissingOdd').replace('{remove}', removeLabel).replace('{n}', () => String(count));
        }

        function QdeviceDot({ q }) {
            const { t } = useTranslation();
            const tone = qdeviceTone(q);
            return <span data-qdevice-dot={tone} title={qdeviceConnectedText(q, t)} className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: QDEVICE_TONES[tone] }} />;
        }

        function QdeviceDetail({ q, clusterName, clusterId, corporate = false, onClose, onChanged }) {
            const { t } = useTranslation();
            // what QdeviceRemoveButton checks too: whether this user has Remove and Set up at all
            const access = useQnetdAccess();
            const d = q && q.present ? q : null;
            const muted = corporate ? { color: 'var(--corp-text-secondary)' } : undefined;
            const remove = (
                <QdeviceRemoveButton clusterId={clusterId} clusterName={clusterName} present={!!d} corporate={corporate} onChanged={onChanged} />
            );
            const nodeState = (n) => {
                if (!n.asked) return { tone: 'none', text: n.online ? t('qdeviceNotAsked') : t('offline') };
                if (!n.answered) return { tone: 'none', text: n.error ? `${t('qdeviceNoAnswer')} (${n.error})` : t('qdeviceNoAnswer') };
                if (!n.present) return { tone: 'bad', text: t('qdeviceNoDaemon') };
                return { tone: n.connected ? 'ok' : 'bad', text: n.state || '-' };
            };
            const fields = d ? [
                ['qnetd_host', t('qdeviceQnetdHost'), d.qnetd_host],
                ['state', t('qdeviceState'), d.state],
                ['model', t('qdeviceModel'), d.model],
                ['algorithm', t('qdeviceAlgorithm'), d.algorithm],
                ['tie_breaker', t('qdeviceTieBreaker'), d.tie_breaker],
                ['last_poll', t('qdeviceLastPoll'), d.last_poll],
                ['echo_reply', t('qdeviceEchoReply'), d.echo_reply],
                ['answered_by', t('qdeviceAnsweredBy'), d.answered_by],
            ] : [];
            const readAt = d && d.read_at ? new Date(d.read_at) : null;
            const readText = readAt && !isNaN(readAt.getTime()) ? `${t('qdeviceReadAt')} ${readAt.toLocaleTimeString()}` : '';
            const note = (
                <div data-qdevice-note className={corporate ? 'flex items-start gap-2 p-2 text-[12px]' : 'flex items-start gap-2 bg-blue-500/10 border border-blue-500/30 rounded p-3 text-sm text-gray-300'}
                    style={corporate ? { border: '1px solid var(--corp-border-medium)', color: 'var(--corp-text-secondary)' } : undefined}>
                    <Icons.Info />
                    <span>{t('qdeviceNote')}</span>
                </div>
            );
            const staleNote = d && d.stale ? (
                <div data-qdevice-stale="" className={corporate ? 'p-2 text-[12px]' : 'bg-yellow-500/10 border border-yellow-500/30 rounded p-3 text-sm text-yellow-300'}
                    style={corporate ? { border: '1px solid var(--color-warning)', color: 'var(--color-warning)' } : undefined}>
                    {t('qdeviceStale')}
                </div>
            ) : null;
            // LW Nov 2026 - nodes that answered without a daemon next to a QDevice: what a node that
            // joined after the setup looks like, or one whose daemon stopped. Not asked or no answer
            // says nothing either way, and a stale read is no reason to send anyone off removing it
            const nodeCount = ((d && d.nodes) || []).length;
            const lacking = d && !d.stale ? (d.nodes || []).filter(n => n && n.answered && n.present === false).map(n => n.node) : [];
            const warnColor = corporate ? { color: 'var(--color-warning)' } : undefined;
            const lackNote = lacking.length ? (
                <div data-qdevice-lacking={lacking.join(',')} data-qdevice-lacking-count={nodeCount % 2 === 0 ? 'even' : 'odd'}
                    className={corporate ? 'flex items-start gap-2 p-2 text-[12px]' : 'flex items-start gap-2 bg-yellow-500/10 border border-yellow-500/30 rounded p-3 text-sm text-gray-300'}
                    style={corporate ? { border: '1px solid var(--color-warning)', color: 'var(--corp-text-secondary)' } : undefined}>
                    <span className={corporate ? 'flex flex-shrink-0' : 'flex flex-shrink-0 text-yellow-300'} style={warnColor}><Icons.AlertTriangle /></span>
                    <div className="space-y-1">
                        <div className={corporate ? 'font-medium' : 'font-medium text-yellow-300'} style={warnColor}>
                            {t('qdeviceMissingNodes').replace('{nodes}', () => lacking.join(', '))}
                        </div>
                        <div>{t('qdeviceMissingWhy')}</div>
                        <div data-qdevice-lacking-step={access ? 'buttons' : 'admin'}>{qdeviceMissingStep(t, nodeCount, access)}</div>
                        <div data-qdevice-lacking-stopped="">{t('qdeviceMissingStopped')}</div>
                    </div>
                </div>
            ) : null;
            const rows = ((d && d.nodes) || []).map(n => {
                const s = nodeState(n);
                const cell = corporate ? '' : 'p-2';
                return (
                    <tr key={n.node} data-qdevice-node={n.node} className={corporate ? '' : 'border-t border-proxmox-border'}>
                        <td className={cell}>
                            {n.node}{n.api_host && <span className="ml-2 text-xs" style={muted || { color: '#9ca3af' }}>({t('qdeviceApiHost')})</span>}
                        </td>
                        <td className={cell}>
                            <span className="flex items-center gap-2">
                                <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: QDEVICE_TONES[s.tone] }} />
                                <span data-qdevice-node-state>{s.text}</span>
                            </span>
                        </td>
                        <td className={`${cell} text-xs`} style={muted}>{n.last_poll || '-'}</td>
                        <td className={`${cell} text-xs`} style={muted}>{n.echo_reply || '-'}</td>
                    </tr>
                );
            });
            const table = (
                <div className="overflow-x-auto">
                    <table className={corporate ? 'corp-datagrid' : 'w-full text-sm'}>
                        <thead className={corporate ? '' : 'bg-proxmox-dark text-xs text-gray-400'}>
                            <tr>
                                <th className={corporate ? '' : 'text-left p-2'}>{t('node')}</th>
                                <th className={corporate ? '' : 'text-left p-2'}>{t('qdeviceState')}</th>
                                <th className={corporate ? '' : 'text-left p-2'}>{t('qdeviceLastPoll')}</th>
                                <th className={corporate ? '' : 'text-left p-2'}>{t('qdeviceEchoReply')}</th>
                            </tr>
                        </thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            );

            if (corporate) return (
                <div className="space-y-0" data-qdevice-view="">
                    <div className="flex items-center justify-between px-4 py-2 border-b border-proxmox-border" style={{ background: 'var(--corp-header-bg)' }}>
                        <div className="flex items-center gap-2">
                            <button onClick={onClose} className="p-1 hover:text-white" style={{ color: 'var(--corp-text-secondary)' }} title={t('backToList')}>
                                <Icons.ChevronLeft className="w-4 h-4" />
                            </button>
                            <span className="flex" style={{ color: '#49afd9' }}><Icons.Scale className="w-4 h-4" /></span>
                            <span className="text-[14px] font-medium" style={{ color: 'var(--color-text)' }}>{t('qdeviceTitle')}</span>
                            <span className="text-[12px]" style={muted}>{clusterName}</span>
                            <QdeviceDot q={q} />
                        </div>
                        <div className="flex items-center gap-3">
                            <span className="text-[11px]" style={{ color: 'var(--corp-text-muted)' }}>{readText}</span>
                            {remove}
                        </div>
                    </div>
                    <div className="p-4 space-y-4">
                        {note}
                        {staleNote}
                        {lackNote}
                        {!d &&<div className="text-[13px]" style={muted}>{t('qdeviceNoDaemon')}</div>}
                        {d && (
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                <div style={{ border: '1px solid var(--corp-border-medium)' }}>
                                    <div className="px-3 py-2" style={{ background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)' }}>
                                        <span className="text-[13px] font-medium" style={{ color: 'var(--color-text)' }}>{t('qdeviceTitle')}</span>
                                    </div>
                                    <table className="corp-property-grid">
                                        <tbody>
                                            {fields.map(([k, label, v]) => <tr key={k} data-qdevice-field={k}><td>{label}</td><td>{v || '-'}</td></tr>)}
                                        </tbody>
                                    </table>
                                </div>
                                <div style={{ border: '1px solid var(--corp-border-medium)' }}>
                                    <div className="px-3 py-2" style={{ background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)' }}>
                                        <span className="text-[13px] font-medium" style={{ color: 'var(--color-text)' }}>{t('qdevicePerNode')}</span>
                                    </div>
                                    {table}
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            );
            return (
                <div className="fixed inset-0 z-[60] bg-black/60 flex items-center justify-center p-4" onClick={onClose}>
                    <div data-qdevice-view="" className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-4xl max-h-[85vh] overflow-hidden flex flex-col" onClick={e => e.stopPropagation()}>
                        <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                            <div>
                                <h3 className="font-medium text-white flex items-center gap-2">
                                    <Icons.Scale />
                                    {t('qdeviceTitle')}
                                    <QdeviceDot q={q} />
                                </h3>
                                <div className="text-xs text-gray-500 mt-1">{clusterName}{readText ? ` - ${readText}` : ''}</div>
                            </div>
                            <div className="flex items-center gap-2">
                                {remove}
                                <button onClick={onClose} title={t('close')} className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white"><Icons.X /></button>
                            </div>
                        </div>
                        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-sm">
                            {note}
                            {staleNote}
                            {lackNote}
                            {!d &&<div className="text-gray-400">{t('qdeviceNoDaemon')}</div>}
                            {d && (
                                <>
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                        {fields.map(([k, label, v]) => (
                                            <div key={k} data-qdevice-field={k}>
                                                <div className="text-xs text-gray-400 mb-1">{label}</div>
                                                <div className="text-white">{v || '-'}</div>
                                            </div>
                                        ))}
                                    </div>
                                    <div>
                                        <div className="text-xs text-gray-400 mb-1">{t('qdevicePerNode')}</div>
                                        {table}
                                    </div>
                                </>
                            )}
                        </div>
                    </div>
                </div>
            );
        }

        // LW Dec 2026 (#1222) - the link speed of an interface of a node as GET .../netstats gives it
        // (speed_mbps of its row, what /sys/class/net/<interface>/speed says): "10 Gbit/s",
        // "2.5 Gbit/s", "100 Mbit/s". null where the kernel gave none (-1 of a virtual interface, a
        // file nobody can read) or the number is no number. Nothing is added up: a bond shows what
        // its own row says.
        function formatLinkSpeed(mbps) {
            if (typeof mbps !== 'number' || mbps <= 0) return null;
            return mbps >= 1000 ? `${mbps / 1000} Gbit/s` : `${mbps} Mbit/s`;
        }

        // the speed_mbps of the row of an interface in the answer of .../netstats: undefined where
        // the answer has no row for it
        function nicLinkSpeed(rows, name) {
            const row = (rows || []).find(r => r && r.iface === name);
            return row ? row.speed_mbps : undefined;
        }

        // the badge of the link speed in the head of the card of an interface: the speed where the
        // node gave one, a muted "unknown" where it gave none
        function NicSpeed({ rows, name }) {
            const { t } = useTranslation();
            const said = formatLinkSpeed(nicLinkSpeed(rows, name));
            return (
                <span className={`text-xs bg-proxmox-card px-2 py-0.5 rounded ${said ? 'text-gray-300' : 'text-gray-500'}`}
                      title={t('linkSpeed')} data-nic-speed={name}>{said || t('unknown')}</span>
            );
        }

        // LW Dec 2026 - the summary of an Incus member (#542), as get_node_summary of the Incus manager answers it.
        // Incus reports no root file system of a member, and no host CPU: the CPU is what its guests use of its cores
        function IncusMemberSummary({ s, t, formatBytes, formatUptime }) {
            const online = s.status === 'online';
            const roles = Array.isArray(s.roles) ? s.roles.filter(r => typeof r === 'string') : [];
            const pools = Array.isArray(s.storage_pools) ? s.storage_pools.filter(p => p && typeof p.pool === 'string') : [];
            const cpu = s.cpuinfo || {};
            const share = (used, total) => `${Math.min(100, ((used || 0) / (total || 1)) * 100)}%`;
            const tiles = [
                { id: 'status', label: t('status'), value: online ? t('online') : t('offline'), color: online ? 'text-green-400' : 'text-red-400' },
                { id: 'uptime', label: t('uptime'), value: online ? formatUptime(s.uptime) : '-', color: 'text-white' },
                { id: 'cpu', label: t('incusGuestCpu'), value: online ? `${((s.cpu || 0) * 100).toFixed(1)}%` : '-', color: 'text-proxmox-orange', title: t('incusGuestCpuHint') },
                { id: 'load', label: t('loadAverage'), value: (s.loadavg || []).join(', ') || '-', color: 'text-white' },
            ];
            const facts = [
                ['version', t('incusVersion'), s.incus_version || '-'],
                ['state', t('incusMemberStatus'), [s.incus_status, s.message].filter(Boolean).join(': ') || '-'],
                ['roles', t('roles'), roles.length ? roles.join(', ') : '-'],
                ['kernel', t('kernelVersion'), s.kversion || '-'],
                ['os', 'OS', s.os || '-'],
                ['arch', t('incusArchitecture'), s.architecture || '-'],
                ['cpu', 'CPU', cpu.model || '-'],
                ['cores', t('cores'), cpu.cpus ? `${cpu.cores || '-'} (${cpu.cpus} CPUs)` : '-'],
                ['processes', t('incusProcesses'), s.processes ? String(s.processes) : '-'],
            ];
            return (
                <div className="space-y-6" data-incus-member-summary="">
                    <div className="grid grid-cols-4 gap-4">
                        {tiles.map(item => (
                            <div key={item.id} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border" title={item.title} data-incus-tile={item.id}>
                                <div className="text-xs text-gray-500 mb-1">{item.label}</div>
                                <div className={`text-lg font-semibold ${item.color}`}>{item.value}</div>
                            </div>
                        ))}
                    </div>
                    <div className="grid grid-cols-2 gap-4">
                        {[
                            { id: 'memory', label: t('memory'), used: s.memory?.used, total: s.memory?.total, color: 'bg-proxmox-orange' },
                            { id: 'swap', label: t('swap'), used: s.swap?.used, total: s.swap?.total, color: 'bg-blue-500' },
                        ].map(item => (
                            <div key={item.id} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border" data-incus-usage={item.id}>
                                <div className="text-sm font-medium text-white mb-3">{item.label}</div>
                                <div className="space-y-2">
                                    <div className="flex justify-between text-sm"><span className="text-gray-400">{t('used')}</span><span className="text-white">{formatBytes(item.used)}</span></div>
                                    <div className="flex justify-between text-sm"><span className="text-gray-400">{t('total')}</span><span className="text-white">{formatBytes(item.total)}</span></div>
                                    <div className="w-full bg-proxmox-hover rounded-full h-2">
                                        <div className={`${item.color} h-2 rounded-full`} style={{ width: share(item.used, item.total) }}></div>
                                    </div>
                                </div>
                            </div>
                        ))}
                    </div>
                    {pools.length > 0 && (
                        <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border" data-incus-pools="">
                            <div className="text-sm font-medium text-white mb-3">{t('incusStoragePools')}</div>
                            <div className="space-y-2">
                                {pools.map(p => (
                                    <div key={p.pool} data-incus-pool={p.pool}>
                                        <div className="flex justify-between text-sm"><span className="text-gray-400 font-mono">{p.pool}</span><span className="text-white">{formatBytes(p.used)} / {formatBytes(p.total)}</span></div>
                                        <div className="w-full bg-proxmox-hover rounded-full h-2">
                                            <div className="bg-green-500 h-2 rounded-full" style={{ width: share(p.used, p.total) }}></div>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                    <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                        <div className="text-sm font-medium text-white mb-3">{t('incusMember')}</div>
                        <div className="grid grid-cols-2 gap-4 text-sm">
                            {facts.map(([id, label, value]) => (
                                <div key={id} data-incus-fact={id}><span className="text-gray-400">{label}:</span><span className="ml-2 text-white">{value}</span></div>
                            ))}
                        </div>
                        <p className="text-xs text-gray-500 mt-3">{t('incusNoRootFs')}</p>
                        <IncusPreviewNote className="text-xs text-gray-500 mt-2" />
                    </div>
                </div>
            );
        }

        // Node Management Modal Component
        // NS: Full node management - shell, network, disks, etc.
        // Shell tab uses xterm.js (web terminal), pretty cool
        // LW: I did the UI, Marcus handled the backend websocket stuff
        function NodeModal({ node, clusterId, clusterType, onClose, addToast }) {
            const { t } = useTranslation();
            const { getAuthHeaders, haReadOnly, haConsolesElsewhere } = useAuth();  // NS: Fix - need auth!
            const { isCorporate } = useLayout();
            const [activeTab, setActiveTab] = useState('summary');
            const [loading, setLoading] = useState(true);
            const [data, setData] = useState({});
            // LW Dec 2026 - the newest request of each tab: a read that comes back after a newer
            // one of its tab was sent is dropped
            const tabSeq = useRef({});
            const isXcpng = clusterType === 'xcpng';
            // LW Dec 2026 - a member of an Incus cluster (#542): its summary, load, tasks and timeline. The
            // other tabs need SSH or an API Incus does not have
            const isIncus = clusterType === 'incus';
            const kindLabel = isXcpng ? 'XCP-ng Host' : isIncus ? t('incusMember') : 'Proxmox Node';

            // NS: Disk creation modal state - Dec 2025
            const [diskModal, setDiskModal] = useState({ open: false, type: null });
            const [diskForm, setDiskForm] = useState({
                device: '', name: '', vgname: '', thinpool: '',
                devices: [], raidlevel: 'single', compression: 'on', ashift: 12,
                filesystem: 'ext4', add_storage: true,
                // XCP-ng SR fields
                sr_type: 'nfs', server: '', path: '', nfsversion: '3',
                target: '', iqn: '', scsi_id: '', port: '3260',
                chap_user: '', chap_pass: '',
            });
            const [diskCreating, setDiskCreating] = useState(false);
            const [perfTimeframe, setPerfTimeframe] = useState('hour'); // NS: For performance metrics
            // LW May 2026 — SMART modal state (replaces ugly alert(JSON.stringify) call site)
            const [smartModal, setSmartModal] = useState(null); // { disk, loading, data, error }
            const [zfsPool, setZfsPool] = useState(null);  // the ZFS pool shown in full

            const authHeaders = getAuthHeaders();  // NS: Get auth headers

            // LW Oct 2026 - the performance charts zoom together, finer data for a narrow range
            const perfFetch = u => fetch(u, { credentials: 'include', headers: authHeaders }).then(r => r.ok ? r.json() : null);
            const perfZoom = useChartZoom({
                preset: perfTimeframe, loaded: data.performance, resetKey: `${clusterId}/${node}`,
                loadPreset: tf => perfFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/rrddata?timeframe=${tf}`),
                loadRange: (from, to) => perfFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/metrics-history?from=${Math.floor(from)}&to=${Math.ceil(to)}`),
            });
            const perfNet = perfZoom.source('net_in', 'net_out');
            const perfPsi = {
                cpu: perfZoom.source('pressurecpusome', 'pressurecpufull'),
                memory: perfZoom.source('pressurememorysome', 'pressurememoryfull'),
                io: perfZoom.source('pressureiosome', 'pressureiofull'),
            };

            // LW: XCP-ng doesn't have Ceph, repos differ, subscription not applicable
            // LW Dec 2026 - phase 2: and its storage and networks, read from Incus where the gate serves those
            // reads (incusMemberTabs); the incus- tabs load themselves
            // LW Dec 2026 - phase 3a: its shell and its journal over SSH (incusMemberSshTabs)
            const incusSsh = isIncus ? incusMemberSshTabs(clusterType) : [];
            const allTabs = isIncus ? [
                { id: 'summary', label: t('summary'), icon: Icons.Activity },
                { id: 'performance', label: t('performance'), icon: Icons.BarChart },
                ...(incusSsh.includes('shell') ? [{ id: 'shell', label: t('shell'), icon: Icons.Terminal }] : []),
                ...incusMemberTabs(clusterType).map(id => (id === 'incus-storage'
                    ? { id, label: t('storage'), icon: Icons.HardDrive } : { id, label: t('network'), icon: Icons.Network })),
                // LW Dec 2026 - phase 4c: its DNS, /etc/hosts and time over SSH, where the gate serves them
                ...(incusSsh.includes('incus-system') ? [{ id: 'incus-system', label: t('nodeTabSystem'), icon: Icons.Cog }] : []),
                ...(incusSsh.includes('incus-syslog') ? [{ id: 'incus-syslog', label: t('syslog'), icon: Icons.FileText }] : []),
                // LW Dec 2026 - phase 4b: what Incus reports of the member's hardware, where the gate serves it
                ...(incusCan({ cluster_type: clusterType }, 'hardware') ? [{ id: 'incus-hardware', label: t('hardware'), icon: Icons.Cpu }] : []),
                { id: 'tasks', label: t('tasks'), icon: Icons.Play },
                { id: 'timeline', label: t('tlTab'), icon: Icons.Clock },
            ] : isXcpng ? [
                { id: 'summary', label: t('summary'), icon: Icons.Activity },
                { id: 'performance', label: t('performance'), icon: Icons.BarChart },
                { id: 'shell', label: t('shell'), icon: Icons.Terminal },
                { id: 'network', label: t('network'), icon: Icons.Network },
                { id: 'system', label: t('nodeTabSystem'), icon: Icons.Cog },
                { id: 'disks', label: t('storageRepos') || 'Storage', icon: Icons.HardDrive },
                { id: 'tasks', label: t('tasks'), icon: Icons.Play },
                { id: 'timeline', label: t('tlTab'), icon: Icons.Clock },
            ] : [
                { id: 'summary', label: t('summary'), icon: Icons.Activity },
                { id: 'performance', label: t('performance'), icon: Icons.BarChart },
                { id: 'shell', label: t('shell'), icon: Icons.Terminal },
                { id: 'network', label: t('network'), icon: Icons.Network },
                { id: 'system', label: t('nodeTabSystem'), icon: Icons.Cog },
                { id: 'hardware', label: t('hardware') || 'Hardware', icon: Icons.Cpu },
                { id: 'disks', label: t('disks'), icon: Icons.HardDrive },
                { id: 'repos', label: t('repositories'), icon: Icons.Package },
                { id: 'tasks', label: t('tasks'), icon: Icons.Play },
                // LW Oct 2026 - what happened on this node, from the flight recorder
                { id: 'timeline', label: t('tlTab'), icon: Icons.Clock },
                { id: 'subscription', label: t('subscriptionInfo'), icon: Icons.Shield },
                { id: 'ceph', label: 'Ceph', icon: Icons.Database },
            ];
            // #625 v2 - a standby shows the node but changes nothing on it: every tab that can
            // change something renders with its controls disabled. A forwarding standby
            // changes it through the active, so only a read-only one locks them. The shell
            // tab points to the shell on the active instead, unless this one serves users.
            const tabs = allTabs;
            const lockedTab = haReadOnly && !['summary', 'performance', 'tasks', 'timeline'].includes(activeTab);
            // spread on the fieldsets around the parts that change the node; what only reads
            // (Refresh, SMART) sits outside them and keeps working on a standby
            const haLock = { disabled: lockedTab, 'data-ha-locked': lockedTab ? '' : undefined };

            useEffect(() => { loadTabData(activeTab); }, [activeTab, perfTimeframe]);

            const loadTabData = async (tab) => {
                // LW Oct 2026 (#1143) - the shell loads nothing here, and the spinner in between
                // unmounted its terminal right after it mounted: two sessions per visit
                // the timeline loads itself (TimelineView)
                if (tab === 'shell' || tab === 'timeline' || tab.startsWith('incus-')) return;
                const mine = (tabSeq.current[tab] || 0) + 1;
                tabSeq.current[tab] = mine;
                setLoading(true);
                try {
                    const endpoints = {
                        summary: [`${API_URL}/clusters/${clusterId}/nodes/${node}/summary`],
                        performance: [`${API_URL}/clusters/${clusterId}/nodes/${node}/rrddata?timeframe=${perfTimeframe}`],
                        network: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/network`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/netstats`,
                        ],
                        system: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/dns`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/hosts`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/time`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/syslog?limit=100`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/certificates`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/cluster-health`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/sensors`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/temperature-history`,
                        ],
                        disks: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/lvm`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/lvmthin`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/zfs`,
                        ],
                        repos: [`${API_URL}/clusters/${clusterId}/nodes/${node}/repos`],
                        tasks: [`${API_URL}/clusters/${clusterId}/nodes/${node}/tasks?limit=50`],
                        subscription: [`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`],
                        ceph: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/status`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/osd`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/mon`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/pool`,
                        ],
                    };
                    const urls = endpoints[tab] || [];
                    // LW Nov 2026 (#1218) - the status of each answer, so a refusal is not read as "nothing there"
                    const statuses = [];
                    // NS: Fixed - now using auth headers and credentials!
                    const results = await Promise.all(urls.map((u, i) => u.endsWith('/dns')
                        ? fetch(u, { credentials: 'include', headers: authHeaders }).catch(() => null).then(readNodeDns)
                        : fetch(u, { credentials: 'include', headers: authHeaders }).then(r => { statuses[i] = r.status; return r.ok ? r.json() : null; }).catch(() => null)));

                    // what this tab read, merged into the state as it is when the answer comes:
                    // a copy taken when the request left would put back what another tab read since
                    const newData = {};
                    if (tab === 'summary') newData.summary = results[0];
                    else if (tab === 'network') {
                        newData.network = results[0];
                        // MK: netstats may 502 if SSH path is unavailable; fall back to null
                        newData.netstats = (results[1] && results[1].interfaces) ? results[1].interfaces : null;
                    }
                    else if (tab === 'system') {
                        newData.dns = results[0].dns;
                        newData.dnsError = results[0].dnsError;
                        newData.hosts = typeof results[1]?.data === 'string' ? results[1].data : null;
                        newData.time = results[2] || {};
                        newData.syslog = results[3] || [];
                        newData.certificates = results[4] || [];
                        newData.clusterHealth = (results[5] && !results[5].error) ? results[5] : null;
                        newData.sensors = (results[6] && Array.isArray(results[6].sensors)) ? results[6].sensors : null;
                        newData.tempHistory = (results[7] && Array.isArray(results[7].series)) ? results[7].series : null;  // #601
                    }
                    else if (tab === 'disks') {
                        newData.disks = results[0] || [];
                        newData.lvm = nodeLvmVgs(results[1]);
                        newData.lvmthin = nodeThinPools(results[2]);
                        newData.zfs = results[3] || [];
                    }
                    else if (tab === 'performance') newData.performance = results[0] || {};
                    else if (tab === 'repos') newData.repos = results[0]?.repositories || [];
                    else if (tab === 'tasks') newData.tasks = results[0] || [];
                    else if (tab === 'subscription') newData.subscription = results[0] || {};
                    else if (tab === 'ceph') {
                        // Ceph might not be installed - handle gracefully
                        newData.ceph = {
                            status: results[0],
                            osd: results[1] || [],
                            mon: results[2] || [],
                            pools: results[3] || [],
                            available: results[0] !== null,
                            // an account confined to some guests is refused the cluster's Ceph: no "not installed"
                            denied: statuses[0] === 403
                        };
                    }
                    if (tabSeq.current[tab] === mine) setData(d => ({ ...d, ...newData }));
                } catch (e) { console.error(e); }
                setLoading(false);
            };

            // NS: minified helpers for this component, dont judge me
            const formatBytes = (b) => { if(!b)return'0 B';const k=1024,s=['B','KB','MB','GB','TB'],i=Math.floor(Math.log(b)/Math.log(k));return(b/Math.pow(k,i)).toFixed(1)+' '+s[i]; };
            const formatUptime = (s) => { if(!s)return'0s';const d=Math.floor(s/86400),h=Math.floor((s%86400)/3600),m=Math.floor((s%3600)/60);return`${d}d ${h}h ${m}m`; };

            const handleSave = async (endpoint, payload, msg) => {
                try {
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/${endpoint}`, {
                        credentials: 'include',
                        method: endpoint.includes('hosts') ? 'POST' : 'PUT',
                        headers: { 'Content-Type': 'application/json', ...authHeaders },
                        body: JSON.stringify(payload)
                    });
                    addToast(res.ok ? msg : t('error') || 'Error', res.ok ? 'success' : 'error');
                    if (res.ok) loadTabData(activeTab);
                } catch (e) { addToast(t('error') || 'Error', 'error'); }
            };
            
            // NS: Disk creation functions - Dec 2025
            const unusedDisks = (data.disks || []).filter(d => d.used === 'unused' || !d.used);
            
            const openDiskModal = async (type) => {
                setDiskForm({
                    device: '', name: '', vgname: '', thinpool: '',
                    devices: [], raidlevel: 'single', compression: 'on', ashift: 12,
                    filesystem: 'ext4', add_storage: true,
                    sr_type: 'nfs', server: '', path: '', nfsversion: '3',
                    target: '', iqn: '', scsi_id: '', port: '3260',
                    chap_user: '', chap_pass: '',
                });
                // NS: Make sure disk data is loaded before opening modal
                if (!data.disks || data.disks.length === 0) {
                    await loadTabData('disks');
                }
                setDiskModal({ open: true, type });
            };
            
            const createDisk = async () => {
                const { type } = diskModal;
                let endpoint, body;
                
                if (type === 'lvm') {
                    if (!diskForm.device || !diskForm.name) {
                        addToast('Device and name required', 'error');
                        return;
                    }
                    endpoint = 'disks/lvm';
                    body = { device: diskForm.device, name: diskForm.name, add_storage: diskForm.add_storage };
                } else if (type === 'lvmthin') {
                    // NS: For LVM-thin, device = VG name where thin pool is created
                    if (!diskForm.vgname || !diskForm.name) {
                        addToast('Volume group and pool name required', 'error');
                        return;
                    }
                    endpoint = 'disks/lvmthin';
                    body = { device: diskForm.vgname, name: diskForm.name, add_storage: diskForm.add_storage };
                } else if (type === 'zfs') {
                    if (diskForm.devices.length === 0 || !diskForm.name) {
                        addToast('Device(s) and name required', 'error');
                        return;
                    }
                    endpoint = 'disks/zfs';
                    body = { 
                        devices: diskForm.devices, 
                        name: diskForm.name, 
                        raidlevel: diskForm.raidlevel,
                        compression: diskForm.compression,
                        ashift: diskForm.ashift,
                        add_storage: diskForm.add_storage 
                    };
                } else if (type === 'directory') {
                    if (!diskForm.device || !diskForm.name) {
                        addToast('Device and name required', 'error');
                        return;
                    }
                    endpoint = 'disks/directory';
                    body = { device: diskForm.device, name: diskForm.name, filesystem: diskForm.filesystem, add_storage: diskForm.add_storage };
                } else if (type === 'sr') {
                    // XCP-ng SR creation
                    if (!diskForm.name) {
                        addToast('Name required', 'error');
                        return;
                    }
                    endpoint = 'sr/create';
                    body = { type: diskForm.sr_type, name: diskForm.name };
                    if (diskForm.sr_type === 'nfs') {
                        if (!diskForm.server || !diskForm.path) { addToast('NFS server and path required', 'error'); return; }
                        body.server = diskForm.server;
                        body.path = diskForm.path;
                        body.nfsversion = diskForm.nfsversion;
                    } else if (diskForm.sr_type === 'iscsi') {
                        if (!diskForm.target || !diskForm.iqn || !diskForm.scsi_id) { addToast('Target, IQN and SCSI ID required', 'error'); return; }
                        body.target = diskForm.target;
                        body.iqn = diskForm.iqn;
                        body.scsi_id = diskForm.scsi_id;
                        body.port = diskForm.port || 3260;
                        if (diskForm.chap_user) { body.chap_user = diskForm.chap_user; body.chap_pass = diskForm.chap_pass; }
                    } else if (diskForm.sr_type === 'lvm' || diskForm.sr_type === 'ext') {
                        if (!diskForm.device) { addToast('Device required', 'error'); return; }
                        body.device = diskForm.device;
                    }
                }

                if (!endpoint) {
                    addToast('Unknown storage type', 'error');
                    return;
                }
                
                setDiskCreating(true);
                try {
                    console.log('Creating disk:', endpoint, body);
                    const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/${endpoint}`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(body)
                    });
                    const result = await res.json();
                    console.log('Create disk response:', res.status, result);
                    
                    if (res.ok) {
                        addToast(`${type.toUpperCase()} created successfully`, 'success');
                        setDiskModal({ open: false, type: null });
                        await loadTabData('disks');
                    } else {
                        addToast(result.error || 'Failed to create', 'error');
                    }
                } catch (e) {
                    console.error('Error creating storage:', e);
                    addToast('Error creating storage', 'error');
                } finally {
                    setDiskCreating(false);
                }
            };
            
            // Disk Create Modal Component
            const DiskCreateModal = () => {
                if (!diskModal.open) return null;
                const { type } = diskModal;
                
                return (
                    // NS Apr 2026 (#323): native <select> dropdowns in fixed-position modals
                    // bubble click events up to the backdrop when an <option> is picked, which
                    // used to close this modal immediately. Using onMouseDown + currentTarget
                    // check so only actual backdrop drags trigger close.
                    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70"
                         onMouseDown={(e) => { if (e.target === e.currentTarget) setDiskModal({ open: false, type: null }); }}>
                        <div className="bg-proxmox-card border border-proxmox-border rounded-xl w-full max-w-lg" onMouseDown={e => e.stopPropagation()}>
                            <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                <h3 className="font-semibold text-white">
                                    {type === 'sr' && (t('createSr') || 'Create Storage Repository')}
                                    {type === 'lvm' && 'Create LVM Volume Group'}
                                    {type === 'lvmthin' && 'Create LVM-Thin Pool'}
                                    {type === 'zfs' && 'Create ZFS Pool'}
                                    {type === 'directory' && 'Create Directory Storage'}
                                </h3>
                                <button onClick={() => setDiskModal({ open: false, type: null })} className="p-1 hover:bg-proxmox-dark rounded"><Icons.X /></button>
                            </div>
                            
                            <div className="p-4 space-y-4">
                                {/* XCP-ng SR Creation Form */}
                                {type === 'sr' && (
                                    <>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('srType') || 'SR Type'} *</label>
                                            <select value={diskForm.sr_type} onChange={e => setDiskForm({...diskForm, sr_type: e.target.value})}
                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                <option value="nfs">NFS</option>
                                                <option value="iscsi">iSCSI (LVM over iSCSI)</option>
                                                <option value="lvm">Local LVM</option>
                                                <option value="ext">Local EXT</option>
                                            </select>
                                        </div>
                                        <div>
                                            <label className="block text-sm text-gray-400 mb-1">{t('name')} *</label>
                                            <input type="text" value={diskForm.name} onChange={e => setDiskForm({...diskForm, name: e.target.value})}
                                                placeholder="my-storage" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                        </div>
                                        {diskForm.sr_type === 'nfs' && (
                                            <>
                                                <div className="grid grid-cols-2 gap-3">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">NFS Server *</label>
                                                        <input type="text" value={diskForm.server} onChange={e => setDiskForm({...diskForm, server: e.target.value})}
                                                            placeholder="192.168.1.100" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">{t('nfsVersion') || 'NFS Version'}</label>
                                                        <select value={diskForm.nfsversion} onChange={e => setDiskForm({...diskForm, nfsversion: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                            <option value="3">NFSv3</option>
                                                            <option value="4">NFSv4</option>
                                                            <option value="4.1">NFSv4.1</option>
                                                        </select>
                                                    </div>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">{t('exportPath') || 'Export Path'} *</label>
                                                    <input type="text" value={diskForm.path} onChange={e => setDiskForm({...diskForm, path: e.target.value})}
                                                        placeholder="/mnt/nfs/share" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                            </>
                                        )}
                                        {diskForm.sr_type === 'iscsi' && (
                                            <>
                                                <div className="grid grid-cols-2 gap-3">
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Target *</label>
                                                        <input type="text" value={diskForm.target} onChange={e => setDiskForm({...diskForm, target: e.target.value})}
                                                            placeholder="192.168.1.200" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                    </div>
                                                    <div>
                                                        <label className="block text-sm text-gray-400 mb-1">Port</label>
                                                        <input type="number" value={diskForm.port} onChange={e => setDiskForm({...diskForm, port: e.target.value})}
                                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                    </div>
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">IQN *</label>
                                                    <input type="text" value={diskForm.iqn} onChange={e => setDiskForm({...diskForm, iqn: e.target.value})}
                                                        placeholder="iqn.2024-01.com.example:target" className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <div>
                                                    <label className="block text-sm text-gray-400 mb-1">SCSI ID *</label>
                                                    <input type="text" value={diskForm.scsi_id} onChange={e => setDiskForm({...diskForm, scsi_id: e.target.value})}
                                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                </div>
                                                <details className="group">
                                                    <summary className="text-sm text-gray-400 cursor-pointer">CHAP Authentication</summary>
                                                    <div className="mt-2 grid grid-cols-2 gap-3">
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-1">CHAP User</label>
                                                            <input type="text" value={diskForm.chap_user} onChange={e => setDiskForm({...diskForm, chap_user: e.target.value})}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-1">CHAP Password</label>
                                                            <input type="password" value={diskForm.chap_pass} onChange={e => setDiskForm({...diskForm, chap_pass: e.target.value})}
                                                                className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm" />
                                                        </div>
                                                    </div>
                                                </details>
                                            </>
                                        )}
                                        {(diskForm.sr_type === 'lvm' || diskForm.sr_type === 'ext') && (
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Device *</label>
                                                <select value={diskForm.device} onChange={e => setDiskForm({...diskForm, device: e.target.value})}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm">
                                                    <option value="">Select disk...</option>
                                                    {(data.disks||[]).filter(d => !d.used).map(d => (
                                                        <option key={d.devpath} value={d.devpath}>{d.devpath} - {formatBytes(d.size)} ({d.type})</option>
                                                    ))}
                                                </select>
                                            </div>
                                        )}
                                    </>
                                )}

                                {/* Device Selection - for LVM, LVM-Thin (vg), Directory */}
                                {(type === 'lvm' || type === 'directory') && (
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Device *</label>
                                        <select 
                                            value={diskForm.device} 
                                            onChange={e => setDiskForm({...diskForm, device: e.target.value})}
                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                        >
                                            <option value="">Select disk...</option>
                                            {unusedDisks.map(d => (
                                                <option key={d.devpath} value={d.devpath}>
                                                    {d.devpath} - {formatBytes(d.size)} ({d.type || 'hdd'})
                                                </option>
                                            ))}
                                        </select>
                                        {unusedDisks.length === 0 && (
                                            <p className="text-xs text-yellow-400 mt-1">No unused disks available</p>
                                        )}
                                    </div>
                                )}
                                
                                {/* VG Selection for LVM-Thin */}
                                {type === 'lvmthin' && (
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Volume Group *</label>
                                        <select 
                                            value={diskForm.vgname} 
                                            onChange={e => setDiskForm({...diskForm, vgname: e.target.value})}
                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                        >
                                            <option value="">Select VG...</option>
                                            {Array.isArray(data.lvm) && data.lvm.map(v => (
                                                <option key={v.vg} value={v.vg}>
                                                    {v.vg} - {formatBytes(v.free)} free of {formatBytes(v.size)}
                                                </option>
                                            ))}
                                        </select>
                                        {(!Array.isArray(data.lvm) || data.lvm.length === 0) && (
                                            <p className="text-xs text-yellow-400 mt-1">
                                                ⚠️ No LVM Volume Groups found. Create an LVM VG first before creating a thin pool.
                                            </p>
                                        )}
                                    </div>
                                )}
                                
                                {/* Multi-device Selection for ZFS */}
                                {type === 'zfs' && (
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Devices *</label>
                                        <div className="space-y-1 max-h-32 overflow-y-auto bg-proxmox-dark border border-proxmox-border rounded p-2">
                                            {unusedDisks.length > 0 ? unusedDisks.map(d => (
                                                <label key={d.devpath} className="flex items-center gap-2 text-sm cursor-pointer hover:bg-proxmox-hover p-1 rounded">
                                                    <input 
                                                        type="checkbox"
                                                        checked={diskForm.devices.includes(d.devpath)}
                                                        onChange={e => {
                                                            if (e.target.checked) {
                                                                setDiskForm({...diskForm, devices: [...diskForm.devices, d.devpath]});
                                                            } else {
                                                                setDiskForm({...diskForm, devices: diskForm.devices.filter(x => x !== d.devpath)});
                                                            }
                                                        }}
                                                        className="rounded"
                                                    />
                                                    <span className="font-mono">{d.devpath}</span>
                                                    <span className="text-gray-500">({formatBytes(d.size)}, {d.type || 'hdd'})</span>
                                                </label>
                                            )) : <p className="text-xs text-yellow-400">No unused disks available</p>}
                                        </div>
                                        {diskForm.devices.length > 0 && (
                                            <p className="text-xs text-gray-500 mt-1">{diskForm.devices.length} disk(s) selected</p>
                                        )}
                                    </div>
                                )}
                                
                                {/* Name */}
                                <div>
                                    <label className="block text-sm text-gray-400 mb-1">
                                        {type === 'lvmthin' ? 'Pool Name *' : type === 'zfs' ? 'Pool Name *' : 'Name *'}
                                    </label>
                                    <input 
                                        value={diskForm.name}
                                        onChange={e => setDiskForm({...diskForm, name: e.target.value})}
                                        placeholder={type === 'lvm' ? 'myvg' : type === 'lvmthin' ? 'data' : type === 'zfs' ? 'tank' : 'storage'}
                                        className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                    />
                                </div>
                                
                                {/* ZFS Options */}
                                {type === 'zfs' && (
                                    <>
                                        <div className="grid grid-cols-3 gap-3">
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">RAID Level</label>
                                                <select 
                                                    value={diskForm.raidlevel}
                                                    onChange={e => setDiskForm({...diskForm, raidlevel: e.target.value})}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                >
                                                    <option value="single">Single</option>
                                                    <option value="mirror">Mirror</option>
                                                    <option value="raid10">RAID10</option>
                                                    <option value="raidz">RAIDZ</option>
                                                    <option value="raidz2">RAIDZ2</option>
                                                    <option value="raidz3">RAIDZ3</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">Compression</label>
                                                <select 
                                                    value={diskForm.compression}
                                                    onChange={e => setDiskForm({...diskForm, compression: e.target.value})}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                >
                                                    <option value="on">On (LZ4)</option>
                                                    <option value="off">Off</option>
                                                    <option value="lz4">LZ4</option>
                                                    <option value="zstd">ZSTD</option>
                                                    <option value="gzip">GZIP</option>
                                                    <option value="lzjb">LZJB</option>
                                                </select>
                                            </div>
                                            <div>
                                                <label className="block text-sm text-gray-400 mb-1">ashift</label>
                                                <select 
                                                    value={diskForm.ashift}
                                                    onChange={e => setDiskForm({...diskForm, ashift: parseInt(e.target.value)})}
                                                    className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                                >
                                                    <option value={9}>9 (512B)</option>
                                                    <option value={12}>12 (4K)</option>
                                                    <option value={13}>13 (8K)</option>
                                                </select>
                                            </div>
                                        </div>
                                        <p className="text-xs text-gray-500">
                                            ℹ️ Use ashift=12 for modern drives (4K sectors). Mirror needs 2+ disks, RAIDZ needs 3+, RAIDZ2 needs 4+.
                                        </p>
                                    </>
                                )}
                                
                                {/* Directory Options */}
                                {type === 'directory' && (
                                    <div>
                                        <label className="block text-sm text-gray-400 mb-1">Filesystem</label>
                                        <select 
                                            value={diskForm.filesystem}
                                            onChange={e => setDiskForm({...diskForm, filesystem: e.target.value})}
                                            className="w-full bg-proxmox-dark border border-proxmox-border rounded p-2 text-sm"
                                        >
                                            <option value="ext4">ext4 (recommended)</option>
                                            <option value="xfs">XFS</option>
                                        </select>
                                    </div>
                                )}
                                
                                {/* Add to PVE Storage */}
                                <label className="flex items-center gap-2 text-sm">
                                    <input 
                                        type="checkbox"
                                        checked={diskForm.add_storage}
                                        onChange={e => setDiskForm({...diskForm, add_storage: e.target.checked})}
                                        className="rounded"
                                    />
                                    Add to Proxmox VE storage configuration
                                </label>
                            </div>
                            
                            <div className="p-4 border-t border-proxmox-border flex justify-end gap-2">
                                <button 
                                    onClick={() => setDiskModal({ open: false, type: null })}
                                    disabled={diskCreating}
                                    className="px-4 py-2 bg-proxmox-dark hover:bg-proxmox-hover disabled:opacity-50 rounded-lg text-sm"
                                >
                                    Cancel
                                </button>
                                <button 
                                    onClick={createDisk}
                                    disabled={
                                        diskCreating ||
                                        !diskForm.name || 
                                        (type === 'lvm' && !diskForm.device) ||
                                        (type === 'lvmthin' && !diskForm.vgname) ||
                                        (type === 'zfs' && diskForm.devices.length === 0) ||
                                        (type === 'directory' && !diskForm.device)
                                    }
                                    className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 disabled:opacity-50 disabled:cursor-not-allowed rounded-lg text-sm text-white flex items-center gap-2"
                                >
                                    {diskCreating && <span className="animate-spin">⏳</span>}
                                    {diskCreating ? 'Creating...' : 'Create'}
                                </button>
                            </div>
                        </div>
                    </div>
                );
            };

            return (
                <div className={isCorporate ? "corp-vm-modal-overlay" : "fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop bg-black/80"}>
                    <DiskCreateModal />
                    <div
                        className={isCorporate
                            ? "corp-vm-modal"
                            : "w-full max-w-6xl max-h-[90vh] bg-proxmox-card border border-proxmox-border rounded-2xl shadow-2xl animate-scale-in overflow-hidden flex flex-col"}
                        style={isCorporate ? {maxWidth: '1320px', width: '100%'} : undefined}
                    >
                        {isCorporate ? (
                        <div className="corp-vm-modal-header">
                            <div className="flex items-center gap-3 min-w-0 flex-1">
                                <Icons.Server className="w-5 h-5" style={{color: isXcpng ? '#f97316' : isIncus ? '#a855f7' : '#60b515'}} />
                                <div className="min-w-0">
                                    <div className="corp-vm-modal-title truncate">{node}</div>
                                    <div className="corp-vm-modal-meta" data-node-kind={clusterType || 'proxmox'}>{kindLabel}</div>
                                </div>
                            </div>
                            <div className="corp-vm-modal-actions">
                                <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost" title={t('close') || 'Close'}>
                                    <Icons.X />
                                </button>
                            </div>
                        </div>
                        ) : (
                        <div className="flex items-center justify-between px-6 py-4 border-b border-proxmox-border bg-proxmox-dark">
                            <div className="flex items-center gap-3">
                                <div className="p-2 rounded-lg bg-green-500/10"><Icons.Server /></div>
                                <div><h2 className="font-semibold text-white">{node}</h2><p className="text-xs text-gray-400" data-node-kind={clusterType || 'proxmox'}>{kindLabel}</p></div>
                            </div>
                            <button onClick={onClose} className="p-2 rounded-lg hover:bg-red-500/20 text-gray-400 hover:text-red-400"><Icons.X /></button>
                        </div>
                        )}

                        {isCorporate ? (
                        <div className="corp-vm-modal-tabs">
                            {tabs.map(tab => (
                                <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                                    className={`corp-vm-modal-tab${activeTab === tab.id ? ' active' : ''}`}>
                                    <tab.icon style={{width: 14, height: 14}} />{tab.label}
                                </button>
                            ))}
                        </div>
                        ) : (
                        <div className="flex items-center gap-1 px-6 py-3 border-b border-proxmox-border bg-proxmox-dark/50 overflow-x-auto">
                            {tabs.map(tab => (
                                <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                                    className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-all whitespace-nowrap ${activeTab === tab.id ? 'bg-proxmox-orange text-white' : 'text-gray-400 hover:text-white hover:bg-proxmox-hover'}`}>
                                    <tab.icon />{tab.label}
                                </button>
                            ))}
                        </div>
                        )}

                        <div className={isCorporate ? "corp-vm-modal-body" : "flex-1 overflow-y-auto p-6"}>
                            {loading ? (
                                <div className="flex items-center justify-center h-64"><div className="animate-spin w-8 h-8 border-2 border-proxmox-orange border-t-transparent rounded-full"></div></div>
                            ) : (
                                <>
                                    {activeTab === 'summary' && isIncus && data.summary && (
                                        <IncusMemberSummary s={data.summary} t={t} formatBytes={formatBytes} formatUptime={formatUptime} />
                                    )}
                                    {activeTab === 'summary' && !isIncus && data.summary && (
                                        <div className="space-y-6">
                                            <div className="grid grid-cols-4 gap-4">
                                                {[
                                                    { label: 'Status', value: data.summary.status, color: 'text-green-400' },
                                                    { label: 'Uptime', value: formatUptime(data.summary.uptime), color: 'text-white' },
                                                    { label: 'CPU', value: `${((data.summary.cpu||0)*100).toFixed(1)}%`, color: 'text-proxmox-orange' },
                                                    { label: 'Load', value: (data.summary.loadavg||[]).join(', '), color: 'text-white' },
                                                ].map((item, i) => (
                                                    <div key={i} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                        <div className="text-xs text-gray-500 mb-1">{item.label}</div>
                                                        <div className={`text-lg font-semibold ${item.color}`}>{item.value}</div>
                                                    </div>
                                                ))}
                                            </div>
                                            <div className="grid grid-cols-3 gap-4">
                                                {[
                                                    { label: 'Memory', used: data.summary.memory?.used, total: data.summary.memory?.total, color: 'bg-proxmox-orange', ksm: data.summary.ksm?.shared },
                                                    { label: 'Swap', used: data.summary.swap?.used, total: data.summary.swap?.total, color: 'bg-blue-500' },
                                                    { label: 'Root FS', used: data.summary.rootfs?.used, total: data.summary.rootfs?.total, color: 'bg-green-500' },
                                                ].map((item, i) => (
                                                    <div key={i} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                        <div className="text-sm font-medium text-white mb-3">{item.label}</div>
                                                        <div className="space-y-2">
                                                            <div className="flex justify-between text-sm"><span className="text-gray-400">Used</span><span className="text-white">{formatBytes(item.used)}</span></div>
                                                            <div className="flex justify-between text-sm"><span className="text-gray-400">Total</span><span className="text-white">{formatBytes(item.total)}</span></div>
                                                            <div className="w-full bg-proxmox-hover rounded-full h-2">
                                                                <div className={`${item.color} h-2 rounded-full`} style={{ width: `${((item.used||0)/(item.total||1))*100}%` }}></div>
                                                            </div>
                                                            {/* NS Apr 2026: KSM Sharing inside Memory card — always shown
                                                                on PVE (matches native UI); hidden on XCP-ng where backend
                                                                returns no ksm field */}
                                                            {typeof item.ksm === 'number' && (
                                                                <div className="flex justify-between text-sm pt-1" title="Kernel Same-page Merging: dedup across VM RAM (only active under memory pressure)">
                                                                    <span className="text-gray-400">{t('ksmSharing') || 'KSM Sharing'}</span>
                                                                    <span className={item.ksm > 0 ? 'text-purple-400 font-mono' : 'text-gray-500 font-mono'}>{formatBytes(item.ksm || 0)}</span>
                                                                </div>
                                                            )}
                                                        </div>
                                                    </div>
                                                ))}
                                            </div>
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="text-sm font-medium text-white mb-3">System Info</div>
                                                <div className="grid grid-cols-2 gap-4 text-sm">
                                                    <div><span className="text-gray-400">Kernel:</span><span className="ml-2 text-white font-mono">{data.summary.kversion}</span></div>
                                                    <div><span className="text-gray-400">PVE:</span><span className="ml-2 text-white">{data.summary.pveversion}</span></div>
                                                    <div><span className="text-gray-400">CPU:</span><span className="ml-2 text-white">{data.summary.cpuinfo?.model}</span></div>
                                                    <div><span className="text-gray-400">Cores:</span><span className="ml-2 text-white">{data.summary.cpuinfo?.cores} ({data.summary.cpuinfo?.cpus} CPUs)</span></div>
                                                </div>
                                            </div>
                                        </div>
                                    )}

                                    {/* Performance Tab - NS: Added Jan 2026 */}
                                    {activeTab === 'performance' && (
                                        <div className="space-y-6">
                                            {/* Timeframe Selector */}
                                            <div className="flex items-center justify-between">
                                                <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                                                    <Icons.BarChart /> Performance Metrics
                                                </h3>
                                                <div className="flex items-center gap-2">
                                                    <ChartZoomBar zoom={perfZoom} />
                                                    {['hour', 'day', 'week', 'month', 'year'].map(tf => (
                                                        <button
                                                            key={tf}
                                                            onClick={() => setPerfTimeframe(tf)}
                                                            className={`px-3 py-1.5 rounded-lg text-sm ${perfTimeframe === tf 
                                                                ? 'bg-proxmox-orange text-white' 
                                                                : 'bg-proxmox-dark text-gray-400 hover:text-white'}`}
                                                        >
                                                            {tf.charAt(0).toUpperCase() + tf.slice(1)}
                                                        </button>
                                                    ))}
                                                </div>
                                            </div>
                                            
                                            {data.performance?.metrics ? (
                                                <ChartZoomContext.Provider value={perfZoom}>
                                                <div className="space-y-4">
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <LineChart
                                                            {...perfZoom.series('cpu')}
                                                            label={isIncus ? t('incusGuestCpu') : 'CPU Usage'}
                                                            color="#f97316"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                        <LineChart
                                                            {...perfZoom.series('memory')}
                                                            label="Memory Usage"
                                                            color="#3b82f6"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                        {/* LW Dec 2026 - an Incus member reports no IO wait and no root file system (#542) */}
                                                        {!isIncus && (
                                                        <LineChart
                                                            {...perfZoom.series('iowait')}
                                                            label="IO Wait"
                                                            color="#eab308"
                                                            unit="%"
                                                        />
                                                        )}
                                                        <LineChart
                                                            {...perfZoom.series('loadavg')}
                                                            label="Load Average"
                                                            color="#22c55e"
                                                            unit=""
                                                        />
                                                    </div>
                                                    <LineChart
                                                        datasets={[
                                                            { label: t('netIn'), data: perfNet.metrics.net_in, color: '#06b6d4' },
                                                            { label: t('netOut'), data: perfNet.metrics.net_out, color: '#8b5cf6' }
                                                        ]}
                                                        timestamps={perfNet.timestamps}
                                                        label="Network I/O"
                                                        unit=" KB/s"
                                                    />
                                                    <div className="grid grid-cols-2 gap-4">
                                                        <LineChart
                                                            {...perfZoom.series('swap')}
                                                            label="Swap Usage"
                                                            color="#ec4899"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                        {!isIncus && (
                                                        <LineChart
                                                            {...perfZoom.series('rootfs')}
                                                            label="Root FS Usage"
                                                            color="#a855f7"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                        )}
                                                    </div>

                                                    {data.performance.metrics.pressurecpusome && (
                                                        <LineChart
                                                            datasets={[
                                                                { label: 'Some', data: perfPsi.cpu.metrics.pressurecpusome, color: '#3b82f6' },
                                                                { label: 'Full', data: perfPsi.cpu.metrics.pressurecpufull, color: '#ef4444' }
                                                            ]}
                                                            timestamps={perfPsi.cpu.timestamps}
                                                            label="CPU Pressure Stall"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                    )}
                                                    {data.performance.metrics.pressurememorysome && (
                                                        <LineChart
                                                            datasets={[
                                                                { label: 'Some', data: perfPsi.memory.metrics.pressurememorysome, color: '#22c55e' },
                                                                { label: 'Full', data: perfPsi.memory.metrics.pressurememoryfull, color: '#ef4444' }
                                                            ]}
                                                            timestamps={perfPsi.memory.timestamps}
                                                            label="Memory Pressure Stall"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                    )}
                                                    {data.performance.metrics.pressureiosome && (
                                                        <LineChart
                                                            datasets={[
                                                                { label: 'Some', data: perfPsi.io.metrics.pressureiosome, color: '#eab308' },
                                                                { label: 'Full', data: perfPsi.io.metrics.pressureiofull, color: '#ef4444' }
                                                            ]}
                                                            timestamps={perfPsi.io.timestamps}
                                                            label="IO Pressure Stall"
                                                            unit="%"
                                                            yMin={0}
                                                            yMax={100}
                                                        />
                                                    )}

                                                    {data.performance.timestamps?.length > 0 && (
                                                        <div className="text-xs text-gray-500 text-center mt-2">
                                                            {formatTime(perfZoom.range ? perfZoom.range.from : data.performance.timestamps[0])} - {formatTime(perfZoom.range ? perfZoom.range.to : data.performance.timestamps[data.performance.timestamps.length - 1])}
                                                        </div>
                                                    )}
                                                </div>
                                                </ChartZoomContext.Provider>
                                            ) : (
                                                <div className="text-center text-gray-500 py-12">
                                                    <Icons.BarChart className="mx-auto mb-3 w-12 h-12 opacity-50" />
                                                    <p>No performance data available</p>
                                                    <p className="text-sm mt-1">Try refreshing or selecting a different timeframe</p>
                                                </div>
                                            )}
                                        </div>
                                    )}

                                    {activeTab === 'shell' && haConsolesElsewhere && <HaConsoleOnActive />}

                                    {activeTab === 'shell' && !haConsolesElsewhere && (
                                        <NodeShellPanel node={node} clusterId={clusterId} addToast={addToast} />
                                    )}

                                    {activeTab === 'network' && (
                                        <fieldset {...haLock} className="contents">
                                        <div className="space-y-4">
                                            {/* Action Buttons */}
                                            <div className="flex items-center gap-3 flex-wrap">
                                                <div className="relative">
                                                    <button 
                                                        onClick={() => setData({...data, showCreateMenu: !data.showCreateMenu})}
                                                        className="flex items-center gap-2 px-4 py-2 bg-proxmox-orange rounded-lg text-white text-sm hover:bg-orange-600"
                                                    >
                                                        <Icons.Plus />
                                                        Create
                                                    </button>
                                                    {data.showCreateMenu && (
                                                        <div className="absolute top-full left-0 mt-1 bg-proxmox-card border border-proxmox-border rounded-lg shadow-xl z-10 min-w-[160px]">
                                                            {['bridge', 'bond', 'vlan', 'OVSBridge', 'OVSBond', 'OVSIntPort'].map(ifaceType => (
                                                                <button key={ifaceType} onClick={() => {
                                                                    // NS May 2026 — autostart:1 mirrors the checkbox default; without
                                                                    // it the state stayed undefined and the payload was missing the
                                                                    // field, so PVE silently created the iface with autostart=0.
                                                                    setData({...data, showCreateMenu: false, editIface: { type: ifaceType, iface: '', isNew: true, autostart: 1 }});
                                                                }} className="w-full px-4 py-2 text-left text-sm text-gray-300 hover:bg-proxmox-hover hover:text-white">
                                                                    Linux {ifaceType.charAt(0).toUpperCase() + ifaceType.slice(1)}
                                                                </button>
                                                            ))}
                                                        </div>
                                                    )}
                                                </div>
                                                <button 
                                                    onClick={async () => {
                                                        try {
                                                            const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network`, { method: 'PUT', credentials: 'include', headers: authHeaders });
                                                            if (res.ok) { addToast(t('networkChangesApplied') || 'Network changes applied'); loadTabData('network'); }
                                                            else { const err = await res.json(); addToast(err.error || t('error'), 'error'); }
                                                        } catch (e) { addToast(t('error') || 'Error', 'error'); }
                                                    }}
                                                    className="px-4 py-2 bg-green-600 rounded-lg text-white text-sm hover:bg-green-700"
                                                >
                                                    Apply Configuration
                                                </button>
                                                <button 
                                                    onClick={async () => {
                                                        if (!confirm(t('discardUnappliedChanges'))) return;
                                                        try {
                                                            const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network`, { method: 'DELETE', credentials: 'include', headers: authHeaders });
                                                            if (res.ok) { addToast(t('changesReverted') || 'Changes reverted'); loadTabData('network'); }
                                                            else { const err = await res.json(); addToast(err.error || t('error'), 'error'); }
                                                        } catch (e) { addToast(t('error') || 'Error', 'error'); }
                                                    }}
                                                    className="px-4 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-gray-300 text-sm hover:text-white"
                                                >
                                                    Revert
                                                </button>
                                            </div>

                                            {/* Interface List */}
                                            <div className="space-y-2">
                                                {(data.network||[]).map(iface => (
                                                    <div key={iface.iface} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                        <div className="flex items-center justify-between mb-2">
                                                            <div className="flex items-center gap-3">
                                                                <Icons.Network />
                                                                <span className="font-medium text-white">{iface.iface}</span>
                                                                <span className="text-xs text-gray-500 bg-proxmox-card px-2 py-0.5 rounded">{iface.type}</span>
                                                                {iface.active && <span className="text-xs text-green-400 bg-green-500/10 px-2 py-0.5 rounded">Active</span>}
                                                                {/* LW Dec 2026 (#1222) - the link speed beside the type, where the counters were read; classic Corporate as before */}
                                                                {!isCorporate && data.netstats && <NicSpeed rows={data.netstats} name={iface.iface} />}
                                                            </div>
                                                            <div className="flex items-center gap-2">
                                                                <button 
                                                                    onClick={() => setData({...data, editIface: {...iface, isNew: false}})}
                                                                    className="p-1.5 rounded hover:bg-proxmox-hover text-gray-400 hover:text-white"
                                                                    title="Edit"
                                                                >
                                                                    <Icons.Cog />
                                                                </button>
                                                                <button 
                                                                    onClick={async () => {
                                                                        if (!confirm(`${iface.iface}: ${t('deleteInterfaceConfirm')}`)) return;
                                                                        try {
                                                                            const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network/${iface.iface}`, { method: 'DELETE', credentials: 'include', headers: authHeaders });
                                                                            if (res.ok) { addToast(`${iface.iface} ${t('deleted')}`); loadTabData('network'); }
                                                                            else { const err = await res.json(); addToast(err.error || t('error'), 'error'); }
                                                                        } catch (e) { addToast(t('error') || 'Error', 'error'); }
                                                                    }}
                                                                    className="p-1.5 rounded hover:bg-red-500/20 text-gray-400 hover:text-red-400"
                                                                    title="Delete"
                                                                >
                                                                    <Icons.Trash />
                                                                </button>
                                                            </div>
                                                        </div>
                                                        <div className="grid grid-cols-4 gap-4 text-sm">
                                                            {iface.address && <div><span className="text-gray-500">IP:</span><span className="ml-2 text-white font-mono">{iface.address}/{iface.netmask || iface.cidr?.split('/')[1] || ''}</span></div>}
                                                            {iface.gateway && <div><span className="text-gray-500">Gateway:</span><span className="ml-2 text-white font-mono">{iface.gateway}</span></div>}
                                                            {iface.bridge_ports && <div><span className="text-gray-500">Ports:</span><span className="ml-2 text-white">{iface.bridge_ports}</span></div>}
                                                            {iface.slaves && <div><span className="text-gray-500">Slaves:</span><span className="ml-2 text-white">{iface.slaves}</span></div>}
                                                            {iface['vlan-raw-device'] && <div><span className="text-gray-500">VLAN Device:</span><span className="ml-2 text-white">{iface['vlan-raw-device']}</span></div>}
                                                            {iface['vlan-id'] && <div><span className="text-gray-500">VLAN ID:</span><span className="ml-2 text-white">{iface['vlan-id']}</span></div>}
                                                            {iface.bond_mode && <div><span className="text-gray-500">Bond Mode:</span><span className="ml-2 text-white">{iface.bond_mode}</span></div>}
                                                            {iface.comments && <div className="col-span-4"><span className="text-gray-500">Comment:</span><span className="ml-2 text-gray-400">{iface.comments}</span></div>}
                                                        </div>
                                                    </div>
                                                ))}
                                                {(!data.network || data.network.length === 0) && <div className="text-center py-8 text-gray-500">{t('noNetworkInterfaces') || 'No network interfaces'}</div>}
                                            </div>

                                            {/* MK May 2026 — Per-NIC traffic + error counters via /netstats (SSH /proc/net/dev) */}
                                            {data.netstats && data.netstats.length > 0 && (
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden mt-4">
                                                    <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                        <h3 className="font-medium text-white flex items-center gap-2">
                                                            <Icons.BarChart />
                                                            {t('interfaceStatistics') || 'Interface Statistics'}
                                                        </h3>
                                                        <span className="text-xs text-gray-500">{t('source') || 'via'} /proc/net/dev</span>
                                                    </div>
                                                    <div className="overflow-x-auto">
                                                        <table className="w-full text-sm">
                                                            <thead className="bg-proxmox-dark text-xs text-gray-400">
                                                                <tr>
                                                                    <th className="text-left p-3">Iface</th>
                                                                    <th className="text-right p-3">RX bytes</th>
                                                                    <th className="text-right p-3">RX pkts</th>
                                                                    <th className="text-right p-3">RX errs</th>
                                                                    <th className="text-right p-3">RX drop</th>
                                                                    <th className="text-right p-3">TX bytes</th>
                                                                    <th className="text-right p-3">TX pkts</th>
                                                                    <th className="text-right p-3">TX errs</th>
                                                                    <th className="text-right p-3">TX drop</th>
                                                                    <th className="text-right p-3">Coll</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {(data.netstats || []).filter(s => s.iface !== 'lo').map((s, idx) => {
                                                                    const errOrDrop = (n) => n > 0 ? '#f87171' : '';
                                                                    return (
                                                                        <tr key={s.iface || idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/40">
                                                                            <td className="p-3 font-mono text-white">{s.iface}</td>
                                                                            <td className="p-3 text-right font-mono text-gray-300">{formatBytes(s.rx_bytes)}</td>
                                                                            <td className="p-3 text-right font-mono text-gray-400">{(s.rx_packets || 0).toLocaleString()}</td>
                                                                            <td className="p-3 text-right font-mono" style={{color: errOrDrop(s.rx_errs)}}>{s.rx_errs || 0}</td>
                                                                            <td className="p-3 text-right font-mono" style={{color: errOrDrop(s.rx_drop)}}>{s.rx_drop || 0}</td>
                                                                            <td className="p-3 text-right font-mono text-gray-300">{formatBytes(s.tx_bytes)}</td>
                                                                            <td className="p-3 text-right font-mono text-gray-400">{(s.tx_packets || 0).toLocaleString()}</td>
                                                                            <td className="p-3 text-right font-mono" style={{color: errOrDrop(s.tx_errs)}}>{s.tx_errs || 0}</td>
                                                                            <td className="p-3 text-right font-mono" style={{color: errOrDrop(s.tx_drop)}}>{s.tx_drop || 0}</td>
                                                                            <td className="p-3 text-right font-mono" style={{color: errOrDrop(s.tx_colls)}}>{s.tx_colls || 0}</td>
                                                                        </tr>
                                                                    );
                                                                })}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                    <div className="px-4 py-2 text-xs text-gray-500 border-t border-proxmox-border">
                                                        {t('errOrDropHint') || 'Non-zero RX/TX errs / drops highlighted in red. Counters are cumulative since boot.'}
                                                    </div>
                                                </div>
                                            )}

                                            {/* Edit/Create Interface Modal */}
                                            {data.editIface && (
                                                <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/80">
                                                    <div className="w-full max-w-xl bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                                        <h3 className="text-lg font-semibold text-white mb-4">
                                                            {data.editIface.isNew ? `Create: Linux ${data.editIface.type}` : `Edit: ${data.editIface.iface}`}
                                                        </h3>
                                                        <div className="space-y-4">
                                                            <div className="grid grid-cols-2 gap-4">
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">Name</label>
                                                                    <input type="text" value={data.editIface.iface || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, iface: e.target.value}})}
                                                                        disabled={!data.editIface.isNew}
                                                                        placeholder={data.editIface.type === 'bridge' ? 'vmbr0' : data.editIface.type === 'bond' ? 'bond0' : 'vlan0'}
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm disabled:opacity-50" />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">IPv4/CIDR</label>
                                                                    <input type="text" value={data.editIface.cidr || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, cidr: e.target.value}})}
                                                                        placeholder="192.168.1.1/24"
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">Gateway (IPv4)</label>
                                                                    <input type="text" value={data.editIface.gateway || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, gateway: e.target.value}})}
                                                                        placeholder="192.168.1.1"
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">IPv6/CIDR</label>
                                                                    <input type="text" value={data.editIface.cidr6 || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, cidr6: e.target.value}})}
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">Gateway (IPv6)</label>
                                                                    <input type="text" value={data.editIface.gateway6 || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, gateway6: e.target.value}})}
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">MTU</label>
                                                                    <input type="number" value={data.editIface.mtu || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, mtu: e.target.value}})}
                                                                        placeholder="1500"
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                            </div>

                                                            {/* Bridge specific */}
                                                            {data.editIface.type === 'bridge' && (
                                                                <div className="grid grid-cols-2 gap-4">
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">Bridge Ports</label>
                                                                        <input type="text" value={data.editIface.bridge_ports || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, bridge_ports: e.target.value}})}
                                                                            placeholder="ens18"
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                    </div>
                                                                    <div className="flex items-center gap-4 pt-5">
                                                                        <label className="flex items-center gap-2 text-sm text-gray-300">
                                                                            <input type="checkbox" checked={data.editIface.bridge_vlan_aware || false} 
                                                                                onChange={(e) => setData({...data, editIface: {...data.editIface, bridge_vlan_aware: e.target.checked}})} />
                                                                            VLAN aware
                                                                        </label>
                                                                    </div>
                                                                </div>
                                                            )}

                                                            {/* Bond specific */}
                                                            {data.editIface.type === 'bond' && (
                                                                <div className="grid grid-cols-2 gap-4">
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">Slaves</label>
                                                                        <input type="text" value={data.editIface.slaves || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, slaves: e.target.value}})}
                                                                            placeholder="ens18 ens19"
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                    </div>
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">Mode</label>
                                                                        <select value={data.editIface.bond_mode || 'balance-rr'} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, bond_mode: e.target.value}})}
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm">
                                                                            <option value="balance-rr">balance-rr</option>
                                                                            <option value="active-backup">active-backup</option>
                                                                            <option value="balance-xor">balance-xor</option>
                                                                            <option value="broadcast">broadcast</option>
                                                                            <option value="802.3ad">LACP (802.3ad)</option>
                                                                            <option value="balance-tlb">balance-tlb</option>
                                                                            <option value="balance-alb">balance-alb</option>
                                                                        </select>
                                                                    </div>
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">Hash Policy</label>
                                                                        <select value={data.editIface.bond_xmit_hash_policy || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, bond_xmit_hash_policy: e.target.value}})}
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm">
                                                                            <option value="">Default</option>
                                                                            <option value="layer2">layer2</option>
                                                                            <option value="layer2+3">layer2+3</option>
                                                                            <option value="layer3+4">layer3+4</option>
                                                                        </select>
                                                                    </div>
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">Bond Primary</label>
                                                                        <input type="text" value={data.editIface['bond-primary'] || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, 'bond-primary': e.target.value}})}
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                    </div>
                                                                </div>
                                                            )}

                                                            {/* VLAN specific */}
                                                            {data.editIface.type === 'vlan' && (
                                                                <div className="grid grid-cols-2 gap-4">
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">VLAN raw device</label>
                                                                        <input type="text" value={data.editIface['vlan-raw-device'] || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, 'vlan-raw-device': e.target.value}})}
                                                                            placeholder="vmbr0"
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                    </div>
                                                                    <div>
                                                                        <label className="block text-xs text-gray-400 mb-1">VLAN Tag</label>
                                                                        <input type="number" value={data.editIface['vlan-id'] || ''} 
                                                                            onChange={(e) => setData({...data, editIface: {...data.editIface, 'vlan-id': e.target.value}})}
                                                                            placeholder="100"
                                                                            className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                    </div>
                                                                </div>
                                                            )}

                                                            <div className="grid grid-cols-2 gap-4">
                                                                <div className="flex items-center gap-2">
                                                                    <input type="checkbox" checked={data.editIface.autostart !== 0} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, autostart: e.target.checked ? 1 : 0}})} />
                                                                    <span className="text-sm text-gray-300">Autostart</span>
                                                                </div>
                                                                <div>
                                                                    <label className="block text-xs text-gray-400 mb-1">Comment</label>
                                                                    <input type="text" value={data.editIface.comments || ''} 
                                                                        onChange={(e) => setData({...data, editIface: {...data.editIface, comments: e.target.value}})}
                                                                        className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm" />
                                                                </div>
                                                            </div>
                                                        </div>

                                                        <div className="flex justify-end gap-3 mt-6">
                                                            <button onClick={() => setData({...data, editIface: null})}
                                                                className="px-4 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-gray-300 hover:text-white">
                                                                {t('cancel')}
                                                            </button>
                                                            <button onClick={async () => {
                                                                const iface = data.editIface;
                                                                if (!iface.iface) { addToast(t('nameRequired') || 'Name required', 'error'); return; }
                                                                try {
                                                                    const payload = { ...iface };
                                                                    delete payload.isNew;
                                                                    delete payload.active;
                                                                    delete payload.exists;
                                                                    delete payload.families;
                                                                    delete payload.method;
                                                                    delete payload.method6;
                                                                    delete payload.priority;
                                                                    
                                                                    const url = iface.isNew 
                                                                        ? `${API_URL}/clusters/${clusterId}/nodes/${node}/network`
                                                                        : `${API_URL}/clusters/${clusterId}/nodes/${node}/network/${iface.iface}`;
                                                                    const method = iface.isNew ? 'POST' : 'PUT';
                                                                    
                                                                    const res = await fetch(url, {
                                                                        method,
                                                                        headers: { 'Content-Type': 'application/json' },
                                                                        body: JSON.stringify(payload)
                                                                    });
                                                                    if (res.ok) {
                                                                        addToast(iface.isNew ? (t('interfaceCreated') || 'Interface created') : (t('interfaceUpdated') || 'Interface updated'));
                                                                        setData({...data, editIface: null});
                                                                        loadTabData('network');
                                                                    } else {
                                                                        const err = await res.json();
                                                                        addToast(err.error || t('error'), 'error');
                                                                    }
                                                                } catch (e) { addToast(t('error') || 'Error', 'error'); }
                                                            }} className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600">
                                                                {data.editIface.isNew ? 'Create' : 'Save'}
                                                            </button>
                                                        </div>
                                                    </div>
                                                </div>
                                            )}
                                        </div>
                                        </fieldset>
                                    )}

                                    {activeTab === 'system' && (
                                        <div className="space-y-6">
                                            {/* MK + LW May 2026 — Sensors panel (lm-sensors) */}
                                            {data.sensors && data.sensors.length > 0 && (
                                                <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-3">
                                                        <h4 className="font-medium text-white flex items-center gap-2">
                                                            <Icons.Activity className="w-4 h-4" />
                                                            {t('sensors') || 'Sensors'}
                                                            <span className="text-xs text-gray-500 font-normal">({data.sensors.length})</span>
                                                        </h4>
                                                        <button onClick={() => loadTabData('system')}
                                                            className="p-1.5 hover:bg-proxmox-hover rounded text-gray-400 hover:text-white">
                                                            <Icons.RefreshCw className="w-3.5 h-3.5" />
                                                        </button>
                                                    </div>
                                                    <div className="overflow-x-auto">
                                                        <table className="w-full text-sm">
                                                            <thead className="text-xs text-gray-400">
                                                                <tr>
                                                                    <th className="text-left p-2">Chip</th>
                                                                    <th className="text-left p-2">{t('sensor') || 'Sensor'}</th>
                                                                    <th className="text-right p-2">{t('value') || 'Value'}</th>
                                                                    <th className="text-right p-2">Max</th>
                                                                    <th className="text-right p-2">Crit</th>
                                                                    <th className="text-center p-2">Alarm</th>
                                                                </tr>
                                                            </thead>
                                                            <tbody>
                                                                {data.sensors.map((s, idx) => {
                                                                    const unit = s.kind === 'temp' ? '°C' : s.kind === 'fan' ? 'RPM' : s.kind === 'volt' ? 'V' : '';
                                                                    // colour: red if alarm OR (temp && >= crit), yellow if temp >= max, green otherwise
                                                                    let clr = '';
                                                                    if (s.alarm) clr = '#f54f47';
                                                                    else if (s.kind === 'temp' && s.crit && s.value >= s.crit) clr = '#f54f47';
                                                                    else if (s.kind === 'temp' && s.max && s.value >= s.max) clr = '#efc006';
                                                                    return (
                                                                        <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-darker/40">
                                                                            <td className="p-2 text-gray-500 font-mono text-xs">{s.chip}</td>
                                                                            <td className="p-2 text-white">{s.label}</td>
                                                                            <td className="p-2 text-right font-mono" style={{color: clr || '#e6edf3'}}>
                                                                                {s.value != null ? `${typeof s.value === 'number' ? s.value.toFixed(1) : s.value} ${unit}` : '-'}
                                                                            </td>
                                                                            <td className="p-2 text-right font-mono text-gray-500">{s.max != null ? `${typeof s.max === 'number' ? s.max.toFixed(0) : s.max} ${unit}` : '-'}</td>
                                                                            <td className="p-2 text-right font-mono text-gray-500">{s.crit != null ? `${typeof s.crit === 'number' ? s.crit.toFixed(0) : s.crit} ${unit}` : '-'}</td>
                                                                            <td className="p-2 text-center">{s.alarm ? <span style={{color: '#f54f47'}}>!</span> : <span style={{color: '#60b515'}}>ok</span>}</td>
                                                                        </tr>
                                                                    );
                                                                })}
                                                            </tbody>
                                                        </table>
                                                    </div>
                                                    <div className="px-2 py-2 text-xs text-gray-500 mt-1">
                                                        {t('sensorsHint') || 'Hardware sensors via lm-sensors. Cells in red exceed the critical threshold, yellow exceed max.'}
                                                    </div>
                                                    {/* #601 — temperature over time (hottest sensor, from the 5-min metrics collector) */}
                                                    {data.tempHistory && data.tempHistory.length >= 2 && (() => {
                                                        const vals = data.tempHistory.map(p => p.temp).filter(v => typeof v === 'number');
                                                        if (vals.length < 2) return null;
                                                        const w = 480, h = 60, pad = 4;
                                                        const mx = Math.max(...vals), mn = Math.min(...vals), flat = mx === mn, rng = (mx - mn) || 1;
                                                        const pts = vals.map((v, i) => {
                                                            const x = pad + (i / (vals.length - 1)) * (w - 2 * pad);
                                                            const y = flat ? h / 2 : pad + (1 - (v - mn) / rng) * (h - 2 * pad);
                                                            return `${x},${y}`;
                                                        }).join(' ');
                                                        const cur = vals[vals.length - 1];
                                                        const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
                                                        const clr = cur >= 85 ? '#f54f47' : cur >= 75 ? '#efc006' : '#60b515';
                                                        return (
                                                            <div className="mt-3 pt-3 border-t border-proxmox-border">
                                                                <div className="flex items-center justify-between mb-1">
                                                                    <span className="text-xs font-medium text-gray-300">{t('tempHistoryTitle') || 'Temperature over time (hottest sensor)'}</span>
                                                                    <span className="text-xs text-gray-500">{vals.length} {t('samples') || 'samples'}</span>
                                                                </div>
                                                                <svg width="100%" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className="block" style={{ height: '60px' }}>
                                                                    <polyline fill="none" stroke={clr} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" points={pts} />
                                                                </svg>
                                                                <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400 mt-1">
                                                                    <span>{t('current') || 'Current'}: <span className="font-mono" style={{ color: clr }}>{cur.toFixed(1)} °C</span></span>
                                                                    <span>{t('min') || 'Min'}: <span className="font-mono">{mn.toFixed(1)} °C</span></span>
                                                                    <span>{t('max') || 'Max'}: <span className="font-mono">{mx.toFixed(1)} °C</span></span>
                                                                    <span>{t('avg') || 'Avg'}: <span className="font-mono">{avg.toFixed(1)} °C</span></span>
                                                                </div>
                                                            </div>
                                                        );
                                                    })()}
                                                </div>
                                            )}

                                            {/* MK May 2026 — Cluster Health panel (corosync rings + pvecm quorum + service state) */}
                                            {data.clusterHealth && (
                                                <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-3">
                                                        <h4 className="font-medium text-white flex items-center gap-2">
                                                            <Icons.Shield className="w-4 h-4" />
                                                            {t('clusterHealth') || 'Cluster Health'}
                                                        </h4>
                                                        <button onClick={() => loadTabData('system')}
                                                            className="p-1.5 hover:bg-proxmox-hover rounded text-gray-400 hover:text-white">
                                                            <Icons.RefreshCw className="w-3.5 h-3.5" />
                                                        </button>
                                                    </div>
                                                    {/* MK May 2026 — SSH unavailable: render a single explainer
                                                        instead of five question-mark service cards. Surfaces
                                                        in dev / fresh-install setups where the PegaProx user
                                                        has no SSH key to the PVE nodes yet. */}
                                                    {data.clusterHealth.ssh_unavailable ? (
                                                        <div className="text-sm text-gray-400 italic">
                                                            {t('clusterHealthSshMissing') || 'Cluster Health needs SSH access to the node from PegaProx (corosync-cfgtool, pvecm, systemctl). Configure the cluster\'s Node-Shell SSH credentials and refresh.'}
                                                        </div>
                                                    ) : (<>
                                                    {/* pvecm quorum */}
                                                    {data.clusterHealth.pvecm && (
                                                        <div className="mb-3">
                                                            <div className="text-xs text-gray-400 mb-1">{t('quorum') || 'Quorum'}</div>
                                                            <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm">
                                                                <div><span className="text-gray-500">{t('status') || 'Status'}:</span>
                                                                    <span className="ml-2 font-medium" style={{color: data.clusterHealth.pvecm.quorate === 'Yes' ? '#60b515' : '#f54f47'}}>
                                                                        {data.clusterHealth.pvecm.quorate || '?'}
                                                                    </span>
                                                                </div>
                                                                {data.clusterHealth.pvecm.cluster_name && <div><span className="text-gray-500">{t('clusterName') || 'Name'}:</span><span className="ml-2 text-white font-mono">{data.clusterHealth.pvecm.cluster_name}</span></div>}
                                                                {data.clusterHealth.pvecm.total_votes != null && <div><span className="text-gray-500">{t('votes') || 'Votes'}:</span><span className="ml-2 text-white font-mono">{data.clusterHealth.pvecm.total_votes} / {data.clusterHealth.pvecm.expected_votes ?? '?'}</span></div>}
                                                                {data.clusterHealth.pvecm.config_version != null && <div><span className="text-gray-500">{t('configVersion') || 'Config v'}:</span><span className="ml-2 text-white font-mono">{data.clusterHealth.pvecm.config_version}</span></div>}
                                                            </div>
                                                        </div>
                                                    )}
                                                    {/* corosync rings */}
                                                    {data.clusterHealth.corosync?.rings?.length > 0 && (
                                                        <div className="mb-3">
                                                            <div className="text-xs text-gray-400 mb-1">{t('corosyncRings') || 'Corosync Rings'}</div>
                                                            <table className="w-full text-sm">
                                                                <thead className="text-xs text-gray-500"><tr><th className="text-left p-1">Ring</th><th className="text-left p-1">{t('address') || 'Address'}</th><th className="text-left p-1">{t('status') || 'Status'}</th><th className="text-right p-1">{t('nodes') || 'Nodes'}</th></tr></thead>
                                                                <tbody>
                                                                    {data.clusterHealth.corosync.rings.map((r, idx) => {
                                                                        const ok = (r.status || '').toLowerCase().includes('active') || (r.status || '').toLowerCase().includes('connected');
                                                                        return (
                                                                            <tr key={r.id ?? idx} className="border-t border-proxmox-border">
                                                                                <td className="p-1 font-mono">{r.id ?? '?'}</td>
                                                                                <td className="p-1 font-mono text-gray-300">{r.address || '-'}</td>
                                                                                <td className="p-1" style={{color: ok ? '#60b515' : '#efc006'}}>{r.status || '-'}</td>
                                                                                <td className="p-1 text-right font-mono">{r.nodes ?? '-'}</td>
                                                                            </tr>
                                                                        );
                                                                    })}
                                                                </tbody>
                                                            </table>
                                                        </div>
                                                    )}
                                                    {/* services — only when at least one had a real ActiveState */}
                                                    {data.clusterHealth.services?.some(s => s.active) && (
                                                        <div>
                                                            <div className="text-xs text-gray-400 mb-1">{t('services') || 'Services'}</div>
                                                            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-2">
                                                                {data.clusterHealth.services.filter(s => s.active).map(s => {
                                                                    const ok = s.active === 'active';
                                                                    const bad = s.active === 'failed' || s.result === 'failure';
                                                                    const clr = bad ? '#f54f47' : ok ? '#60b515' : '#efc006';
                                                                    return (
                                                                        <div key={s.name} className="p-2 bg-proxmox-card rounded border border-proxmox-border">
                                                                            <div className="text-xs font-mono text-white">{s.name}</div>
                                                                            <div className="text-xs" style={{color: clr}}>{s.active}{s.sub && s.sub !== 'running' ? ` (${s.sub})` : ''}</div>
                                                                            {s.since && <div className="text-[10px] text-gray-500 truncate" title={s.since}>{t('since') || 'since'} {s.since.split(' ').slice(0,2).join(' ')}</div>}
                                                                        </div>
                                                                    );
                                                                })}
                                                            </div>
                                                        </div>
                                                    )}
                                                    </>)}
                                                </div>
                                            )}
                                            {data.dns === null && <div role="alert" className="text-sm text-red-400">{t('dnsReadFailed').replace('{reason}', data.dnsError || t('connectionError'))} <button onClick={() => loadTabData('system')} className="underline">{t('retry')}</button></div>}
                                            {data.hosts === null && <div role="alert" className="text-sm text-red-400">{t('hostsReadFailed')} <button onClick={() => loadTabData('system')} className="underline">{t('retry')}</button></div>}
                                            <fieldset {...haLock} className="space-y-6 min-w-0">
                                            {/* DNS - nothing to edit or save until a read came back (#1163) */}
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="flex justify-between items-center mb-4">
                                                    <h4 className="font-medium text-white">DNS</h4>
                                                    <button onClick={() => handleSave('dns', data.dns, t('dnsSaved') || 'DNS saved')} disabled={data.dns == null} className="px-3 py-1 bg-proxmox-orange rounded text-white text-sm hover:bg-orange-600 disabled:opacity-50">{t('save')}</button>
                                                </div>
                                                <div className="grid grid-cols-3 gap-4">
                                                    <div>
                                                        <label className="block text-xs text-gray-400 mb-1">{t('searchDomain') || 'Search Domain'}</label>
                                                        <input type="text" value={data.dns?.search||''} disabled={data.dns == null} onChange={(e) => setData({...data, dns: {...data.dns, search: e.target.value}})}
                                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm" />
                                                    </div>
                                                    <div>
                                                        <label className="block text-xs text-gray-400 mb-1">{t('dnsServer') || 'DNS Server'} 1</label>
                                                        <input type="text" value={data.dns?.dns1||''} disabled={data.dns == null} onChange={(e) => setData({...data, dns: {...data.dns, dns1: e.target.value}})}
                                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm" />
                                                    </div>
                                                    <div>
                                                        <label className="block text-xs text-gray-400 mb-1">{t('dnsServer') || 'DNS Server'} 2</label>
                                                        <input type="text" value={data.dns?.dns2||''} disabled={data.dns == null} onChange={(e) => setData({...data, dns: {...data.dns, dns2: e.target.value}})}
                                                            className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm" />
                                                    </div>
                                                </div>
                                            </div>

                                            {/* Time */}
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <h4 className="font-medium text-white mb-3">{t('time') || 'Time'}</h4>
                                                <div className="grid grid-cols-2 gap-4 text-sm">
                                                    <div>
                                                        <span className="text-gray-400">{t('timezone') || 'Timezone'}:</span>
                                                        <select
                                                            value={data.time?.timezone || 'UTC'}
                                                            onChange={async (e) => {
                                                                const tz = e.target.value;
                                                                handleSave('time', { timezone: tz }, (t('timezoneSaved') || 'Timezone updated'));
                                                            }}
                                                            className="ml-2 px-2 py-1 bg-proxmox-card border border-proxmox-border rounded text-white text-sm"
                                                        >
                                                            {TIMEZONES.map(tz => <option key={tz} value={tz}>{tz}</option>)}
                                                        </select>
                                                    </div>
                                                    <div><span className="text-gray-400">{t('localTime') || 'Local Time'}:</span><span className="ml-2 text-white font-mono">{data.time?.localtime ? new Date(data.time.localtime * 1000).toLocaleString(undefined, { timeZone: 'UTC' }) : 'N/A'}</span></div>
                                                </div>
                                            </div>

                                            {/* Hosts */}
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="flex justify-between items-center mb-4">
                                                    <h4 className="font-medium text-white">/etc/hosts</h4>
                                                    <button onClick={() => handleSave('hosts', { data: data.hosts }, t('hostsSaved') || 'Hosts saved')} disabled={data.hosts == null} className="px-3 py-1 bg-proxmox-orange rounded text-white text-sm hover:bg-orange-600 disabled:opacity-50">{t('save')}</button>
                                                </div>
                                                <textarea value={data.hosts||''} disabled={data.hosts == null} onChange={(e) => setData({...data, hosts: e.target.value})} rows={5}
                                                    className="w-full px-3 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-white text-sm font-mono resize-none" />
                                            </div>

                                            {/* Certificates */}
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="flex justify-between items-center mb-4">
                                                    <h4 className="font-medium text-white">{t('sslCertificates') || 'SSL Certificates'}</h4>
                                                    <button 
                                                        onClick={() => setData({...data, showCertUpload: !data.showCertUpload})}
                                                        className="px-3 py-1 bg-proxmox-card border border-proxmox-border rounded text-gray-300 text-sm hover:text-white hover:border-proxmox-orange"
                                                    >
                                                        {data.showCertUpload ? t('cancel') : (t('uploadCustomCert') || 'Upload Custom Certificate')}
                                                    </button>
                                                </div>
                                                
                                                {/* Current Certificates */}
                                                <div className="space-y-2 mb-4">
                                                    {(data.certificates||[]).length > 0 ? (data.certificates||[]).map((c, i) => (
                                                        <div key={i} className="flex justify-between items-center py-3 px-4 bg-proxmox-card rounded-lg">
                                                            <div>
                                                                <div className="text-white font-medium">{c.filename || 'Certificate'}</div>
                                                                <div className="text-xs text-gray-500">{c.subject || 'N/A'}</div>
                                                                <div className="text-xs text-gray-500">{t('issuer') || 'Issuer'}: {c.issuer || 'N/A'}</div>
                                                            </div>
                                                            <div className="text-right">
                                                                <div className={`text-sm ${c.notafter && c.notafter * 1000 > Date.now() ? 'text-green-400' : 'text-red-400'}`}>
                                                                    {c.notafter ? new Date(c.notafter * 1000).toLocaleDateString() : 'N/A'}
                                                                </div>
                                                                <div className="text-xs text-gray-500">
                                                                    {c.notafter ? (c.notafter * 1000 > Date.now() ? (t('valid') || 'Valid') : (t('expired') || 'Expired')) : ''}
                                                                </div>
                                                            </div>
                                                        </div>
                                                    )) : <div className="text-gray-500 text-sm">{t('noCertificates') || 'No certificates found'}</div>}
                                                </div>

                                                {/* Certificate Upload Form */}
                                                {data.showCertUpload && (
                                                    <div className="mt-4 p-4 bg-proxmox-card rounded-lg border border-proxmox-border space-y-4">
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-2">{t('certificate') || 'Certificate'} (PEM {t('format') || 'Format'})</label>
                                                            <textarea 
                                                                value={data.newCert || ''} 
                                                                onChange={(e) => setData({...data, newCert: e.target.value})}
                                                                placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                                                                rows={6}
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm font-mono resize-none"
                                                            />
                                                            <p className="text-xs text-gray-500 mt-1">{t('certChainHint') || 'Can contain multiple certificates (chain)'}</p>
                                                        </div>
                                                        <div>
                                                            <label className="block text-xs text-gray-400 mb-2">{t('privateKey') || 'Private Key'} (PEM {t('format') || 'Format'})</label>
                                                            <textarea 
                                                                value={data.newKey || ''} 
                                                                onChange={(e) => setData({...data, newKey: e.target.value})}
                                                                placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
                                                                rows={6}
                                                                className="w-full px-3 py-2 bg-proxmox-dark border border-proxmox-border rounded-lg text-white text-sm font-mono resize-none"
                                                            />
                                                        </div>
                                                        <div className="flex items-center gap-4">
                                                            <label className="flex items-center gap-2 text-sm text-gray-300">
                                                                <input type="checkbox" checked={data.certRestart !== false} onChange={(e) => setData({...data, certRestart: e.target.checked})} className="rounded" />
                                                                {t('restartPveproxyAfterUpload') || 'Restart pveproxy after upload'}
                                                            </label>
                                                        </div>
                                                        <div className="flex gap-3">
                                                            <button
                                                                onClick={async () => {
                                                                    if (!data.newCert || !data.newKey) {
                                                                        addToast(t('certAndKeyRequired') || 'Certificate and key required', 'error');
                                                                        return;
                                                                    }
                                                                    try {
                                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/certificates/custom`, {
                                                                            method: 'POST',
                                                                            credentials: 'include',
                                                                            headers: { 'Content-Type': 'application/json' },
                                                                            body: JSON.stringify({
                                                                                certificates: data.newCert,
                                                                                key: data.newKey,
                                                                                restart: data.certRestart !== false,
                                                                                force: true
                                                                            })
                                                                        });
                                                                        if (res.ok) {
                                                                            addToast(t('certUploaded') || 'Certificate uploaded!');
                                                                            setData({...data, newCert: '', newKey: '', showCertUpload: false});
                                                                            loadTabData('system');
                                                                        } else {
                                                                            const err = await res.json();
                                                                            addToast(err.error || t('uploadFailed') || 'Upload failed', 'error');
                                                                        }
                                                                    } catch (e) {
                                                                        addToast(t('connectionError'), 'error');
                                                                    }
                                                                }}
                                                                className="flex items-center gap-2 px-4 py-2 bg-proxmox-orange rounded-lg text-white text-sm hover:bg-orange-600"
                                                            >
                                                                <Icons.Shield />
                                                                {t('uploadCertificate') || 'Upload Certificate'}
                                                            </button>
                                                            <button
                                                                onClick={async () => {
                                                                    if (!confirm(t('deleteCertConfirm') || 'Delete custom certificate and revert to self-signed?')) return;
                                                                    try {
                                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/certificates/custom?restart=true`, {
                                                                            method: 'DELETE',
                                                                            credentials: 'include',
                                                                        });
                                                                        if (res.ok) {
                                                                            addToast(t('certDeleted') || 'Certificate deleted');
                                                                            loadTabData('system');
                                                                        } else {
                                                                            const err = await res.json();
                                                                            addToast(err.error || t('deleteFailed'), 'error');
                                                                        }
                                                                    } catch (e) {
                                                                        addToast(t('connectionError'), 'error');
                                                                    }
                                                                }}
                                                                className="px-4 py-2 bg-red-500/20 border border-red-500/50 rounded-lg text-red-400 text-sm hover:bg-red-500/30"
                                                            >
                                                                {t('deleteCustomCert') || 'Delete Custom Cert'}
                                                            </button>
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                            </fieldset>

                                            {/* Syslog */}
                                            <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="flex justify-between items-center mb-3">
                                                    <h4 className="font-medium text-white">{t('syslogLatest') || 'Syslog (latest entries)'}</h4>
                                                    <button 
                                                        onClick={() => loadTabData('system')}
                                                        className="p-1.5 rounded hover:bg-proxmox-hover text-gray-400 hover:text-white"
                                                        title={t('refresh') || 'Refresh'}
                                                    >
                                                        <Icons.RefreshCw />
                                                    </button>
                                                </div>
                                                <div className="max-h-64 overflow-y-auto bg-black/50 rounded p-3">
                                                    {(data.syslog||[]).length > 0 ? (
                                                        <pre className="text-xs text-gray-300 font-mono whitespace-pre-wrap leading-relaxed">{(data.syslog||[]).join('\n')}</pre>
                                                    ) : (
                                                        <div className="text-gray-500 text-sm">{t('noLogEntries') || 'No log entries'}</div>
                                                    )}
                                                </div>
                                            </div>
                                        </div>
                                    )}

                                    {activeTab === 'hardware' && (
                                        <fieldset {...haLock} className="contents">
                                        <HardwareMonitoringPanel clusterId={clusterId} node={node} t={t} addToast={addToast} getAuthHeaders={getAuthHeaders} />
                                        </fieldset>
                                    )}

                                    {activeTab === 'disks' && (
                                        <div className="space-y-6">
                                            {/* Physical Disks with Actions */}
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                    <h3 className="font-medium text-white flex items-center gap-2">
                                                        <Icons.HardDrive />
                                                        Physical Disks
                                                    </h3>
                                                    <button 
                                                        onClick={() => loadTabData('disks')}
                                                        className="p-2 hover:bg-proxmox-hover rounded-lg text-gray-400 hover:text-white"
                                                    >
                                                        <Icons.RefreshCw />
                                                    </button>
                                                </div>
                                                <div className="overflow-x-auto">
                                                    <table className="w-full">
                                                        <thead className="bg-proxmox-dark">
                                                            <tr>
                                                                <th className="text-left p-3 text-sm text-gray-400">Device</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Model</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Size</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Type</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Usage</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Health</th>
                                                                <th className="text-left p-3 text-sm text-gray-400">Actions</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody>
                                                            {(data.disks||[]).length > 0 ? (data.disks||[]).map((d, idx) => (
                                                                <tr key={d.devpath || idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                    <td className="p-3">
                                                                        <span className="font-mono text-white">{d.devpath || 'Unknown'}</span>
                                                                        {d.serial && <div className="text-xs text-gray-500 font-mono">{d.serial}</div>}
                                                                    </td>
                                                                    <td className="p-3 text-gray-400 text-sm max-w-48 truncate">{d.model || 'Unknown'}</td>
                                                                    <td className="p-3 text-proxmox-orange font-medium">{formatBytes(d.size)}</td>
                                                                    <td className="p-3">
                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                            d.type === 'ssd' ? 'bg-blue-500/20 text-blue-400' :
                                                                            d.type === 'nvme' ? 'bg-purple-500/20 text-purple-400' :
                                                                            'bg-gray-500/20 text-gray-400'
                                                                        }`}>
                                                                            {(d.type || 'hdd').toUpperCase()}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3">
                                                                        {d.used === 'unused' || !d.used ? (
                                                                            <span className="text-green-400 text-sm">✓ Unused</span>
                                                                        ) : (
                                                                            <span className="text-yellow-400 text-sm">{d.used}</span>
                                                                        )}
                                                                    </td>
                                                                    <td className="p-3">
                                                                        <span className={`px-2 py-0.5 rounded text-xs ${
                                                                            d.health === 'PASSED' ? 'bg-green-500/20 text-green-400' :
                                                                            d.health === 'FAILED' ? 'bg-red-500/20 text-red-400' :
                                                                            'bg-gray-500/20 text-gray-400'
                                                                        }`}>
                                                                            {d.health || 'N/A'}
                                                                        </span>
                                                                    </td>
                                                                    <td className="p-3">
                                                                        <div className="flex gap-1">
                                                                            <button
                                                                                onClick={async () => {
                                                                                    // LW: open modal in loading state, fetch, then populate
                                                                                    setSmartModal({ disk: d, loading: true, data: null, error: null });
                                                                                    try {
                                                                                        const diskPath = (d.devpath || '').replace('/dev/', '');
                                                                                        const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/disks/${encodeURIComponent(diskPath)}/smart`, { credentials: 'include', headers: authHeaders });
                                                                                        if (res.ok) {
                                                                                            const smart = await res.json();
                                                                                            setSmartModal({ disk: d, loading: false, data: smart, error: null });
                                                                                        } else {
                                                                                            const err = await res.json().catch(() => ({}));
                                                                                            setSmartModal({ disk: d, loading: false, data: null, error: err.error || `HTTP ${res.status}` });
                                                                                        }
                                                                                    } catch (e) {
                                                                                        setSmartModal({ disk: d, loading: false, data: null, error: e.message || String(e) });
                                                                                    }
                                                                                }}
                                                                                className="p-1.5 hover:bg-blue-500/20 rounded text-gray-400 hover:text-blue-400"
                                                                                title="SMART Data"
                                                                            >
                                                                                <Icons.Activity />
                                                                            </button>
                                                                            {(d.used === 'unused' || !d.used) && (
                                                                                <fieldset {...haLock} className="contents">
                                                                                    <button 
                                                                                        onClick={async () => {
                                                                                            if (!confirm(`Initialize ${d.devpath} with GPT partition table?\n\nThis will ERASE all data on the disk!`)) return;
                                                                                            try {
                                                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/disks/initgpt`, {
                                                                                                    method: 'POST',
                                                                                                    credentials: 'include',
                                                                                                    headers: { 'Content-Type': 'application/json' },
                                                                                                    body: JSON.stringify({ disk: d.devpath })
                                                                                                });
                                                                                                if (res.ok) {
                                                                                                    addToast('GPT partition table initialized', 'success');
                                                                                                    loadTabData('disks');
                                                                                                } else {
                                                                                                    const err = await res.json();
                                                                                                    addToast(err.error || 'Failed to initialize', 'error');
                                                                                                }
                                                                                            } catch(e) { addToast('Error initializing disk', 'error'); }
                                                                                        }}
                                                                                        className="p-1.5 hover:bg-green-500/20 rounded text-gray-400 hover:text-green-400"
                                                                                        title="Initialize GPT"
                                                                                    >
                                                                                        <Icons.Plus />
                                                                                    </button>
                                                                                    <button 
                                                                                        onClick={async () => {
                                                                                            if (!confirm(`⚠️ DANGER: Wipe disk ${d.devpath}?\n\nThis will DESTROY ALL DATA on the disk!`)) return;
                                                                                            if (!confirm(`Are you ABSOLUTELY SURE?\n\nThis action cannot be undone!`)) return;
                                                                                            try {
                                                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/disks/wipe`, {
                                                                                                    method: 'POST',
                                                                                                    credentials: 'include',
                                                                                                    headers: { 'Content-Type': 'application/json' },
                                                                                                    body: JSON.stringify({ disk: d.devpath, confirm_name: d.devpath })
                                                                                                });
                                                                                                if(res.ok) {
                                                                                                    // PVE answers with the task it started, the wipe is not done yet
                                                                                                    const r = await res.json().catch(() => ({}));
                                                                                                    addToast(r.task ? t('diskWipeStarted') : t('diskWiped'), 'success');
                                                                                                    loadTabData('disks');
                                                                                                } else {
                                                                                                    const err = await res.json();
                                                                                                    addToast(err.error || 'Failed to wipe', 'error');
                                                                                                }
                                                                                            } catch(e) { addToast('Error wiping disk', 'error'); }
                                                                                        }}
                                                                                        className="p-1.5 hover:bg-red-500/20 rounded text-gray-400 hover:text-red-400"
                                                                                        title="Wipe Disk"
                                                                                    >
                                                                                        <Icons.Trash />
                                                                                    </button>
                                                                                </fieldset>
                                                                            )}
                                                                        </div>
                                                                    </td>
                                                                </tr>
                                                            )) : (
                                                                <tr><td colSpan="7" className="p-8 text-center text-gray-500">No physical disks found</td></tr>
                                                            )}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            </div>

                                            <fieldset {...haLock} className="space-y-6 min-w-0">
                                            {isXcpng ? (
                                                /* XCP-ng: Storage Repositories - NS Mar 2026 */
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                    <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                        <h3 className="font-medium text-white flex items-center gap-2">
                                                            <Icons.Database />
                                                            {t('storageRepos') || 'Storage Repositories'}
                                                        </h3>
                                                        <button
                                                            onClick={() => openDiskModal('sr')}
                                                            className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                                        >
                                                            <Icons.Plus className="inline mr-1" /> {t('createSr') || 'Create SR'}
                                                        </button>
                                                    </div>
                                                    <div className="p-4">
                                                        <p className="text-xs text-gray-500 mb-3">{t('srHint') || 'Storage Repositories are managed via XAPI. Use the button above to create NFS, iSCSI, or local storage.'}</p>
                                                    </div>
                                                </div>
                                            ) : (
                                                <>
                                            {/* LVM Volume Groups */}
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                    <h3 className="font-medium text-white flex items-center gap-2">
                                                        <Icons.Database />
                                                        LVM Volume Groups
                                                    </h3>
                                                    <button
                                                        onClick={() => openDiskModal('lvm')}
                                                        className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                                    >
                                                        <Icons.Plus className="inline mr-1" /> Create LVM
                                                    </button>
                                                </div>
                                                <div className="p-4">
                                                    {(data.lvm||[]).length > 0 ? (
                                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                                            {data.lvm.map((v, idx) => (
                                                                <div key={v.vg || idx} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                                    <div className="flex justify-between items-center mb-2">
                                                                        <span className="font-medium text-white">{v.vg || 'Unknown'}</span>
                                                                        <span className="text-proxmox-orange font-medium">{formatBytes(v.size)}</span>
                                                                    </div>
                                                                    {v.free && v.size && (
                                                                        <>
                                                                            <div className="h-2 bg-proxmox-darker rounded-full overflow-hidden">
                                                                                <div
                                                                                    className="h-full bg-proxmox-orange rounded-full"
                                                                                    style={{ width: `${Math.round((1 - v.free/v.size) * 100)}%` }}
                                                                                />
                                                                            </div>
                                                                            <div className="text-xs text-gray-500 mt-1">
                                                                                {formatBytes(v.free)} free
                                                                            </div>
                                                                        </>
                                                                    )}
                                                                </div>
                                                            ))}
                                                        </div>
                                                    ) : <div className="text-gray-500 text-sm text-center py-4">No LVM Volume Groups</div>}
                                                </div>
                                            </div>

                                            {/* LVM-Thin Pools */}
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                    <h3 className="font-medium text-white flex items-center gap-2">
                                                        <Icons.Database />
                                                        LVM-Thin Pools
                                                    </h3>
                                                    <button
                                                        onClick={() => openDiskModal('lvmthin')}
                                                        className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                                    >
                                                        <Icons.Plus className="inline mr-1" /> Create LVM-Thin
                                                    </button>
                                                </div>
                                                <div className="p-4">
                                                    {(data.lvmthin||[]).length > 0 ? (
                                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                                            {data.lvmthin.map((p, idx) => (
                                                                <div key={p.lv || idx} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                                    <div className="flex justify-between items-center mb-2">
                                                                        <span className="font-medium text-white">{p.lv || 'Unknown'}</span>
                                                                        <span className="text-proxmox-orange font-medium">{formatBytes(p.lv_size)}</span>
                                                                    </div>
                                                                    <div className="text-xs text-gray-500 mb-2">VG: {p.vg || '?'}</div>
                                                                    <div className="h-2 bg-proxmox-darker rounded-full overflow-hidden">
                                                                        <div
                                                                            className={`h-full rounded-full ${(p.usage||0) > 80 ? 'bg-red-500' : (p.usage||0) > 60 ? 'bg-yellow-500' : 'bg-green-500'}`}
                                                                            style={{ width: `${p.usage || 0}%` }}
                                                                        />
                                                                    </div>
                                                                    <div className="text-xs text-gray-500 mt-1">{p.usage || 0}% used</div>
                                                                </div>
                                                            ))}
                                                        </div>
                                                    ) : <div className="text-gray-500 text-sm text-center py-4">No LVM-Thin Pools</div>}
                                                </div>
                                            </div>
                                                </>
                                            )}
                                            </fieldset>

                                            {/* ZFS Pools - LW Oct 2026: outside the lock, the pool view only reads */}
                                            {!isXcpng && (
                                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                <div className="p-4 border-b border-proxmox-border flex items-center justify-between">
                                                    <h3 className="font-medium text-white flex items-center gap-2">
                                                        <Icons.Database />
                                                        ZFS Pools
                                                    </h3>
                                                    <fieldset {...haLock} className="contents">
                                                    <div className="flex gap-2">
                                                        <button
                                                            onClick={() => openDiskModal('directory')}
                                                            className="px-3 py-1.5 bg-proxmox-dark hover:bg-proxmox-hover border border-proxmox-border rounded-lg text-sm"
                                                        >
                                                            <Icons.Folder className="inline mr-1" /> Directory
                                                        </button>
                                                        <button
                                                            onClick={() => openDiskModal('zfs')}
                                                            className="px-3 py-1.5 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-sm"
                                                        >
                                                            <Icons.Plus className="inline mr-1" /> Create ZFS
                                                        </button>
                                                    </div>
                                                    </fieldset>
                                                </div>
                                                <div className="p-4">
                                                    {(data.zfs||[]).length > 0 ? (
                                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                                            {data.zfs.map((z, idx) => (
                                                                <div key={z.name || idx} className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                                    <div className="flex justify-between items-center mb-2">
                                                                        <div className="flex items-center gap-2">
                                                                            <span className="font-medium text-white">{z.name || 'Unknown'}</span>
                                                                            <span className={`text-xs px-2 py-0.5 rounded ${
                                                                                z.health === 'ONLINE' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                                                                            }`}>
                                                                                {z.health || 'N/A'}
                                                                            </span>
                                                                        </div>
                                                                        <span className="text-proxmox-orange font-medium">{formatBytes(z.size)}</span>
                                                                    </div>
                                                                    {z.alloc && z.size && (
                                                                        <>
                                                                            <div className="h-2 bg-proxmox-darker rounded-full overflow-hidden">
                                                                                <div
                                                                                    className="h-full bg-blue-500 rounded-full"
                                                                                    style={{ width: `${Math.round((z.alloc/z.size) * 100)}%` }}
                                                                                />
                                                                            </div>
                                                                            <div className="text-xs text-gray-500 mt-1">
                                                                                {formatBytes(z.free || (z.size - z.alloc))} free
                                                                            </div>
                                                                        </>
                                                                    )}
                                                                    {z.name && (
                                                                        <button
                                                                            onClick={() => setZfsPool(z.name)}
                                                                            data-zfs-open={z.name}
                                                                            title={t('zfsPoolDetails')}
                                                                            className="mt-3 px-2 py-1 text-xs bg-proxmox-darker hover:bg-proxmox-hover border border-proxmox-border rounded-lg flex items-center gap-1 text-gray-300"
                                                                        >
                                                                            <Icons.HardDrive className="w-3.5 h-3.5" /> {t('zfsPoolDetails')}
                                                                        </button>
                                                                    )}
                                                                </div>
                                                            ))}
                                                        </div>
                                                    ) : <div className="text-gray-500 text-sm text-center py-4">No ZFS Pools</div>}
                                                </div>
                                            </div>
                                            )}
                                        </div>
                                    )}

                                    {/* APT Repos tab */}
                                    {activeTab === 'repos' && (
                                        <fieldset {...haLock} className="contents">
                                        <div className="space-y-4">
                                            <div className="flex items-center justify-between">
                                                <h3 className="text-lg font-medium text-white flex items-center gap-2">
                                                    <Icons.Package className="w-5 h-5 text-proxmox-orange" />
                                                    APT {t('repositories') || 'Repositories'}
                                                </h3>
                                                <button
                                                    onClick={async () => {
                                                        try {
                                                            const r = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/repos/refresh`, {
                                                                method: 'POST',
                                                                credentials: 'include',
                                                                headers: authHeaders
                                                            });
                                                            if (r.ok) {
                                                                addToast(t('packageListRefreshStarted') || 'Package list refresh started', 'success');
                                                            } else {
                                                                addToast(t('error') || 'Error', 'error');
                                                            }
                                                        } catch (e) {
                                                            addToast(t('error') || 'Error', 'error');
                                                        }
                                                    }}
                                                    className="px-3 py-1.5 bg-proxmox-orange/20 hover:bg-proxmox-orange/30 text-proxmox-orange rounded-lg text-sm flex items-center gap-2"
                                                >
                                                    <Icons.RefreshCw className="w-4 h-4" />
                                                    apt update
                                                </button>
                                            </div>

                                            {/* Info Box */}
                                            <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg text-sm">
                                                <p className="text-gray-300">
                                                    {t('repoInfo') || 'Manage APT repositories for this node. Enable/disable repositories to control which packages are available.'}
                                                </p>
                                            </div>

                                            {/* Proxmox Source Format Notice */}
                                            <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg text-sm">
                                                <p className="text-yellow-400 flex items-center gap-2">
                                                    <Icons.AlertTriangle className="w-4 h-4 flex-shrink-0" />
                                                    {t('repoProxmoxNotice') || "Note: Due to Proxmox's switch to a new source format, the display may currently be inaccurate. We're working on it."}
                                                </p>
                                            </div>

                                            {/* Repository List */}
                                            {loading ? (
                                                <div className="text-center py-8 text-gray-500">
                                                    <Icons.RotateCw className="w-6 h-6 animate-spin mx-auto mb-2" />
                                                    {t('loading')}...
                                                </div>
                                            ) : (data.repos || []).length > 0 ? (
                                                <div className="space-y-3">
                                                    {(data.repos || []).map(repo => (
                                                        <div 
                                                            key={repo.id}
                                                            className={`p-4 rounded-lg border transition-all ${
                                                                repo.enabled 
                                                                    ? 'bg-green-500/5 border-green-500/30' 
                                                                    : 'bg-proxmox-dark border-proxmox-border'
                                                            }`}
                                                        >
                                                            <div className="flex items-center justify-between">
                                                                <div className="flex items-center gap-3">
                                                                    <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${
                                                                        repo.enabled ? 'bg-green-500/20' : 'bg-gray-500/20'
                                                                    }`}>
                                                                        {repo.requires_subscription ? (
                                                                            <Icons.Shield className={repo.enabled ? 'text-green-400' : 'text-gray-500'} />
                                                                        ) : (
                                                                            <Icons.Package className={repo.enabled ? 'text-green-400' : 'text-gray-500'} />
                                                                        )}
                                                                    </div>
                                                                    <div>
                                                                        <div className="flex items-center gap-2">
                                                                            <h4 className="font-medium text-white">{repo.name}</h4>
                                                                            {repo.is_other && (
                                                                                <span className="text-xs px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400">
                                                                                    {t('detected') || 'Detected'}
                                                                                </span>
                                                                            )}
                                                                        </div>
                                                                        <p className="text-xs text-gray-500">{repo.description}</p>
                                                                        {repo.requires_subscription && (
                                                                            <span className="inline-block mt-1 text-xs px-2 py-0.5 rounded bg-yellow-500/20 text-yellow-400">
                                                                                {t('requiresSubscription') || 'Requires Subscription'}
                                                                            </span>
                                                                        )}
                                                                        {repo.uri && (
                                                                            <p className="text-xs text-gray-600 mt-1 font-mono truncate max-w-xs">{repo.uri}</p>
                                                                        )}
                                                                    </div>
                                                                </div>
                                                                <div className="flex items-center gap-3">
                                                                    <span className={`text-xs px-2 py-1 rounded ${
                                                                        repo.enabled 
                                                                            ? 'bg-green-500/20 text-green-400' 
                                                                            : 'bg-gray-500/20 text-gray-400'
                                                                    }`}>
                                                                        {repo.enabled ? (t('enabled') || 'Enabled') : (t('disabled') || 'Disabled')}
                                                                    </span>
                                                                    {repo.exists && (
                                                                        <button
                                                                            onClick={async () => {
                                                                                try {
                                                                                    // For "other" repos, include file and index
                                                                                    const bodyData = { enabled: !repo.enabled };
                                                                                    if (repo.is_other) {
                                                                                        bodyData.file = repo.file;
                                                                                        bodyData.index = repo.index;
                                                                                        bodyData.name = repo.name;
                                                                                    }
                                                                                    const r = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/repos/${repo.id}`, {
                                                                                        method: 'PUT',
                                                                                        credentials: 'include',
                                                                                        headers: { 'Content-Type': 'application/json', ...authHeaders },
                                                                                        body: JSON.stringify(bodyData)
                                                                                    });
                                                                                    if (r.ok) {
                                                                                        addToast(`${repo.name} ${!repo.enabled ? 'enabled' : 'disabled'}`, 'success');
                                                                                        loadTabData('repos');
                                                                                    } else {
                                                                                        const err = await r.json();
                                                                                        addToast(err.error || t('error'), 'error');
                                                                                    }
                                                                                } catch (e) {
                                                                                    addToast(t('error') || 'Error', 'error');
                                                                                }
                                                                            }}
                                                                            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
                                                                                repo.enabled
                                                                                    ? 'bg-red-500/20 hover:bg-red-500/30 text-red-400'
                                                                                    : 'bg-green-500/20 hover:bg-green-500/30 text-green-400'
                                                                            }`}
                                                                        >
                                                                            {repo.enabled ? (t('disable') || 'Disable') : (t('enable') || 'Enable')}
                                                                        </button>
                                                                    )}
                                                                    {!repo.exists && (
                                                                        <span className="text-xs text-gray-500">{t('notConfigured') || 'Not configured'}</span>
                                                                    )}
                                                                </div>
                                                            </div>
                                                            {repo.file && (
                                                                <div className="mt-2 text-xs text-gray-500 font-mono">
                                                                    {repo.file}
                                                                </div>
                                                            )}
                                                        </div>
                                                    ))}
                                                </div>
                                            ) : (
                                                <div className="text-center py-8 text-gray-500">
                                                    {t('noReposFound') || 'No repositories found'}
                                                </div>
                                            )}

                                            {/* Warning */}
                                            <div className="p-3 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                                <div className="flex items-start gap-2">
                                                    <Icons.AlertTriangle className="w-5 h-5 text-yellow-500 flex-shrink-0 mt-0.5" />
                                                    <div className="text-sm text-yellow-200">
                                                        <strong>{t('warning') || 'Warning'}:</strong> {t('repoWarning') || 'Mixing enterprise and no-subscription repositories is not recommended. After changing repositories, run "apt update" to refresh the package list.'}
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                        </fieldset>
                                    )}

                                    {activeTab === 'tasks' && (
                                        <div className="space-y-2">
                                            {(data.tasks||[]).length > 0 ? (data.tasks||[]).map((t, idx) => (
                                                <div key={t.upid || idx} className="p-3 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                    <div className="flex justify-between items-center">
                                                        <div>
                                                            <span className="text-white">{t.type || 'Unknown'}</span>
                                                            <span className={`ml-2 text-xs px-2 py-0.5 rounded ${t.status==='OK'?'text-green-400 bg-green-500/10':t.status?'text-red-400 bg-red-500/10':'text-yellow-400 bg-yellow-500/10'}`}>
                                                                {t.status || 'running'}
                                                            </span>
                                                        </div>
                                                        <span className="text-xs text-gray-500">{t.starttime ? new Date(t.starttime*1000).toLocaleString() : 'N/A'}</span>
                                                    </div>
                                                    <div className="text-xs text-gray-500 mt-1">{t.user || 'unknown'} - {t.id || 'N/A'}</div>
                                                </div>
                                            )) : <div className="text-center py-8 text-gray-500">{t('noTasks') || 'No tasks'}</div>}
                                        </div>
                                    )}

                                    {activeTab === 'incus-storage' && isIncus && <IncusMemberStorage clusterId={clusterId} node={node} />}
                                    {activeTab === 'incus-network' && isIncus && <IncusMemberNetworks clusterId={clusterId} node={node} />}
                                    {activeTab === 'incus-syslog' && isIncus && <IncusMemberSyslog clusterId={clusterId} node={node} />}
                                    {activeTab === 'incus-system' && isIncus && incusSsh.includes('incus-system') && <IncusMemberSystem clusterId={clusterId} node={node} />}
                                    {activeTab === 'incus-hardware' && isIncus && <IncusMemberHardware clusterId={clusterId} node={node} />}

                                    {activeTab === 'timeline' && (
                                        <TimelineView clusterId={clusterId} node={node} t={t} member={isIncus}
                                            authFetch={(u, o = {}) => fetch(u, { ...o, credentials: 'include', headers: { ...(o.headers || {}), ...authHeaders } }).catch(() => null)} />
                                    )}

                                    {activeTab === 'subscription' && (
                                        <div className="space-y-6">
                                            <div className="p-6 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <div className="flex items-center justify-between mb-4">
                                                    <h3 className="font-medium text-white">{t('subscriptionStatus')}</h3>
                                                    <span className={`px-3 py-1 rounded-full text-sm font-medium ${
                                                        data.subscription?.status === 'Active' || data.subscription?.status === 'active' 
                                                            ? 'bg-green-500/20 text-green-400' 
                                                            : 'bg-yellow-500/20 text-yellow-400'
                                                    }`}>
                                                        {data.subscription?.status === 'Active' || data.subscription?.status === 'active' ? t('licensed') : t('notLicensed')}
                                                    </span>
                                                </div>
                                                
                                                {(data.subscription?.status === 'Active' || data.subscription?.status === 'active') ? (
                                                    <div className="space-y-3 text-sm">
                                                        <div className="flex justify-between py-2 border-b border-proxmox-border">
                                                            <span className="text-gray-400">{t('product')}</span>
                                                            <span className="text-white">{data.subscription?.productname || 'Proxmox VE Subscription'}</span>
                                                        </div>
                                                        <div className="flex justify-between py-2 border-b border-proxmox-border">
                                                            <span className="text-gray-400">{t('licenseKey')}</span>
                                                            <span className="text-white font-mono">{data.subscription?.key || 'N/A'}</span>
                                                        </div>
                                                        <div className="flex justify-between py-2 border-b border-proxmox-border">
                                                            <span className="text-gray-400">Server ID</span>
                                                            <span className="text-white font-mono">{data.subscription?.serverid || 'N/A'}</span>
                                                        </div>
                                                        <div className="flex justify-between py-2 border-b border-proxmox-border">
                                                            <span className="text-gray-400">{t('validUntil')}</span>
                                                            <span className="text-white">{data.subscription?.nextduedate || 'N/A'}</span>
                                                        </div>
                                                        <div className="flex justify-between py-2">
                                                            <span className="text-gray-400">{t('supportLevel')}</span>
                                                            <span className="text-white">{data.subscription?.level || 'N/A'}</span>
                                                        </div>
                                                    </div>
                                                ) : (
                                                    <div className="space-y-4">
                                                        <div className="p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                                                            <div className="flex items-start gap-3">
                                                                <Icons.AlertTriangle />
                                                                <div>
                                                                    <div className="text-yellow-400 font-medium">{t('noActiveSubscription')}</div>
                                                                    <div className="text-sm text-gray-400 mt-1">
                                                                        {t('noSubscriptionDesc')}
                                                                    </div>
                                                                </div>
                                                            </div>
                                                        </div>
                                                        
                                                        {data.subscription?.serverid && (
                                                            <div className="text-sm">
                                                                <span className="text-gray-400">Server ID: </span>
                                                                <span className="text-white font-mono">{data.subscription.serverid}</span>
                                                            </div>
                                                        )}
                                                    </div>
                                                )}
                                            </div>

                                            {/* License Key Input */}
                                            <div className="p-6 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                                <h4 className="font-medium text-white mb-4">{t('enterLicenseKey')}</h4>
                                                <div className="space-y-4">
                                                    <fieldset {...haLock} className="min-w-0">
                                                        <label className="block text-xs text-gray-400 mb-2">{t('subscriptionKey')}</label>
                                                        <input 
                                                            type="text" 
                                                            value={data.newLicenseKey || ''} 
                                                            onChange={(e) => setData({...data, newLicenseKey: e.target.value})}
                                                            placeholder="pve1c-xxxxxxxxxx"
                                                            className="w-full px-4 py-3 bg-proxmox-card border border-proxmox-border rounded-lg text-white font-mono focus:outline-none focus:border-proxmox-orange"
                                                        />
                                                        <p className="text-xs text-gray-500 mt-2">
                                                            Format: pve1c-xxxxxxxxxx, pve2c-xxxxxxxxxx, pve4c-xxxxxxxxxx, etc.
                                                        </p>
                                                    </fieldset>
                                                    <div className="flex gap-3">
                                                        <fieldset {...haLock} className="contents">
                                                        <button
                                                            onClick={async () => {
                                                                if(!data.newLicenseKey) {
                                                                    addToast(t('pleaseEnterLicenseKey'), 'error');
                                                                    return;
                                                                }
                                                                try {
                                                                    const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`, {
                                                                        method: 'PUT',
                                                                        credentials: 'include',
                                                                        headers: { 'Content-Type': 'application/json' },
                                                                        body: JSON.stringify({ key: data.newLicenseKey })
                                                                    });
                                                                    if(res.ok) {
                                                                        addToast(t('licenseActivated'));
                                                                        setData({...data, newLicenseKey: ''});
                                                                        loadTabData('subscription');
                                                                    } else {
                                                                        const err = await res.json();
                                                                        addToast(err.error || t('activationFailed'), 'error');
                                                                    }
                                                                } catch (e) {
                                                                    addToast(t('connectionError'), 'error');
                                                                }
                                                            }}
                                                            disabled={!data.newLicenseKey}
                                                            className="flex items-center gap-2 px-4 py-2 bg-proxmox-orange rounded-lg text-white font-medium hover:bg-orange-600 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                                                        >
                                                            <Icons.Shield />
                                                            {t('activateLicense')}
                                                        </button>
                                                        </fieldset>
                                                        <button
                                                            onClick={() => loadTabData('subscription')}
                                                            className="flex items-center gap-2 px-4 py-2 bg-proxmox-card border border-proxmox-border rounded-lg text-gray-300 hover:text-white transition-colors"
                                                        >
                                                            <Icons.RefreshCw />
                                                            {t('refreshStatus')}
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>

                                            {/* Info Box */}
                                            <div className="p-4 bg-blue-500/10 border border-blue-500/30 rounded-lg">
                                                <div className="flex items-start gap-3">
                                                    <Icons.Info />
                                                    <div className="text-sm text-gray-300">
                                                        <p className="mb-2">{t('subscriptionBenefits')}:</p>
                                                        <ul className="list-disc list-inside space-y-1 text-gray-400">
                                                            <li>{t('subscriptionBenefit1')}</li>
                                                            <li>{t('subscriptionBenefit2')}</li>
                                                            <li>{t('subscriptionBenefit3')}</li>
                                                        </ul>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    )}

                                    {activeTab === 'ceph' && (
                                        <fieldset {...haLock} className="contents">
                                        <div className="space-y-6">
                                            {loading ? (
                                                <div className="flex items-center justify-center py-12">
                                                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-proxmox-orange"></div>
                                                </div>
                                            ) : data.ceph?.denied ? (
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center" data-ceph-denied="">
                                                    <Icons.Lock className="w-12 h-12 mx-auto text-gray-600 mb-4" />
                                                    <h3 className="text-lg font-semibold mb-2">{t('cephNoAccess')}</h3>
                                                    <p className="text-gray-400">{t('cephNoAccessDesc')}</p>
                                                </div>
                                            ) : !data.ceph?.available ? (
                                                <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-8 text-center">
                                                    <Icons.Database className="w-12 h-12 mx-auto text-gray-600 mb-4" />
                                                    <h3 className="text-lg font-semibold mb-2">{t('cephNotInstalled') || 'Ceph Not Installed'}</h3>
                                                    <p className="text-gray-400 mb-4">{t('cephNotInstalledOnNode') || 'Ceph is not configured on this node.'}</p>
                                                    <button
                                                        onClick={async () => {
                                                            if (!confirm('Initialize Ceph on this node? This will install and configure Ceph.')) return;
                                                            try {
                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/init`, {
                                                                    method: 'POST',
                                                                    credentials: 'include',
                                                                    headers: { 'Content-Type': 'application/json', ...authHeaders }
                                                                });
                                                                if (res.ok) {
                                                                    addToast('Ceph initialization started', 'success');
                                                                    loadTabData('ceph');
                                                                } else {
                                                                    const err = await res.json().catch(() => ({}));
                                                                    addToast(err.error || 'Failed to initialize Ceph', 'error');
                                                                }
                                                            } catch (e) {
                                                                addToast('Connection error', 'error');
                                                            }
                                                        }}
                                                        className="px-4 py-2 bg-proxmox-orange hover:bg-orange-600 rounded-lg text-white font-medium transition-colors"
                                                    >
                                                        {t('cephInit') || 'Initialize Ceph'}
                                                    </button>
                                                </div>
                                            ) : (
                                                <>
                                                    {/* Ceph Status Overview */}
                                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-6">
                                                        <div className="flex items-center justify-between mb-4">
                                                            <h3 className="font-semibold flex items-center gap-2">
                                                                <Icons.Activity />
                                                                {t('cephStatus') || 'Ceph Status'}
                                                            </h3>
                                                            <div className="flex gap-2">
                                                                {['start', 'stop', 'restart'].map(action => (
                                                                    <button
                                                                        key={action}
                                                                        onClick={async () => {
                                                                            if (!confirm(`${action.charAt(0).toUpperCase() + action.slice(1)} Ceph services on ${node}?`)) return;
                                                                            try {
                                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/${action}`, {
                                                                                    method: 'POST',
                                                                                    credentials: 'include',
                                                                                    headers: authHeaders
                                                                                });
                                                                                addToast(res.ok ? `Ceph ${action} initiated` : `Failed to ${action}`, res.ok ? 'success' : 'error');
                                                                                if (res.ok) setTimeout(() => loadTabData('ceph'), 2000);
                                                                            } catch (e) { addToast('Error', 'error'); }
                                                                        }}
                                                                        className={`px-3 py-1.5 rounded-lg text-sm transition-colors ${
                                                                            action === 'stop' ? 'bg-red-500/20 text-red-400 hover:bg-red-500/30' :
                                                                            action === 'restart' ? 'bg-yellow-500/20 text-yellow-400 hover:bg-yellow-500/30' :
                                                                            'bg-green-500/20 text-green-400 hover:bg-green-500/30'
                                                                        }`}
                                                                    >
                                                                        {action.charAt(0).toUpperCase() + action.slice(1)}
                                                                    </button>
                                                                ))}
                                                            </div>
                                                        </div>
                                                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                                            <div className="bg-proxmox-dark rounded-lg p-4">
                                                                <div className="text-sm text-gray-400 mb-1">{t('health') || 'Health'}</div>
                                                                <div className={`text-xl font-bold ${
                                                                    data.ceph?.status?.health?.status === 'HEALTH_OK' ? 'text-green-400' :
                                                                    data.ceph?.status?.health?.status === 'HEALTH_WARN' ? 'text-yellow-400' :
                                                                    'text-red-400'
                                                                }`}>
                                                                    {data.ceph?.status?.health?.status || 'Unknown'}
                                                                </div>
                                                            </div>
                                                            <div className="bg-proxmox-dark rounded-lg p-4">
                                                                <div className="text-sm text-gray-400 mb-1">OSDs</div>
                                                                <div className="text-xl font-bold text-blue-400">{(data.ceph?.osd || []).length}</div>
                                                                <div className="text-xs text-gray-400">
                                                                    {(data.ceph?.osd || []).filter(o => o.status === 'up').length} up, {(data.ceph?.osd || []).filter(o => o.in).length} in
                                                                </div>
                                                            </div>
                                                            <div className="bg-proxmox-dark rounded-lg p-4">
                                                                <div className="text-sm text-gray-400 mb-1">{t('cephMons') || 'Monitors'}</div>
                                                                <div className="text-xl font-bold text-purple-400">{(data.ceph?.mon || []).length}</div>
                                                            </div>
                                                        </div>
                                                    </div>

                                                    {/* OSDs on this node */}
                                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                        <div className="p-4 border-b border-proxmox-border">
                                                            <h3 className="font-semibold">OSDs ({(data.ceph?.osd || []).length})</h3>
                                                        </div>
                                                        <div className="overflow-x-auto">
                                                            <table className="w-full">
                                                                <thead className="bg-proxmox-dark">
                                                                    <tr>
                                                                        <th className="text-left p-3 text-sm text-gray-400">ID</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">{t('name') || 'Name'}</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">{t('status')}</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">In/Out</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">Class</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">{t('actions')}</th>
                                                                    </tr>
                                                                </thead>
                                                                <tbody>
                                                                    {(!data.ceph?.osd || data.ceph.osd.length === 0) ? (
                                                                        <tr><td colSpan="6" className="p-8 text-center text-gray-500">No OSDs on this node</td></tr>
                                                                    ) : data.ceph.osd.map((osd) => (
                                                                        <tr key={osd.id} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                            <td className="p-3">{osd.id}</td>
                                                                            <td className="p-3 font-medium">{osd.name || `osd.${osd.id}`}</td>
                                                                            <td className="p-3">
                                                                                <span className={`px-2 py-0.5 rounded text-xs ${
                                                                                    osd.status === 'up' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                                                                                }`}>{osd.status || 'unknown'}</span>
                                                                            </td>
                                                                            <td className="p-3">
                                                                                <span className={`px-2 py-0.5 rounded text-xs ${
                                                                                    osd.in ? 'bg-blue-500/20 text-blue-400' : 'bg-yellow-500/20 text-yellow-400'
                                                                                }`}>{osd.in ? 'In' : 'Out'}</span>
                                                                            </td>
                                                                            <td className="p-3 text-gray-300">{osd.device_class || osd.class || '-'}</td>
                                                                            <td className="p-3">
                                                                                <div className="flex gap-1">
                                                                                    <button
                                                                                        onClick={async () => {
                                                                                            const action = osd.in ? 'out' : 'in';
                                                                                            if (!confirm(`Mark OSD ${osd.id} as ${action.toUpperCase()}?`)) return;
                                                                                            // MK May 2026 (#408 family): destructive POST with silent catch.
                                                                                            try {
                                                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/osd/${osd.id}/${action}`, {
                                                                                                    method: 'POST', credentials: 'include', headers: authHeaders
                                                                                                });
                                                                                                if (res?.ok) {
                                                                                                    addToast(`OSD ${osd.id} marked ${action.toUpperCase()}`, 'success');
                                                                                                    loadTabData('ceph');
                                                                                                } else {
                                                                                                    const err = await res.json().catch(() => ({}));
                                                                                                    addToast(err.error || `Failed to mark OSD ${action} (HTTP ${res?.status || '?'})`, 'error');
                                                                                                }
                                                                                            } catch (e) {
                                                                                                addToast(`Failed to mark OSD ${action}: ${e.message || e}`, 'error');
                                                                                            }
                                                                                        }}
                                                                                        className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
                                                                                    >
                                                                                        {osd.in ? 'Out' : 'In'}
                                                                                    </button>
                                                                                    <button
                                                                                        onClick={async () => {
                                                                                            try {
                                                                                                const res = await fetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/osd/${osd.id}/scrub`, {
                                                                                                    method: 'POST', credentials: 'include', headers: authHeaders
                                                                                                });
                                                                                                if (res?.ok) {
                                                                                                    addToast('Scrub started', 'success');
                                                                                                } else {
                                                                                                    const err = await res.json().catch(() => ({}));
                                                                                                    addToast(err.error || `Failed to start scrub (HTTP ${res?.status || '?'})`, 'error');
                                                                                                }
                                                                                            } catch (e) { addToast(`Failed to start scrub: ${e.message || e}`, 'error'); }
                                                                                        }}
                                                                                        className="px-2 py-1 text-xs bg-proxmox-dark hover:bg-proxmox-hover rounded transition-colors"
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

                                                    {/* Monitors */}
                                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                        <div className="p-4 border-b border-proxmox-border">
                                                            <h3 className="font-semibold">{t('cephMons') || 'Monitors'} ({(data.ceph?.mon || []).length})</h3>
                                                        </div>
                                                        <div className="divide-y divide-proxmox-border">
                                                            {(data.ceph?.mon || []).map((mon, idx) => (
                                                                <div key={idx} className="p-4 flex justify-between items-center">
                                                                    <div>
                                                                        <span className="font-medium">{mon.name}</span>
                                                                        {mon.addr && <span className="text-gray-400 ml-2 font-mono text-xs">{mon.addr}</span>}
                                                                    </div>
                                                                    <span className={`px-2 py-0.5 rounded text-xs ${
                                                                        mon.quorum !== false ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                                                                    }`}>
                                                                        {mon.quorum !== false ? 'In Quorum' : 'Not in Quorum'}
                                                                    </span>
                                                                </div>
                                                            ))}
                                                            {(!data.ceph?.mon || data.ceph.mon.length === 0) && (
                                                                <div className="p-8 text-center text-gray-500">No monitors</div>
                                                            )}
                                                        </div>
                                                    </div>

                                                    {/* Pools */}
                                                    <div className="bg-proxmox-card border border-proxmox-border rounded-xl overflow-hidden">
                                                        <div className="p-4 border-b border-proxmox-border">
                                                            <h3 className="font-semibold">{t('cephPools') || 'Pools'} ({(data.ceph?.pools || []).length})</h3>
                                                        </div>
                                                        <div className="overflow-x-auto">
                                                            <table className="w-full">
                                                                <thead className="bg-proxmox-dark">
                                                                    <tr>
                                                                        <th className="text-left p-3 text-sm text-gray-400">{t('name')}</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">Size</th>
                                                                        <th className="text-left p-3 text-sm text-gray-400">PGs</th>
                                                                    </tr>
                                                                </thead>
                                                                <tbody>
                                                                    {(!data.ceph?.pools || data.ceph.pools.length === 0) ? (
                                                                        <tr><td colSpan="3" className="p-8 text-center text-gray-500">No pools</td></tr>
                                                                    ) : data.ceph.pools.map((pool, idx) => (
                                                                        <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-dark/50">
                                                                            <td className="p-3 font-medium">{pool.pool_name || pool.name}</td>
                                                                            <td className="p-3 text-gray-300">{pool.size || '-'}</td>
                                                                            <td className="p-3 text-gray-300">{pool.pg_num || '-'}</td>
                                                                        </tr>
                                                                    ))}
                                                                </tbody>
                                                            </table>
                                                        </div>
                                                    </div>
                                                </>
                                            )}
                                        </div>
                                        </fieldset>
                                    )}
                                </>
                            )}
                        </div>
                    </div>

                    {/* LW May 2026 — SMART Modal (replaces the alert(JSON) call site) */}
                    {smartModal && (
                        <SmartModal modal={smartModal} onClose={() => setSmartModal(null)} formatBytes={formatBytes} />
                    )}
                    {zfsPool && (
                        <ZfsPoolDetail clusterId={clusterId} node={node} pool={zfsPool} onClose={() => setZfsPool(null)} />
                    )}
                </div>
            );
        }

        // Console Modal Component with noVNC
        // NS: Getting noVNC to work in a React component was... interesting
        // The cleanup logic is important - otherwise you get zombie connections
        // NS May 2026 — `hidden` lets multiple consoles stay mounted while only one is
        // visible (multi-console tabs). When hidden the overlay backdrop is suppressed
        // via display:none on the wrapper.
        function ConsoleModal({ vm, consoleInfo, clusterId, onClose, hidden = false, onMinimize = null, standalone = false }) {
            const { t } = useTranslation();
            const { isCorporate } = useLayout(); // LW: corporate corporate chrome
            const canvasRef = useRef(null);
            // #959 - the datacenter keymap, as reported by the console ticket. A ref and not
            // state: only the paste handler reads it, and it must not re-render the canvas.
            const keymapRef = useRef('');
            const [isFullscreen, setIsFullscreen] = useState(false);
            const [connectionStatus, setConnectionStatus] = useState('connecting');
            const [rfb, setRfb] = useState(null);
            const rfbRef = useRef(null);
            const containerRef = useRef(null);
            const retryCount = useRef(0);
            // LW Sep 2026 — was 3 tries at a flat 2s, so any disruption lasting longer than
            // about six seconds burned the whole budget and left the console dead until the
            // user reopened it by hand. Worse, those three attempts land in exactly the seconds
            // the backend is least able to answer. Back off instead, and give it long enough to
            // ride out a congestion window rather than a hiccup. Cap the wait so a console that
            // does come back doesn't sit on a two-minute timer.
            const maxRetries = 8;
            const retryDelayMs = (n) => Math.min(1000 * Math.pow(2, Math.max(0, n - 1)), 15000);
            // LW Nov 2026 - but no retry for a console the server refused for its account (close
            // 4429): trying again opens nothing until one of the account's consoles is closed.
            // When the server still hung up the account's oldest instead, each retry on a shared
            // account hung up a colleague's. noVNC's disconnect only tells clean from not, so
            // the code is read off the socket itself.
            const ACCOUNT_FULL_CLOSE = 4429;
            const [refusedWhy, setRefusedWhy] = useState('');
            const { getAuthHeaders, sessionId } = useAuth();
            // NS May 2026 — view-mode toggle. 'vnc' = noVNC graphical (default,
            // existing behaviour); 'term' = xterm.js via PVE termproxy. Per-modal
            // state so each open starts on the user's preferred mode.
            // NS May 2026 — term mode only makes sense for LXC. For QEMU we always
            // force VNC (PVE's termproxy on qemu is the serial console which most VMs
            // don't have configured, so it would just show a confusing blank).
            const isLxc = vm?.type === 'lxc';
            const [viewMode, setViewMode] = useState(() => {
                if (!isLxc) return 'vnc';
                try { return localStorage.getItem('pegaprox-console-view-pref') === 'term' ? 'term' : 'vnc'; }
                catch (_) { return 'vnc'; }
            });
            // if vm.type changes (different tab activated), snap back to vnc on non-LXC
            useEffect(() => {
                if (!isLxc && viewMode !== 'vnc') setViewMode('vnc');
            }, [isLxc]);  // eslint-disable-line react-hooks/exhaustive-deps
            const setMode = (m) => {
                if (m === 'term' && !isLxc) return;  // ignore on non-LXC
                setViewMode(m);
                try { localStorage.setItem('pegaprox-console-view-pref', m); } catch (_) {}
            };

            useEffect(() => {
                if(!consoleInfo || !canvasRef.current) return;
                // NS May 2026 — skip noVNC bootstrap entirely when the user is
                // viewing the xterm terminal. Switching back ('term' → 'vnc')
                // re-runs this effect via the [viewMode] dep below.
                if (viewMode !== 'vnc') return;

                let cancelled = false;

                const startVNC = async () => {
                    try {
                        setConnectionStatus('connecting');
                        console.log('VNC: Starting connection...');
                        
                        // Get VNC ticket from backend.
                        // MK Apr 2026 — Stable VNC Mode: when enabled in user prefs, ask the
                        // backend to also generate an AES-256-GCM session key. The browser-side
                        // SecureVncSocket then wraps every frame in encrypt/decrypt so middleboxes
                        // (TLS-inspection NGFW, EDR network filter) can't recognize / mangle the
                        // binary RFB. Default OFF — opt-in for environments that need it.
                        const stableMode = (typeof window !== 'undefined') &&
                                           window.localStorage &&
                                           window.localStorage.getItem('pegaprox-vnc-stable-mode') === '1' &&
                                           // not for another site's guest: its console server never sees the handle
                                           !String(clusterId).includes('~');
                        console.log('VNC: Getting ticket...' + (stableMode ? ' (stable mode)' : ''));
                        const ticketResponse = await fetch(
                            `${API_URL}/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/console${stableMode ? '?stable=1' : ''}`,
                            { headers: getAuthHeaders() }
                        );

                        if(!ticketResponse.ok) {
                            console.error('VNC: Failed to get ticket');
                            setConnectionStatus('error');
                            return;
                        }

                        const ticketData = await ticketResponse.json();
                        if(!ticketData.success) {
                            console.error('VNC: Ticket error:', ticketData.error);
                            setConnectionStatus('error');
                            return;
                        }

                        keymapRef.current = ticketData.keymap || '';
                        const vncPassword = ticketData.ticket;
                        const stableHandle = ticketData.stable;   // {session_id, key_b64, ...} when stable mode active
                        console.log('VNC: Got ticket' + (stableHandle ? ' + crypto session' : ''));
                        
                        if(cancelled) return;
                        
                        // MK: Mar 2026 - fetch single-use WS token instead of passing session in URL
                        let vncWsToken = '';
                        try {
                            const tokenResp = await fetch(`${API_URL}/ws/token`, { method: 'POST', credentials: 'include', headers: getAuthHeaders() });
                            if (tokenResp.ok) {
                                const td = await tokenResp.json();
                                vncWsToken = td.token;
                            }
                        } catch(e) {
                            console.warn('VNC WS token failed');
                        }

                        // Build WebSocket URL - LW Nov 2026: on the page's own address, port and
                        // all; the VNC server on port+1 is gone
                        const wsProtocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
                        const stableQS = stableHandle ? `&enc_session=${encodeURIComponent(stableHandle.session_id)}` : '';
                        // MK Apr 2026 (#352 follow-up) — pass the JS-issued vncproxy
                        // ticket+port to the WS handler so it doesn't issue its OWN
                        // vncproxy (which on PVE 9.1.x produces a different RFB
                        // password than the one noVNC just got, breaking auth).
                        const pvePassthroughQS =
                            (ticketData.ticket && ticketData.port)
                                ? `&pve_ticket=${encodeURIComponent(ticketData.ticket)}&pve_port=${encodeURIComponent(ticketData.port)}`
                                : '';
                        const wsUrl = fedConsoleUrl(clusterId, { token: vncWsToken, kind: 'vnc', node: vm.node, type: vm.type, vmid: String(vm.vmid),
                                                                 ...(ticketData.ticket && ticketData.port ? { pve_ticket: ticketData.ticket, pve_port: String(ticketData.port) } : {}) })
                            || `${wsProtocol}//${window.location.host}/api/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/vncwebsocket?token=${encodeURIComponent(vncWsToken)}${stableQS}${pvePassthroughQS}`;
                        
                        // LW: Mar 2026 - removed wsUrl log (session leak)
                        
                        // Load noVNC - try local first (if downloaded), then CDN unless air-gapped
                        if(!window.RFB) {
                            console.log('VNC: Loading noVNC...');
                            await new Promise((resolve, reject) => {
                                let settled = false;
                                const script = document.createElement('script');
                                script.type = 'module';
                                const localPath = '/static/js/novnc/rfb.min.js';
                                const cdnPath = 'https://cdn.jsdelivr.net/npm/@novnc/novnc@1.4.0/core/rfb.js';
                                const airGap = (() => { try { return localStorage.getItem('pegaprox-air-gap') === '1'; } catch(_) { return false; } })();
                                script.textContent = `
                                    let RFB;
                                    const _airGap = ${JSON.stringify(airGap)};
                                    try {
                                        const resp = await fetch('${localPath}', {method: 'HEAD'});
                                        if (resp.ok) {
                                            RFB = (await import('${localPath}')).default;
                                            console.log('VNC: loaded from local');
                                        } else {
                                            throw new Error('local not found');
                                        }
                                    } catch(e) {
                                        if (_airGap) {
                                            console.error('[air-gap] noVNC missing locally; refusing CDN fetch');
                                            window.dispatchEvent(new CustomEvent('novnc-failed'));
                                            throw e;
                                        }
                                        RFB = (await import('${cdnPath}')).default;
                                        console.log('VNC: loaded from CDN');
                                    }
                                    if (RFB) {
                                        window.RFB = RFB;
                                        window.dispatchEvent(new CustomEvent('novnc-loaded'));
                                    } else {
                                        window.dispatchEvent(new CustomEvent('novnc-failed'));
                                    }
                                `;

                                const cleanup = () => {
                                    window.removeEventListener('novnc-loaded', onLoaded);
                                    window.removeEventListener('novnc-failed', onFailed);
                                };
                                const onLoaded = () => {
                                    if (settled) return;
                                    settled = true;
                                    cleanup();
                                    console.log('VNC: noVNC ready');
                                    resolve();
                                };
                                const onFailed = () => {
                                    if (settled) return;
                                    settled = true;
                                    cleanup();
                                    reject(new Error('Failed to load noVNC'));
                                };

                                window.addEventListener('novnc-loaded', onLoaded);
                                window.addEventListener('novnc-failed', onFailed);
                                document.head.appendChild(script);

                                // NS: 20s timeout, but only reject if load hasn't completed yet
                                setTimeout(() => {
                                    if(!settled && !window.RFB) {
                                        settled = true;
                                        cleanup();
                                        reject(new Error('noVNC load timeout'));
                                    }
                                }, 20000);
                            });
                        }
                        
                        if(cancelled || !window.RFB) {
                            setConnectionStatus('load_error');
                            return;
                        }
                        
                        console.log('VNC: Connecting...');

                        // MK Apr 2026 — Stable Mode: pass our crypto-wrapped socket to noVNC instead
                        // of the URL string. noVNC's Websock.attach() accepts a WebSocket-shaped
                        // object as the second arg, so RFB negotiates the underlying transport
                        // through our wrapper which transparently encrypts/decrypts each frame.
                        // Either socket is watched for the refusal (ACCOUNT_FULL_CLOSE) before
                        // noVNC gets it: a listener added now runs ahead of the onclose noVNC sets
                        let refused = false;
                        const watchRefusal = (sock) => sock.addEventListener('close', (ev) => {
                            if (ev.code !== ACCOUNT_FULL_CLOSE) return;
                            refused = true;
                            setRefusedWhy(ev.reason || '');
                            setConnectionStatus('refused');
                        });
                        let rfbInstance;
                        // LW Dec 2026 - the RFB password is the ticket of the vncproxy session the socket
                        // reaches: the polling fallback opens a session of its own (console?stable=1),
                        // so it answers with that one's ticket, the WebSocket with the first
                        let rfbPassword = vncPassword;
                        if (stableHandle && window.connectVnc) {
                            // MK Apr 2026 — fetch the polling-fallback ticket LAZILY (only if the
                            // WS leg actually fails). Pre-fetching a second console ticket up
                            // front broke things on PVE 9.1.x: two concurrent vncproxy sessions
                            // on the same VM make PVE deliver only the initial handshake bytes
                            // (recv=60B / SHORT_OR_EMPTY pattern). One ticket per path, lazily.
                            // API_URL carries the origin already; prefixing it again made the
                            // fallback's address https://h:5000https://h:5000/api/...
                            const pollUrl = `${API_URL}/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/vnc-poll`;
                            const forcePolling = window.localStorage &&
                                                 window.localStorage.getItem('pegaprox-vnc-force-polling') === '1';
                            let pollTicket = '';
                            let transport = 'ws';
                            const fetchPollHandle = async () => {
                                const pr = await fetch(
                                    `${API_URL}/clusters/${clusterId}/vms/${vm.node}/${vm.type}/${vm.vmid}/console?stable=1`,
                                    { headers: getAuthHeaders() }
                                );
                                if (!pr.ok) throw new Error('console ticket http=' + pr.status);
                                const pj = await pr.json();
                                if (!pj.success || !pj.stable) throw new Error('no stable handle in response');
                                pollTicket = typeof pj.ticket === 'string' ? pj.ticket : '';
                                return {
                                    ...pj.stable,
                                    pve_ticket: pj.ticket,
                                    pve_port: pj.port,
                                };
                            };

                            const secureSock = await window.connectVnc({
                                wsUrl,
                                pollUrl,
                                wsKey: stableHandle.key_b64,
                                getPollHandle: fetchPollHandle,
                                wsTimeoutMs: 4000,
                                forcePolling,
                                onTransport: (t) => { transport = t; console.log('VNC: transport=' + t); },
                            });
                            if (transport === 'poll' && pollTicket) rfbPassword = pollTicket;
                            // LW Nov 2026 - closed while it was connecting (the polling fallback takes
                            // seconds): the cleanup found no RFB to end, so the console stayed open
                            // behind the closed window, holding its PVE session
                            if (cancelled) {
                                try { secureSock.close(); } catch (e) {}
                                return;
                            }
                            secureSock.addEventListener('integrityerror', (ev) => {
                                console.error('VNC: middlebox tampering detected:', ev.data);
                                setConnectionStatus('integrity_failed');
                            });
                            watchRefusal(secureSock);
                            rfbInstance = new window.RFB(canvasRef.current, secureSock, {
                                credentials: { password: rfbPassword }
                            });
                        } else {
                            // what noVNC does with a URL (new WebSocket(url) and attach), here so
                            // the close can be watched
                            const plainSock = new WebSocket(wsUrl);
                            watchRefusal(plainSock);
                            rfbInstance = new window.RFB(canvasRef.current, plainSock, {
                                credentials: { password: vncPassword }
                            });
                        }
                        rfbInstance.scaleViewport = true;
                        rfbInstance.resizeSession = true;

                        rfbInstance.addEventListener('connect', () => {
                            console.log('VNC: Connected!');
                            retryCount.current = 0;
                            setConnectionStatus('connected');
                        });

                        // MK Apr 2026 — auth-failure must stop the reconnect cascade.
                        // Without this flag, securityfailure → disconnect (non-clean) →
                        // disconnect handler retries → fresh ticket → fails again → loop.
                        // The customer experience was "console flickers open and closes
                        // 5 times then dies" because every retry generated a new vncproxy
                        // ticket that hit the same root-cause failure.
                        let authFailed = false;

                        rfbInstance.addEventListener('disconnect', (e) => {
                            console.log('VNC: Disconnected', e.detail);
                            // refused for the account: shown already, and no retry
                            if (refused) return;
                            if (authFailed) {
                                // ticket was rejected at RFB level — retrying just generates
                                // another ticket that will fail the same way. Surface a
                                // single clear auth_failed state to the user.
                                setConnectionStatus('auth_failed');
                                return;
                            }
                            if (e.detail.clean) {
                                setConnectionStatus('disconnected');
                            } else if (!cancelled && retryCount.current < maxRetries) {
                                retryCount.current++;
                                const wait = retryDelayMs(retryCount.current);
                                console.log(`VNC: Reconnecting (${retryCount.current}/${maxRetries}) in ${wait}ms...`);
                                setConnectionStatus('reconnecting');
                                rfbRef.current = null;
                                setTimeout(() => { if (!cancelled) startVNC(); }, wait);
                            } else {
                                setConnectionStatus('error');
                            }
                        });

                        rfbInstance.addEventListener('securityfailure', (e) => {
                            authFailed = true;
                            console.error('VNC: Security failure', e);
                            setConnectionStatus('auth_failed');
                        });
                        
                        // handle credentials request
                        rfbInstance.addEventListener('credentialsrequired', () => {
                            console.log('VNC: Credentials required, sending...');
                            rfbInstance.sendCredentials({ password: rfbPassword });
                        });

                        // clipboard sync from remote VM
                        rfbInstance.addEventListener('clipboard', (e) => {
                            if (e.detail?.text) {
                                navigator.clipboard.writeText(e.detail.text).catch(() => {});
                            }
                        });

                        setRfb(rfbInstance);
                        rfbRef.current = rfbInstance;
                        
                    } catch (e) {
                        console.error('VNC: Error:', e);
                        if(!cancelled) {
                            setConnectionStatus('load_error');
                        }
                    }
                };
                
                startVNC();
                
                return () => {
                    cancelled = true;
                    if(rfbRef.current) {
                        try {
                            rfbRef.current.disconnect();
                        } catch (e) {}
                        rfbRef.current = null;
                    }
                };
            }, [consoleInfo, clusterId, vm, viewMode]);

            // resize handling - observer for container changes, window event for monitor switches
            useEffect(() => {
                if (!rfb || !canvasRef.current) return;

                const triggerResize = () => {
                    if (rfbRef.current) {
                        rfbRef.current.scaleViewport = true;
                    }
                };

                const observer = new ResizeObserver(triggerResize);
                observer.observe(canvasRef.current);
                window.addEventListener('resize', triggerResize);

                return () => {
                    observer.disconnect();
                    window.removeEventListener('resize', triggerResize);
                };
            }, [rfb]);

            const handleFullscreen = () => {
                if(!document.fullscreenElement) {
                    containerRef.current?.requestFullscreen();
                    setIsFullscreen(true);
                } else {
                    document.exitFullscreen();
                    setIsFullscreen(false);
                }
            };

            const handleCtrlAltDel = () => {
                if(rfb) {
                    rfb.sendCtrlAltDel();
                }
            };

            // NS: type text into VM as keypresses - clipboardPasteFrom only sets VNC clipboard
            // buffer which needs guest agent, this actually works everywhere
            // MK #653 (dcodner24) — shifted symbols pasted unshifted (!->1, @->2, _->-, {->[ ...).
            // qemu's VNC keysym path doesn't assert Shift for the symbol row, so sending keysym
            // 0x21 lands on the '1' key unshifted. Manual typing works because the browser holds
            // Shift for us, so paste has to do the same: hold Shift_L, tap the *base* key on that
            // physical key, release Shift_L — exactly what pressing it by hand does. Uppercase
            // already works (qemu shifts A-Z itself), so leave those on the plain path.
            // MK Sep 2026 #959 - and only while the datacenter runs a US keymap.
            // With `keyboard: es` set, qemu maps the keysym to the Spanish layout itself, so
            // holding Shift over the US base key produced '"' where the reporter pasted '@'.
            // An unset keymap stays on this path: qemu assumes en-us when it is given none,
            // which is the situation #653 was reported from.
            const SHIFTED_US = {
                '!':0x31,'@':0x32,'#':0x33,'$':0x34,'%':0x35,'^':0x36,'&':0x37,'*':0x38,'(':0x39,')':0x30,
                '_':0x2D,'+':0x3D,'{':0x5B,'}':0x5D,'|':0x5C,':':0x3B,'"':0x27,'<':0x2C,'>':0x2E,'?':0x2F,'~':0x60,
            };
            // LW Oct 2026 (#959) - that still left every other keymap with bare keysyms, and qemu
            // never presses a modifier for a keysym: '@' on a Spanish guest arrived as a plain 2.
            // So paste types like a hand on that keyboard: the physical key (KeyboardEvent.code,
            // which noVNC turns into a scancode) with Shift and/or AltGr held - what noVNC itself
            // sends for a real key press. One string per modifier level, the 48 keys in the order
            // of PASTE_KEYS, rows split by a space, '•' where that level has nothing. Positions
            // that are dead keys on Windows AND Linux get a Space after them; where only Windows
            // has a dead key (the '~' of es and fr, for one) the key is sent as it is.
            const PASTE_KEYS = ('Backquote 1 2 3 4 5 6 7 8 9 0 Minus Equal Q W E R T Y U I O P BracketLeft BracketRight '
                + 'A S D F G H J K L Semicolon Quote Backslash IntlBackslash Z X C V B N M Comma Period Slash')
                .split(' ').map(k => k.length > 1 ? k : ((k >= '0' && k <= '9' ? 'Digit' : 'Key') + k));
            const PASTE_LAYOUTS = {
                'en-gb': { base:  '`1234567890-= qwertyuiop[] asdfghjkl;\'# \\zxcvbnm,./',
                           shift: '¬!"£$%^&*()_+ QWERTYUIOP{} ASDFGHJKL:@~ |ZXCVBNM<>?',
                           altgr: '••••€•••••••• •••••••••••• •••••••••••• •••••••••••' },
                de: { base:  '^1234567890ß´ qwertzuiopü+ asdfghjklöä# <yxcvbnm,.-',
                      shift: '°!"§$%&/()=?` QWERTZUIOPÜ* ASDFGHJKLÖÄ\' >YXCVBNM;:_',
                      altgr: '••²³•••{[]}\\• @•€••••••••~ •••••••••••• |••••••µ•••',
                      dead: '^´`' },
                es: { base:  'º1234567890\'¡ qwertyuiop`+ asdfghjklñ´ç <zxcvbnm,.-',
                      shift: 'ª!"·$%&/()=?¿ QWERTYUIOP^* ASDFGHJKLÑ¨Ç >ZXCVBNM;:_',
                      altgr: '\\|@#~•¬•••••• ••€•••••••[] ••••••••••{} •••••••••••',
                      dead: '`^´¨' },
                fr: { base:  '²&é"\'(-è_çà)= azertyuiop^$ qsdfghjklmù* <wxcvbn,;:!',
                      shift: '•1234567890°+ AZERTYUIOP¨£ QSDFGHJKLM%µ >WXCVBN?./§',
                      altgr: '••~#{[|`\\^@]} ••€••••••••¤ •••••••••••• •••••••••••',
                      dead: '^¨' },
                it: { base:  '\\1234567890\'ì qwertyuiopè+ asdfghjklòàù <zxcvbnm,.-',
                      shift: '|!"£$%&/()=?^ QWERTYUIOPé* ASDFGHJKLç°§ >ZXCVBNM;:_',
                      altgr: '•••••••••••`~ ••€•••••••[] •••••••••@#• •••••••••••',
                      altgrShift: '••••••••••••• ••••••••••{} •••••••••••• •••••••••••' },
                pt: { base:  '\\1234567890\'« qwertyuiop+´ asdfghjklçº~ <zxcvbnm,.-',
                      shift: '|!"#$%&/()=?» QWERTYUIOP*` ASDFGHJKLÇª^ >ZXCVBNM;:_',
                      altgr: '••@£§••{[]}•• ••€•••••••¨• •••••••••••• •••••••••••',
                      dead: '´`~^¨' },
                pl: { base:  '`1234567890-= qwertyuiop[] asdfghjkl;\'\\ •zxcvbnm,./',
                      shift: '~!@#$%^&*()_+ QWERTYUIOP{} ASDFGHJKL:"| •ZXCVBNM<>?',
                      altgr: '••••••••••••• ••ę•••€•ó••• ąś••••••ł••• •żźć••ń••••',
                      altgrShift: '••••••••••••• ••Ę•••••Ó••• ĄŚ••••••Ł••• •ŻŹĆ••Ń••••' },
            };
            const PASTE_SHIFT = [0xFFE1, 'ShiftLeft'];
            const PASTE_ALTGR = [0xFE03, 'AltRight'];     // ISO_Level3_Shift, as noVNC sends AltGraph
            const DEAD_KEYSYMS = { '`': 0xFE50, '´': 0xFE51, '^': 0xFE52, '~': 0xFE53, '¨': 0xFE57 };
            // Latin-2 letters have keysyms of their own, and a keymap only knows those
            const LATIN2_KEYSYMS = { 'ą': 0x1B1, 'Ą': 0x1A1, 'ć': 0x1E6, 'Ć': 0x1C6, 'ę': 0x1EA, 'Ę': 0x1CA,
                'ł': 0x1B3, 'Ł': 0x1A3, 'ń': 0x1F1, 'Ń': 0x1D1, 'ś': 0x1B6, 'Ś': 0x1A6,
                'ź': 0x1BC, 'Ź': 0x1AC, 'ż': 0x1BF, 'Ż': 0x1AF };
            const pasteKeyMap = (keymap) => {
                const layout = PASTE_LAYOUTS[keymap];
                if (!layout) return null;
                const map = {};
                [['base', []], ['shift', [PASTE_SHIFT]], ['altgr', [PASTE_ALTGR]],
                 ['altgrShift', [PASTE_ALTGR, PASTE_SHIFT]]].forEach(([level, mods]) => {
                    Array.from((layout[level] || '').replace(/ /g, '')).forEach((ch, i) => {
                        if (ch === '•' || map[ch] || !PASTE_KEYS[i]) return;
                        const cp = ch.codePointAt(0);
                        const dead = (layout.dead || '').includes(ch);
                        map[ch] = { code: PASTE_KEYS[i], mods, dead,
                                    keysym: dead ? DEAD_KEYSYMS[ch]
                                          : (cp <= 0xFF ? cp : (LATIN2_KEYSYMS[ch] || 0x01000000 + cp)) };
                    });
                });
                return map;
            };
            const typeTextToVM = (conn, text, keymap) => {
                const usLayout = !keymap || keymap === 'en-us';
                const keys = usLayout ? null : pasteKeyMap(keymap);
                for (const ch of text) {
                    const code = ch.charCodeAt(0);
                    const key = keys && keys[ch];
                    if (code === 10 || code === 13) {
                        conn.sendKey(0xFF0D); // Return
                    } else if (code === 9) {
                        conn.sendKey(0xFF09); // Tab
                    } else if (key) {
                        key.mods.forEach(([ks, c]) => conn.sendKey(ks, c, true));
                        conn.sendKey(key.keysym, key.code);
                        key.mods.slice().reverse().forEach(([ks, c]) => conn.sendKey(ks, c, false));
                        if (key.dead) conn.sendKey(0x20, 'Space');   // dead key + Space = the character itself
                    } else if (usLayout && SHIFTED_US[ch] !== undefined) {
                        conn.sendKey(0xFFE1, 'ShiftLeft', true);   // Shift_L down
                        conn.sendKey(SHIFTED_US[ch]);              // tap the unshifted base key
                        conn.sendKey(0xFFE1, 'ShiftLeft', false);  // Shift_L up
                    } else if (code >= 0x20 && code <= 0x7E) {
                        conn.sendKey(code); // ASCII printable = X11 keysym
                    } else if (code > 0x00A0) {
                        conn.sendKey(0x01000000 + code); // Unicode
                    }
                }
            };

            // NS Sep 2026 (#767) — pop the console into its own browser window. An MSP asked
            // for this to watch several guests side by side; the workaround until now was to
            // open PVE's own GUI (the External button below) and lose our console entirely.
            // Named window per guest, so clicking twice focuses the existing one instead of
            // stacking duplicates. The in-app tab closes: the session lives in the popup now.
            const popOutConsole = () => {
                const cid = clusterId || vm?._clusterId;
                if (!cid || !vm) return;
                const key = `${cid}:${vm.type}:${vm.vmid}:${vm.node}`;
                // deliberately NOT carrying vm.name: the window resolves it from the
                // cluster, so a hand-written link cannot put its own label on a console
                const url = `${window.location.origin}/?console=${encodeURIComponent(key)}`;
                const win = window.open(
                    url,
                    `pegaprox-console-${key.replace(/[^A-Za-z0-9]/g, '_')}`,
                    'width=1280,height=860,menubar=no,toolbar=no,location=no,status=no,resizable=yes,scrollbars=yes'
                );
                if (!win) {                      // blocked by a popup blocker — keep the tab
                    alert(t('popupBlocked') || 'Your browser blocked the console window. Allow popups for PegaProx and try again.');
                    return;
                }
                try { win.focus(); } catch (_) {}
                onClose?.();
            };

            // LW Jan 2027 - the cluster list gives no host to a caller held to some guests there,
            // so there is no Proxmox VE page to open for it
            const proxmoxHost = consoleInfo?.host || '';
            const openInProxmox = () => {
                if (!proxmoxHost) return;
                // NS: IPv6 needs brackets in URLs
                const h = consoleInfo.host.includes(':') && !consoleInfo.host.startsWith('[') ? `[${consoleInfo.host}]` : consoleInfo.host;
                // #551: PVE noVNC expects console=kvm for QEMU VMs (vm.type is 'qemu'); lxc stays as-is
                const consoleType = vm.type === 'qemu' ? 'kvm' : vm.type;
                const url = `https://${h}:8006/?console=${consoleType}&novnc=1&vmid=${vm.vmid}&node=${vm.node}`;
                window.open(url, '_blank');
            };

            // LW May 2026 — corporate chrome for corporate, original for modern.
            // NS 2026-05-10 — connectionStatus tracks ONLY noVNC. When the user
            // is on the Term tab, hide the noVNC status entirely (the embedded
            // terminal shows its own loading state). Earlier code rendered a
            // stale "Connection Error" in term mode whenever a prior noVNC
            // attempt had failed or been skipped.
            const statusColor = viewMode === 'term' ? '#49afd9'
                : connectionStatus === 'connected' ? '#60b515'
                : (connectionStatus === 'connecting' || connectionStatus === 'reconnecting') ? '#efc006'
                : '#f54f47';
            const statusLabel = viewMode === 'term' ? 'Terminal'
                : connectionStatus === 'connected' ? 'Connected'
                : connectionStatus === 'connecting' ? 'Connecting…'
                : connectionStatus === 'reconnecting' ? 'Reconnecting…'
                : 'Error';

            // #767 — in its own window there is nothing behind the console to dim, and the
            // 82vh card would just leave a black gutter. Same geometry as fullscreen, but a
            // separate flag: isFullscreen tracks the browser Fullscreen API, this doesn't.
            const fillWindow = isFullscreen || standalone;

            return (
                <div className={isCorporate ? "corp-vm-modal-overlay" : "fixed inset-0 z-50 flex items-center justify-center p-4 modal-backdrop bg-black/80"}
                     style={hidden ? {display: 'none'}
                            : standalone ? {padding: 0, bottom: LEGAL_STRIP_H, background: 'transparent',
                                            backdropFilter: 'none', WebkitBackdropFilter: 'none'}
                            : undefined}>
                    <div
                        ref={containerRef}
                        className={isCorporate
                            ? "corp-vm-modal"
                            : `bg-proxmox-card border border-proxmox-border shadow-2xl overflow-hidden flex flex-col ${fillWindow ? 'w-full h-full' : 'rounded-2xl animate-scale-in w-full max-w-5xl h-[80vh]'}`}
                        style={isCorporate
                            ? (fillWindow
                                ? {maxWidth: '100vw', width: '100vw',
                                   height: standalone ? `calc(100vh - ${LEGAL_STRIP_H}px)` : '100vh',
                                   maxHeight: standalone ? `calc(100vh - ${LEGAL_STRIP_H}px)` : '100vh'}
                                : {maxWidth: '1280px', width: '100%', height: '82vh', maxHeight: '82vh'})
                            : undefined}
                    >
                        {/* Header */}
                        {isCorporate ? (
                        <div className="corp-vm-modal-header">
                            <div className="flex items-center gap-3 min-w-0 flex-1">
                                <Icons.Monitor className="w-5 h-5" style={{color: 'var(--corp-accent, #49afd9)'}} />
                                <div className="min-w-0">
                                    <div className="corp-vm-modal-title truncate">{vm.name || `VM ${vm.vmid}`}</div>
                                    <div className="corp-vm-modal-meta flex items-center gap-2">
                                        <span>{vm.type.toUpperCase()} · {vm.node}</span>
                                        <span style={{display:'inline-flex', alignItems:'center', gap:4}}>
                                            <span style={{display:'inline-block', width:6, height:6, borderRadius:'50%', background: statusColor}}></span>
                                            <span style={{color: statusColor}}>{statusLabel}</span>
                                        </span>
                                    </div>
                                </div>
                            </div>
                            <div className="corp-vm-modal-actions">
                                {/* NS May 2026 — VNC ↔ xterm.js toggle (PVE termproxy) — LXC only */}
                                {isLxc && (
                                    <div className="flex border border-proxmox-border" style={{borderRadius:0}}>
                                        <button
                                            onClick={() => setMode('vnc')}
                                            className={'px-2.5 py-1 text-[12px] flex items-center gap-1 ' + (viewMode === 'vnc' ? 'bg-blue-500/15 text-blue-400' : 'text-gray-400 hover:text-white')}
                                            title={t('consoleVnc') || 'VNC graphical console'}
                                        >
                                            <Icons.Monitor className="w-3.5 h-3.5" />
                                            VNC
                                        </button>
                                        <button
                                            onClick={() => setMode('term')}
                                            className={'px-2.5 py-1 text-[12px] flex items-center gap-1 ' + (viewMode === 'term' ? 'bg-emerald-500/15 text-emerald-400' : 'text-gray-400 hover:text-white')}
                                            title={t('consolePct') || 'xterm terminal (PVE termproxy)'}
                                        >
                                            <Icons.Terminal className="w-3.5 h-3.5" />
                                            Term
                                        </button>
                                    </div>
                                )}
                                {viewMode === 'vnc' && vm.type === 'qemu' && connectionStatus === 'connected' && (
                                    <button onClick={handleCtrlAltDel} className="corp-vm-btn corp-vm-btn-ghost">
                                        Ctrl+Alt+Del
                                    </button>
                                )}
                                {viewMode === 'vnc' && connectionStatus === 'connected' && (
                                    <button
                                        onClick={() => {
                                            const conn = rfbRef.current;
                                            if (!conn) return;
                                            const text = prompt('Paste text:');
                                            if (text) typeTextToVM(conn, text, keymapRef.current);
                                        }}
                                        className="corp-vm-btn corp-vm-btn-ghost flex items-center gap-1"
                                        title={t('pasteClipboard') || 'Paste from clipboard'}
                                    >
                                        <Icons.ClipboardList className="w-3.5 h-3.5" />
                                        Paste
                                    </button>
                                )}
                                {!standalone && (
                                    <button onClick={popOutConsole} className="corp-vm-btn corp-vm-btn-ghost"
                                        title={t('openInOwnWindow') || 'Open in its own window'}>
                                        <Icons.ExternalLink className="w-3.5 h-3.5" />
                                    </button>
                                )}
                                {proxmoxHost && (
                                    <button onClick={openInProxmox} className="corp-vm-btn corp-vm-btn-ghost">
                                        External
                                    </button>
                                )}
                                <button onClick={handleFullscreen} className="corp-vm-btn corp-vm-btn-ghost"
                                    title={isFullscreen ? (t('exitFullscreen') || 'Exit fullscreen') : (t('fullscreen') || 'Fullscreen')}>
                                    {isFullscreen ? <Icons.Minimize /> : <Icons.Maximize />}
                                </button>
                                <button onClick={onClose} className="corp-vm-btn corp-vm-btn-ghost" title={t('close') || 'Close'}>
                                    <Icons.X />
                                </button>
                            </div>
                        </div>
                        ) : (
                        <div className="flex items-center justify-between px-4 py-3 border-b border-proxmox-border bg-proxmox-dark">
                            <div className="flex items-center gap-3">
                                <Icons.Monitor />
                                <div>
                                    <h2 className="font-semibold text-white">{vm.name || `VM ${vm.vmid}`}</h2>
                                    <p className="text-xs text-gray-400">
                                        {vm.type.toUpperCase()} · {vm.node} ·
                                        <span className={'ml-1 ' + (
                                            viewMode === 'term' ? 'text-blue-400' :
                                            connectionStatus === 'connected' ? 'text-green-400' :
                                            (connectionStatus === 'connecting' || connectionStatus === 'reconnecting') ? 'text-yellow-400' :
                                            'text-red-400'
                                        )}>
                                            {viewMode === 'term' ? 'Terminal' :
                                             connectionStatus === 'connected' ? 'Connected' :
                                             connectionStatus === 'connecting' ? 'Connecting...' :
                                             connectionStatus === 'reconnecting' ? 'Reconnecting...' :
                                             'Error'}
                                        </span>
                                    </p>
                                </div>
                            </div>
                            <div className="flex items-center gap-2">
                                {isLxc && (
                                    <div className="flex border border-proxmox-border rounded-lg overflow-hidden">
                                        <button
                                            onClick={() => setMode('vnc')}
                                            className={'px-3 py-1.5 text-xs flex items-center gap-1 ' + (viewMode === 'vnc' ? 'bg-blue-500/20 text-blue-400' : 'bg-proxmox-dark text-gray-400 hover:text-white')}
                                            title="VNC console"
                                        >
                                            <Icons.Monitor className="w-3.5 h-3.5" />VNC
                                        </button>
                                        <button
                                            onClick={() => setMode('term')}
                                            className={'px-3 py-1.5 text-xs flex items-center gap-1 ' + (viewMode === 'term' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-proxmox-dark text-gray-400 hover:text-white')}
                                            title="xterm terminal"
                                        >
                                            <Icons.Terminal className="w-3.5 h-3.5" />Term
                                        </button>
                                    </div>
                                )}
                                {viewMode === 'vnc' && vm.type === 'qemu' && connectionStatus === 'connected' && (
                                    <button
                                        onClick={handleCtrlAltDel}
                                        className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-xs text-gray-300 hover:text-white hover:border-proxmox-orange transition-colors"
                                    >
                                        Ctrl+Alt+Del
                                    </button>
                                )}
                                {viewMode === 'vnc' && connectionStatus === 'connected' && (
                                    <button
                                        onClick={() => {
                                            const conn = rfbRef.current;
                                            if (!conn) return;
                                            const text = prompt('Paste text:');
                                            if (text) typeTextToVM(conn, text, keymapRef.current);
                                        }}
                                        className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-xs text-gray-300 hover:text-white hover:border-proxmox-orange transition-colors"
                                        title={t('pasteClipboard') || 'Paste from clipboard'}
                                    >
                                        <Icons.ClipboardList className="w-3.5 h-3.5 inline mr-1" />Paste
                                    </button>
                                )}
                                {!standalone && (
                                    <button
                                        onClick={popOutConsole}
                                        className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-xs text-gray-300 hover:text-white hover:border-proxmox-orange transition-colors"
                                        title={t('openInOwnWindow') || 'Open in its own window'}
                                    >
                                        <Icons.ExternalLink className="w-3.5 h-3.5 inline" />
                                    </button>
                                )}
                                {proxmoxHost && (
                                    <button
                                        onClick={openInProxmox}
                                        className="px-3 py-1.5 bg-proxmox-dark border border-proxmox-border rounded-lg text-xs text-gray-300 hover:text-white hover:border-proxmox-orange transition-colors"
                                    >
                                        External
                                    </button>
                                )}
                                <button
                                    onClick={handleFullscreen}
                                    className="p-2 rounded-lg hover:bg-proxmox-hover transition-colors"
                                >
                                    {isFullscreen ? <Icons.Minimize /> : <Icons.Maximize />}
                                </button>
                                <button
                                    onClick={onClose}
                                    className="p-2 rounded-lg hover:bg-red-500/20 text-gray-400 hover:text-red-400 transition-colors"
                                >
                                    <Icons.X />
                                </button>
                            </div>
                        </div>
                        )}

                        {/* Console Area */}
                        <div className="flex-1 bg-black relative overflow-hidden" style={{minHeight: 0}}>
                            {/* NS May 2026 — xterm terminal mode (PVE termproxy).
                                The PveTermProxyTerminal component is fully self-contained:
                                fetches its own ticket, opens its own WS, renders xterm. */}
                            {viewMode === 'term' && (
                                <PveTermProxyTerminal
                                    key={`term-${vm.vmid}`}
                                    vm={vm}
                                    clusterId={clusterId}
                                    addToast={(_m) => {}}
                                />
                            )}
                            {viewMode === 'vnc' && (connectionStatus === 'connecting' || connectionStatus === 'reconnecting') && (
                                <div className="absolute inset-0 flex items-center justify-center bg-proxmox-darker">
                                    <div className="text-center">
                                        <div className="animate-spin w-8 h-8 border-2 border-proxmox-orange border-t-transparent rounded-full mx-auto mb-4"></div>
                                        <p className="text-gray-400">{connectionStatus === 'reconnecting' ? `Reconnecting (${retryCount.current}/${maxRetries})...` : 'Connecting to console...'}</p>
                                    </div>
                                </div>
                            )}
                            {viewMode === 'vnc' && (connectionStatus === 'error' || connectionStatus === 'load_error' || connectionStatus === 'auth_failed' || connectionStatus === 'refused') && (
                                <div className="absolute inset-0 flex items-center justify-center bg-proxmox-darker">
                                    <div className="text-center max-w-md p-6">
                                        <div className="text-red-400 text-xl mb-4">⚠️ {t('connectionError')}</div>
                                        {connectionStatus === 'refused' && refusedWhy && (
                                            <p className="text-gray-300 text-sm mb-4" data-console-refused="">{refusedWhy}</p>
                                        )}

                                        {proxmoxHost && (
                                            <div className="flex gap-3 justify-center">
                                                <button
                                                    onClick={openInProxmox}
                                                    className="px-4 py-2 bg-proxmox-orange rounded-lg text-white hover:bg-orange-600 transition-colors text-sm"
                                                >
                                                    {t('openInProxmox')}
                                                </button>
                                            </div>
                                        )}
                                    </div>
                                </div>
                            )}
                            {/* noVNC canvas — kept mounted but hidden when in term mode so
                                a quick switch back doesn't trigger a full re-init. */}
                            <div ref={canvasRef} className="w-full h-full"
                                style={{display: viewMode === 'vnc' ? 'block' : 'none'}} />
                        </div>
                    </div>
                </div>
            );
        }

        // LW: Feb 2026 - Corporate Node Detail View (experimental)
        // ── In-band hardware monitoring panel (#609) ──────────────────────────
        // Self-contained: does its own consent + hardware fetch, renders the
        // mandatory compliance-warning modal (text is server-versioned so the
        // audit record references an exact version), offers the one-click
        // ipmitool install, and shows the sensor/power/FRU/event rollup. Dropped
        // into both the corporate node-detail (a 'hardware' tab) and the default
        // NodeModal. Theme-adaptive via var(--color-text) + a shared status palette.
        function HardwareMonitoringPanel({ clusterId, node, t, addToast, getAuthHeaders, onCrState }) {
            const { language } = useTranslation();   // request + record the localized warning (#609 phase 2)
            // both consents are this instance's own settings: no standby saves them (#625)
            const { haStandby } = useAuth();
            const [consent, setConsent] = useState(null);   // {enabled, warning, current_version, acknowledged_by, acknowledged_at, ack_lang}
            const [hw, setHw] = useState(null);              // {available, health, sensors, chassis, power_w, fru, events} | {error}
            const [loading, setLoading] = useState(true);
            const [showWarn, setShowWarn] = useState(false);
            const [ackChecked, setAckChecked] = useState(false);
            const [enabling, setEnabling] = useState(false);
            const [installing, setInstalling] = useState(false);
            const [delayLeft, setDelayLeft] = useState(0);   // countdown for warning.require_delay_seconds (Redfish phase uses >0)
            // #609 phase 3 — out-of-band Redfish consent + per-node BMC endpoint
            const [rfConsent, setRfConsent] = useState(null);
            const [showRfWarn, setShowRfWarn] = useState(false);
            const [rfAck, setRfAck] = useState(false);
            const [rfEnabling, setRfEnabling] = useState(false);
            const [rfDelayLeft, setRfDelayLeft] = useState(0);
            const [bmc, setBmc] = useState(null);           // {configured, host, user, verify_ssl}
            const [bmcForm, setBmcForm] = useState({ host: '', user: '', password: '', verify_ssl: false });
            const [bmcSaving, setBmcSaving] = useState(false);
            const [bmcTesting, setBmcTesting] = useState(false);
            const [bmcTest, setBmcTest] = useState(null);   // {available, health, reason}

            const hwFetch = async (url, opts = {}) => {
                try { return await fetch(url, { ...opts, credentials: 'include', headers: { ...opts.headers, ...getAuthHeaders() } }); }
                catch (e) { console.error(e); return null; }
            };

            // LW Nov 2026 - Corporate Redesigned hands onCrState down and gets the panel in its own tokens and buttons;
            // every read, write and dialog stays the same
            const cr = !!onCrState;
            const statusColor = (s) => (cr
                ? (s === 'critical' ? 'var(--cr-error)' : s === 'warning' ? 'var(--cr-warning)' : s === 'ok' ? 'var(--cr-success)' : 'var(--cr-text-secondary)')
                : (s === 'critical' ? '#f54f47' : s === 'warning' ? '#efc006' : s === 'ok' ? '#60b515' : '#8b98a5'));
            const crBtn = (kind, classic, style) => (cr ? { className: `cr-btn cr-btn-${kind}` } : { className: classic, style });

            const loadConsent = async () => {
                const r = await hwFetch(`${API_URL}/hardware-monitoring/consent?lang=${encodeURIComponent(language || 'en')}`);
                if (r && r.ok) { const c = await r.json(); setConsent(c); return c; }
                return null;
            };
            const loadHw = async () => {
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/hardware`);
                if (!r) { setHw({ error: t('hwReadFailed') || 'Failed to read hardware' }); return; }
                const body = await r.json().catch(() => ({}));
                if (r.status === 403 && body.code === 'CONSENT_REQUIRED') { setHw(null); }
                else if (r.ok) { setHw(body); }
                else { setHw({ error: body.error || (t('hwReadFailed') || 'Failed to read hardware') }); }
            };
            const refresh = async () => {
                setLoading(true);
                const c = await loadConsent();
                if (c && c.enabled) await loadHw();
                setLoading(false);
            };
            useEffect(() => { refresh(); }, [clusterId, node, language]);   // re-fetch localized warning on language switch
            // LW Nov 2026 - Corporate Redesigned shows these rows in its own sensor table (CrNodeHardware).
            // What was read stays with the view when the tab is left (the Summary judges from it, with its age)
            useEffect(() => {
                if (onCrState) onCrState({ node, loading, consent: consent ? !!consent.enabled : null, hw, at: Date.now() });
            }, [onCrState, node, loading, consent, hw]);

            const openWarn = () => {
                setAckChecked(false);
                setDelayLeft((consent && consent.warning && consent.warning.require_delay_seconds) || 0);
                setShowWarn(true);
            };
            useEffect(() => {
                if (!showWarn || delayLeft <= 0) return;
                const iv = setInterval(() => setDelayLeft(x => x <= 1 ? 0 : x - 1), 1000);
                return () => clearInterval(iv);
            }, [showWarn, delayLeft]);

            const enable = async () => {
                setEnabling(true);
                const r = await hwFetch(`${API_URL}/hardware-monitoring/consent`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ acknowledge: true, ack_version: consent && consent.current_version, lang: language || 'en' })
                });
                if (r && r.ok) { addToast(t('hwEnabled') || 'Hardware monitoring enabled', 'success'); setShowWarn(false); await refresh(); }
                else { const e = r ? await r.json().catch(() => ({})) : {}; addToast(e.error || (t('error') || 'Error'), 'error'); }
                setEnabling(false);
            };
            const install = async () => {
                setInstalling(true);
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/hardware/ipmitool/install`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ nodes: [node] })
                });
                const body = r ? await r.json().catch(() => ({})) : {};
                if (r && r.ok && body.success) { addToast(t('hwInstallDone') || 'ipmitool installed', 'success'); await loadHw(); }
                else {
                    const detail = (body.results && body.results[0] && body.results[0].error) || body.error;
                    addToast(detail || (t('hwInstallFailed') || 'ipmitool install failed'), 'error');
                }
                setInstalling(false);
            };

            // #609 phase 3 — out-of-band Redfish consent + per-node BMC endpoint
            const loadBmc = async () => {
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/bmc-endpoint`);
                if (r && r.ok) {
                    const b = await r.json();
                    setBmc(b);
                    if (b.configured) setBmcForm({ host: b.host || '', user: b.user || '', password: '********', verify_ssl: !!b.verify_ssl });
                    else setBmcForm({ host: '', user: '', password: '', verify_ssl: false });
                } else if (r) {
                    // LW Dec 2026 - linked mode: the BMC of another site's node is set at that site,
                    // which refuses it here; its sentence stands in place of an empty form
                    const b = await r.json().catch(() => null);
                    if (b && b.code === 'FED_RELAY_RULE') setBmc({ refused: String(b.error || '') });
                }
            };
            const loadRfConsent = async () => {
                const r = await hwFetch(`${API_URL}/hardware-monitoring/redfish-consent?lang=${encodeURIComponent(language || 'en')}`);
                if (r && r.ok) { const c = await r.json(); setRfConsent(c); if (c.enabled) loadBmc(); return c; }
                return null;
            };
            useEffect(() => { loadRfConsent(); }, [clusterId, node, language]);
            const openRfWarn = () => {
                setRfAck(false);
                setRfDelayLeft((rfConsent && rfConsent.warning && rfConsent.warning.require_delay_seconds) || 0);
                setShowRfWarn(true);
            };
            useEffect(() => {
                if (!showRfWarn || rfDelayLeft <= 0) return;
                const iv = setInterval(() => setRfDelayLeft(x => x <= 1 ? 0 : x - 1), 1000);
                return () => clearInterval(iv);
            }, [showRfWarn, rfDelayLeft]);
            const enableRedfish = async () => {
                setRfEnabling(true);
                const r = await hwFetch(`${API_URL}/hardware-monitoring/redfish-consent`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ acknowledge: true, ack_version: rfConsent && rfConsent.current_version, lang: language || 'en' })
                });
                if (r && r.ok) { addToast(t('hwEnabled') || 'Enabled', 'success'); setShowRfWarn(false); await loadRfConsent(); }
                else { const e = r ? await r.json().catch(() => ({})) : {}; addToast(e.error || (t('error') || 'Error'), 'error'); }
                setRfEnabling(false);
            };
            const saveBmc = async () => {
                setBmcSaving(true);
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/bmc-endpoint`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(bmcForm)
                });
                if (r && r.ok) { addToast(t('bmcSaved') || 'BMC endpoint saved', 'success'); await loadBmc(); await refresh(); }
                else { const e = r ? await r.json().catch(() => ({})) : {}; addToast(e.error || (t('error') || 'Error'), 'error'); }
                setBmcSaving(false);
            };
            const testBmc = async () => {
                setBmcTesting(true); setBmcTest(null);
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/bmc-endpoint/test`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(bmcForm)
                });
                setBmcTest(r ? await r.json().catch(() => ({ available: false, reason: 'error' })) : { available: false, reason: 'no response' });
                setBmcTesting(false);
            };
            const removeBmc = async () => {
                const r = await hwFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/bmc-endpoint`, { method: 'DELETE' });
                if (r && r.ok) { addToast(t('bmcRemoved') || 'BMC endpoint removed', 'success'); setBmc(null); setBmcForm({ host: '', user: '', password: '', verify_ssl: false }); setBmcTest(null); await refresh(); }
            };

            const w = consent && consent.warning;
            const rw = rfConsent && rfConsent.warning;
            const inputStyle = cr ? { background: 'var(--cr-bg-sunken)', border: '1px solid var(--cr-border-primary)', color: 'var(--cr-text-primary)', borderRadius: 3 }
                : { background: 'rgba(0,0,0,0.25)', border: '1px solid rgba(255,255,255,0.12)', color: 'var(--color-text, #e9ecef)' };
            const ipmitoolMissing = hw && hw.available === false && /ipmitool/i.test(hw.reason || '');
            const card = cr ? { border: '1px solid var(--cr-border-secondary)', background: 'var(--cr-bg-panel)', borderRadius: 3 }
                : { border: '1px solid rgba(255,255,255,0.10)', background: 'rgba(255,255,255,0.02)' };
            const cardHead = cr ? { padding: '8px 12px', background: 'var(--cr-bg-sunken)', borderBottom: '1px solid var(--cr-border-secondary)' }
                : { padding: '8px 12px', background: 'rgba(255,255,255,0.04)', borderBottom: '1px solid rgba(255,255,255,0.10)' };
            const txt = cr ? { color: 'var(--cr-text-primary)' } : { color: 'var(--color-text, #e9ecef)' };
            const sub = cr ? { color: 'var(--cr-text-secondary)' } : { color: 'var(--corp-text-secondary, #adbbc4)' };
            const healthWord = (h) => (h === 'ok' ? (t('healthy') || 'Healthy') : h === 'warning' ? (t('warning') || 'Warning') : (t('critical') || 'Critical'));

            if (loading) {
                return (<div className="flex items-center justify-center h-32"><Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} /></div>);
            }

            return (
                <div className="space-y-4">
                    {/* Feature disabled → mandatory consent gate */}
                    {consent && !consent.enabled && (
                        <div style={card}>
                            <div style={cardHead}><span className="text-[13px] font-medium" style={txt}>{t('hardwareMonitoring') || 'Hardware Monitoring'}</span></div>
                            <div className="p-4 space-y-3">
                                <p className="text-[13px]" style={sub}>{t('hardwareMonitoringDisabledDesc') || 'In-band hardware monitoring (IPMI) is not enabled. It reads sensors, power, inventory and the hardware event log directly on the node — credential-free, read-only.'}</p>
                                {haStandby ? <HaSettingsOnActive own /> : (
                                <button onClick={openWarn}
                                    {...crBtn('primary', 'px-3 py-1.5 text-sm rounded flex items-center gap-1.5', {background: '#49afd9', color: '#08131b'})}>
                                    <Icons.Cpu className="w-3.5 h-3.5" />{t('enableHardwareMonitoring') || 'Enable hardware monitoring'}
                                </button>
                                )}
                            </div>
                        </div>
                    )}

                    {/* Enabled → data / install / reason */}
                    {consent && consent.enabled && (
                        <React.Fragment>
                            {/* header row: health + refresh + enabled-by */}
                            <div className="flex items-center justify-between flex-wrap gap-2">
                                <div className="flex items-center gap-2">
                                    <span className="text-[13px] font-medium" style={txt}>{t('hardwareMonitoring') || 'Hardware Monitoring'}</span>
                                    {cr && hw && hw.available && hw.health && (
                                        <span data-cr-nh-ib-health={hw.health}>
                                            <CrBadge tone={hw.health === 'ok' ? 'success' : hw.health === 'warning' ? 'warning' : 'error'}>{healthWord(hw.health)}</CrBadge>
                                        </span>
                                    )}
                                    {!cr && hw && hw.available && hw.health && (
                                        <span className="px-2 py-0.5 rounded text-xs flex items-center gap-1.5"
                                            style={{background: statusColor(hw.health) + '22', color: statusColor(hw.health)}}>
                                            <span className="w-2 h-2 rounded-full" style={{background: statusColor(hw.health)}}></span>
                                            {hw.health === 'ok' ? (t('healthy') || 'Healthy') : hw.health === 'warning' ? (t('warning') || 'Warning') : (t('critical') || 'Critical')}
                                        </span>
                                    )}
                                </div>
                                <div className="flex items-center gap-3">
                                    {consent.acknowledged_by && <span className="text-[11px]" style={sub}>{t('hwEnabledBy') || 'Enabled by'} {consent.acknowledged_by}</span>}
                                    {cr
                                        ? <CrButton icon={<Icons.RotateCw />} onClick={refresh} data-cr-nh-ib-refresh="">{t('refresh')}</CrButton>
                                        : <button onClick={refresh} className="text-[12px] flex items-center gap-1" style={{color: '#49afd9'}}><Icons.RotateCw className="w-3 h-3" />{t('refresh') || 'Refresh'}</button>}
                                </div>
                            </div>

                            {/* MK Aug 2026 (#686) — surface WHAT drove a Critical/Warning rollup so it
                                isn't a red badge over a list of green sensors. */}
                            {hw && hw.available && (hw.health === 'critical' || hw.health === 'warning') && Array.isArray(hw.health_reasons) && hw.health_reasons.length > 0 && (
                                <div className="flex items-start gap-1.5 text-[12px]" style={sub}>
                                    <Icons.AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" style={{color: statusColor(hw.health)}} />
                                    <span>
                                        {cr ? t('crNhIbCause') : (t('hwHealthCause') || 'Contributing')}:{' '}
                                        {hw.health_reasons.map((r, i) => (
                                            <span key={i}>
                                                <span style={{color: statusColor(r.severity)}}>{r.label}</span>
                                                {r.source === 'event' ? ' (SEL)' : r.source === 'system' ? ' (system health)' : ''}
                                                {i < hw.health_reasons.length - 1 ? ', ' : ''}
                                            </span>
                                        ))}
                                    </span>
                                </div>
                            )}

                            {/* ipmitool missing → install */}
                            {ipmitoolMissing && (
                                <div style={card}>
                                    <div className="p-4 space-y-3">
                                        <p className="text-[13px]" style={sub}>{t('hwIpmitoolMissing') || 'ipmitool is not installed on this node.'}</p>
                                        <div className="border rounded p-2 text-[11px]" style={{borderColor: 'rgba(239,192,6,0.3)', background: 'rgba(239,192,6,0.05)', color: '#efc006'}}>
                                            {t('hwInstallHint') || 'PegaProx will run apt-get install ipmitool on the node and may load the IPMI kernel modules. Read-only, local IPMI only.'}
                                        </div>
                                        <button onClick={install} disabled={installing}
                                            {...crBtn('primary', 'px-3 py-1.5 text-sm rounded flex items-center gap-1.5 disabled:opacity-50', {background: '#49afd9', color: '#08131b'})}>
                                            {installing ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Download className="w-3.5 h-3.5" />}
                                            {installing ? (t('hwInstalling') || 'Installing…') : (t('hwInstallIpmitool') || 'Install ipmitool')}
                                        </button>
                                    </div>
                                </div>
                            )}

                            {/* other unavailable reason (no BMC, unreachable, …) */}
                            {hw && hw.available === false && !ipmitoolMissing && (
                                <div style={card}><div className="p-4"><p className="text-[13px]" style={sub}>{hw.reason || hw.error || (t('hwNoData') || 'No hardware data available')}</p></div></div>
                            )}

                            {/* available → sensors / power / FRU / events */}
                            {hw && hw.available && (
                                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                    {/* System info (FRU) + power */}
                                    <div style={card}>
                                        <div style={cardHead}><span className="text-[13px] font-medium" style={txt}>{t('hwSystemInfo') || 'System Information'}</span></div>
                                        {cr ? (
                                            <div className="cr-nh-ib-kv">
                                                <CrNcKv id="hw-fru" rows={[
                                                    { k: 'manufacturer', label: t('manufacturer'), value: hw.fru && hw.fru.manufacturer },
                                                    { k: 'product', label: t('product'), value: hw.fru && hw.fru.product },
                                                    { k: 'serial', label: t('serialNumber'), value: hw.fru && hw.fru.serial, mono: true },
                                                    { k: 'part', label: t('partNumber'), value: hw.fru && hw.fru.part },
                                                    { k: 'power', label: t('powerDraw'), value: typeof hw.power_w === 'number' ? `${hw.power_w} W` : '' },
                                                    { k: 'intrusion', label: t('chassisIntrusion'), value: hw.chassis && hw.chassis.intrusion },
                                                ]} />
                                            </div>
                                        ) : (
                                        <table className="w-full text-[12px]"><tbody>
                                            {hw.fru && hw.fru.manufacturer && <tr><td className="px-3 py-1.5" style={sub}>{t('manufacturer') || 'Manufacturer'}</td><td className="px-3 py-1.5" style={txt}>{hw.fru.manufacturer}</td></tr>}
                                            {hw.fru && hw.fru.product && <tr><td className="px-3 py-1.5" style={sub}>{t('product') || 'Product'}</td><td className="px-3 py-1.5" style={txt}>{hw.fru.product}</td></tr>}
                                            {hw.fru && hw.fru.serial && <tr><td className="px-3 py-1.5" style={sub}>{t('serialNumber') || 'Serial'}</td><td className="px-3 py-1.5" style={{...txt, fontFamily: 'monospace'}}>{hw.fru.serial}</td></tr>}
                                            {hw.fru && hw.fru.part && <tr><td className="px-3 py-1.5" style={sub}>{t('partNumber') || 'Part No.'}</td><td className="px-3 py-1.5" style={txt}>{hw.fru.part}</td></tr>}
                                            {typeof hw.power_w === 'number' && <tr><td className="px-3 py-1.5" style={sub}>{t('powerDraw') || 'Power draw'}</td><td className="px-3 py-1.5" style={txt}>{hw.power_w} W</td></tr>}
                                            {hw.chassis && hw.chassis.intrusion && <tr><td className="px-3 py-1.5" style={sub}>{t('chassisIntrusion') || 'Chassis intrusion'}</td><td className="px-3 py-1.5" style={txt}>{hw.chassis.intrusion}</td></tr>}
                                        </tbody></table>
                                        )}
                                    </div>

                                    {/* Sensors */}
                                    {!onCrState && (
                                    <div style={card}>
                                        <div style={cardHead}><span className="text-[13px] font-medium" style={txt}>{t('hwSensors') || 'Sensors'} {hw.sensors ? `(${hw.sensors.length})` : ''}</span></div>
                                        <div className="max-h-72 overflow-y-auto">
                                            <table className="w-full text-[12px]"><tbody>
                                                {(hw.sensors || []).map((s, i) => (
                                                    <tr key={i}>
                                                        <td className="px-3 py-1" style={sub}>{s.name}</td>
                                                        <td className="px-3 py-1 text-right" style={txt}>{s.reading || (s.value != null ? `${s.value} ${s.unit || ''}` : '-')}</td>
                                                        <td className="px-2 py-1"><span className="inline-block w-2 h-2 rounded-full" style={{background: statusColor(s.status)}} title={s.status}></span></td>
                                                    </tr>
                                                ))}
                                                {(!hw.sensors || hw.sensors.length === 0) && <tr><td className="px-3 py-2" style={sub}>{t('hwNoData') || 'No sensor data'}</td></tr>}
                                            </tbody></table>
                                        </div>
                                    </div>
                                    )}

                                    {/* Event log (SEL) */}
                                    {hw.events && hw.events.length > 0 && (
                                        <div style={card} className={cr ? undefined : 'lg:col-span-2'}>
                                            <div style={cardHead}><span className="text-[13px] font-medium" style={txt}>{t('hwEventLog') || 'Hardware event log (SEL)'} ({hw.events.length})</span></div>
                                            <div className="max-h-64 overflow-y-auto">
                                                <table className={cr ? 'corp-datagrid cr-table cr-nn-table' : 'w-full text-[12px]'}><tbody>
                                                    {hw.events.map((e, i) => (
                                                        <tr key={i}>
                                                            <td className="px-2 py-1"><span className="inline-block w-2 h-2 rounded-full" style={{background: statusColor(e.severity)}} title={e.severity}></span></td>
                                                            <td className="px-3 py-1 whitespace-nowrap" style={sub}>{e.time}</td>
                                                            <td className="px-3 py-1" style={txt}>{e.sensor}</td>
                                                            <td className="px-3 py-1" style={txt}>{e.description}</td>
                                                        </tr>
                                                    ))}
                                                </tbody></table>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}
                        </React.Fragment>
                    )}

                    {/* Out-of-band Redfish (#609 phase 3) — separate, sharper opt-in */}
                    {rfConsent && (
                        <div style={card}>
                            <div style={cardHead}><span className="text-[13px] font-medium" style={txt}>{t('redfishOob') || 'Out-of-band (Redfish)'}</span></div>
                            <div className="p-4 space-y-3">
                                {!rfConsent.enabled && (
                                    <React.Fragment>
                                        <p className="text-[13px]" style={sub}>{t('redfishOobDesc') || 'Read hardware health over the management network via the BMC Redfish API — a credential-based, out-of-band fallback when in-band IPMI is unavailable.'}</p>
                                        {haStandby ? <HaSettingsOnActive own /> : (
                                        <button onClick={openRfWarn} {...crBtn('default', 'px-3 py-1.5 text-sm rounded flex items-center gap-1.5', {background: '#efc006', color: '#08131b'})}>
                                            <Icons.Server className="w-3.5 h-3.5" />{t('enableRedfish') || 'Enable out-of-band monitoring'}
                                        </button>
                                        )}
                                    </React.Fragment>
                                )}
                                {rfConsent.enabled && bmc && bmc.refused && (
                                    <p className="text-[12px]" style={sub} data-bmc-refused>{bmc.refused}</p>
                                )}
                                {rfConsent.enabled && !(bmc && bmc.refused) && (
                                    <div className="space-y-2">
                                        <p className="text-[12px]" style={sub}>{t('redfishBmcHint') || 'BMC endpoint for this node. The password is stored encrypted and never shown again.'}</p>
                                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                            <label className="text-[11px] block" style={sub}>{t('bmcHost') || 'BMC host / IP'}
                                                <input value={bmcForm.host} onChange={e => setBmcForm(f => ({ ...f, host: e.target.value }))} placeholder="10.0.0.10" className="w-full mt-0.5 px-2 py-1 text-[12px] rounded" style={inputStyle} />
                                            </label>
                                            <label className="text-[11px] block" style={sub}>{t('bmcUser') || 'BMC user'}
                                                <input value={bmcForm.user} onChange={e => setBmcForm(f => ({ ...f, user: e.target.value }))} autoComplete="off" className="w-full mt-0.5 px-2 py-1 text-[12px] rounded" style={inputStyle} />
                                            </label>
                                            <label className="text-[11px] block" style={sub}>{t('bmcPassword') || 'BMC password'}
                                                <input type="password" value={bmcForm.password} onChange={e => setBmcForm(f => ({ ...f, password: e.target.value }))} autoComplete="new-password" className="w-full mt-0.5 px-2 py-1 text-[12px] rounded" style={inputStyle} />
                                            </label>
                                            <label className="flex items-center gap-2 text-[11px] mt-4 cursor-pointer" style={sub}>
                                                <input type="checkbox" checked={bmcForm.verify_ssl} onChange={e => setBmcForm(f => ({ ...f, verify_ssl: e.target.checked }))} />
                                                {t('bmcVerifySsl') || 'Verify TLS certificate'}
                                            </label>
                                        </div>
                                        {bmcTest && (
                                            <div className="text-[12px] flex items-center gap-1.5" style={{ color: bmcTest.available ? '#60b515' : '#f54f47' }}>
                                                <span className="w-2 h-2 rounded-full" style={{ background: bmcTest.available ? '#60b515' : '#f54f47' }}></span>
                                                {bmcTest.available ? `${t('bmcTestOk') || 'Reachable'}${bmcTest.health ? ' — ' + bmcTest.health : ''}` : `${t('bmcTestFail') || 'Failed'}: ${bmcTest.reason || ''}`}
                                            </div>
                                        )}
                                        <div className="flex items-center gap-2">
                                            <button onClick={saveBmc} disabled={bmcSaving || !bmcForm.host} {...crBtn('primary', 'px-3 py-1.5 text-sm rounded flex items-center gap-1.5 disabled:opacity-50', { background: '#49afd9', color: '#08131b' })}>
                                                {bmcSaving ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Check className="w-3.5 h-3.5" />}{t('save') || 'Save'}
                                            </button>
                                            <button onClick={testBmc} disabled={bmcTesting || !bmcForm.host} {...crBtn('default', 'px-3 py-1.5 text-sm rounded flex items-center gap-1.5 disabled:opacity-50', { border: '1px solid rgba(255,255,255,0.2)', color: 'var(--color-text, #e9ecef)' })}>
                                                {bmcTesting ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Activity className="w-3.5 h-3.5" />}{t('bmcTest') || 'Test'}
                                            </button>
                                            {bmc && bmc.configured && <button onClick={removeBmc} {...crBtn('danger', 'px-3 py-1.5 text-sm', { color: '#f54f47' })}>{t('remove') || 'Remove'}</button>}
                                        </div>
                                    </div>
                                )}
                            </div>
                        </div>
                    )}

                    {/* Mandatory compliance-warning modal (server-versioned text) */}
                    {showWarn && w && (
                        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => !enabling && setShowWarn(false)}>
                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-5 w-full max-w-lg max-h-[90vh] overflow-y-auto" style={{background: 'var(--corp-card-bg, #1a2733)'}} onClick={e => e.stopPropagation()}>
                                <h3 className="text-base font-semibold mb-1 flex items-center gap-2" style={txt}>
                                    <Icons.AlertTriangle className="w-4 h-4" style={{color: '#efc006'}} />
                                    {w.title || (t('enableHardwareMonitoring') || 'Enable hardware monitoring')}
                                </h3>
                                {w.summary && <p className="text-xs mb-3" style={sub}>{w.summary}</p>}
                                {Array.isArray(w.points) && (
                                    <ul className="text-[12px] space-y-1.5 mb-3 list-disc pl-5" style={sub}>
                                        {w.points.map((p, i) => <li key={i}>{p}</li>)}
                                    </ul>
                                )}
                                {w.compliance_note && (
                                    <div className="border rounded p-2 mb-3 text-[11px]" style={{borderColor: 'rgba(239,192,6,0.3)', background: 'rgba(239,192,6,0.05)', color: '#efc006'}}>
                                        {w.compliance_note}
                                    </div>
                                )}
                                <label className="flex items-start gap-2 text-[12px] mb-4 cursor-pointer" style={txt}>
                                    <input type="checkbox" className="mt-0.5" checked={ackChecked} onChange={e => setAckChecked(e.target.checked)} />
                                    <span>{w.confirm_label || (t('hwConfirmDefault') || 'I understand and accept responsibility for enabling this')}</span>
                                </label>
                                <div className="flex justify-end gap-2">
                                    <button onClick={() => setShowWarn(false)} disabled={enabling} className="px-3 py-1.5 text-sm" style={sub}>{t('cancel') || 'Cancel'}</button>
                                    <button onClick={enable} disabled={enabling || !ackChecked || delayLeft > 0}
                                        className="px-3 py-1.5 text-sm rounded flex items-center gap-1.5 disabled:opacity-50"
                                        style={{background: '#49afd9', color: '#08131b'}}>
                                        {enabling ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Check className="w-3.5 h-3.5" />}
                                        {delayLeft > 0 ? `${t('hwEnable') || 'Enable'} (${delayLeft})` : (t('hwEnable') || 'Enable')}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* Out-of-band Redfish warning modal — sharper, with the enforced delay */}
                    {showRfWarn && rw && (
                        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4" onClick={() => !rfEnabling && setShowRfWarn(false)}>
                            <div className="bg-proxmox-card border border-proxmox-border rounded-xl p-5 w-full max-w-lg max-h-[90vh] overflow-y-auto" style={{background: 'var(--corp-card-bg, #1a2733)'}} onClick={e => e.stopPropagation()}>
                                <h3 className="text-base font-semibold mb-1 flex items-center gap-2" style={txt}>
                                    <Icons.AlertTriangle className="w-4 h-4" style={{color: '#f54f47'}} />
                                    {rw.title || (t('enableRedfish') || 'Enable out-of-band monitoring')}
                                </h3>
                                {rw.summary && <p className="text-xs mb-3" style={sub}>{rw.summary}</p>}
                                {Array.isArray(rw.points) && (
                                    <ul className="text-[12px] space-y-1.5 mb-3 list-disc pl-5" style={sub}>
                                        {rw.points.map((p, i) => <li key={i}>{p}</li>)}
                                    </ul>
                                )}
                                {rw.compliance_note && (
                                    <div className="border rounded p-2 mb-3 text-[11px]" style={{borderColor: 'rgba(245,79,71,0.3)', background: 'rgba(245,79,71,0.06)', color: '#f88'}}>
                                        {rw.compliance_note}
                                    </div>
                                )}
                                <label className="flex items-start gap-2 text-[12px] mb-4 cursor-pointer" style={txt}>
                                    <input type="checkbox" className="mt-0.5" checked={rfAck} onChange={e => setRfAck(e.target.checked)} />
                                    <span>{rw.confirm_label || (t('hwConfirmDefault') || 'I understand and accept responsibility for enabling this')}</span>
                                </label>
                                <div className="flex justify-end gap-2">
                                    <button onClick={() => setShowRfWarn(false)} disabled={rfEnabling} className="px-3 py-1.5 text-sm" style={sub}>{t('cancel') || 'Cancel'}</button>
                                    <button onClick={enableRedfish} disabled={rfEnabling || !rfAck || rfDelayLeft > 0}
                                        className="px-3 py-1.5 text-sm rounded flex items-center gap-1.5 disabled:opacity-50"
                                        style={{background: '#49afd9', color: '#08131b'}}>
                                        {rfEnabling ? <Icons.RotateCw className="w-3.5 h-3.5 animate-spin" /> : <Icons.Check className="w-3.5 h-3.5" />}
                                        {rfDelayLeft > 0 ? `${t('hwEnable') || 'Enable'} (${rfDelayLeft})` : (t('hwEnable') || 'Enable')}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            );
        }

        function CorporateNodeDetailView({ node, clusterId, clusterHost, clusterName, nodeUiSuffix, clusterMetrics, clusterResources, onBack, onOpenNodeConfig, onMaintenanceToggle, onNodeAction, onStartUpdate, onSelectVm, addToast, crKind }) {
            const { t } = useTranslation();
            const { getAuthHeaders, reverseProxyEnabled, haReadOnly, haConsolesElsewhere } = useAuth();
            const { isCorpRedesigned } = useLayout();
            // #625 v2 - a standby shows the node: no power, maintenance or update actions, no
            // shell, and the configure and hardware forms render disabled
            // A forwarding standby acts through the active again; the shell tab points
            // to the shell on the active on every standby that does not serve users
            const [activeDetailTab, setActiveDetailTab] = useState('summary');
            const [showActionsMenu, setShowActionsMenu] = useState(false);
            // LW Oct 2026 (#763, #954) - entering maintenance asks with the evacuation options
            const [showMaintConfirm, setShowMaintConfirm] = useState(false);
            const [maintOptions, setMaintOptions] = useState({});
            // LW Nov 2026 - Actions > Update asks first: the redesign with the Updates tab's dialog (row: what the last
            // check said of this node), classic with its node card's question (reboot: the box)
            const [updAsk, setUpdAsk] = useState(null);
            const [configSubTab, setConfigSubTab] = useState('network');
            const [zfsPool, setZfsPool] = useState(null);  // the ZFS pool shown in full
            const [monitorSubTab, setMonitorSubTab] = useState('performance');
            const [perfTimeframe, setPerfTimeframe] = useState('hour');
            const [loading, setLoading] = useState(false);
            const [data, setData] = useState({});
            // LW Oct 2026 (#828) - an answer belongs to the node it was asked for. navGen moves
            // on every node or cluster switch, slotSeq on every new request for one slot, so a
            // late answer for the previous node (or an older reload) never lands, and loading
            // only counts the requests that still matter
            const navGenRef = useRef(0);
            const slotSeqRef = useRef({});
            const inflightRef = useRef(new Set());
            const navKey = `${clusterId}/${node}`;
            const navKeyRef = useRef(navKey);
            navKeyRef.current = navKey;
            // LW: Feb 2026 - edit states for configure tab
            const [editingDns, setEditingDns] = useState(false);
            const [editingHosts, setEditingHosts] = useState(false);
            const [dnsForm, setDnsForm] = useState({});
            const [hostsForm, setHostsForm] = useState('');
            const [showCertUpload, setShowCertUpload] = useState(false);
            const [certForm, setCertForm] = useState({ cert: '', key: '', restart: true });
            const [saving, setSaving] = useState(false);
            const [nodeIp, setNodeIp] = useState('');
            // LW Nov 2026 - where /ip took the address from; a *_fallback is a stand-in, not the node's own
            const [nodeIpSource, setNodeIpSource] = useState('');
            // LW Nov 2026 - the redesign draws the in-band (BMC) rows with the other sensors: the panel hands up what it read
            const [crBmc, setCrBmc] = useState(null);
            const crHw = isCorpRedesigned && crKind === 'proxmox';
            // LW Dec 2026 - an Incus member (#542): summary, monitor and its guests. No node actions, no shell, no
            // configure or hardware tab: they need SSH or an API Incus does not have
            const crIncus = isCorpRedesigned && crKind === 'incus';
            // LW Dec 2026 - phase 2: and its storage pools, disks and networks as Incus reads them (cr_node.js); phase 3a its
            // journal and its shell over SSH (incusMemberSshTabs), its maintenance and its update in the Actions menu
            const crIncusSsh = crIncus ? incusMemberSshTabs(crKind) : [];
            const crIncusMaint = crIncus && incusCan({ cluster_type: crKind }, 'maintenance');
            const crIncusUpd = crIncus && incusCan({ cluster_type: crKind }, 'updates');
            // LW Dec 2026 - phase 4b: and the hardware Incus reports of it (cr_node.js), where the gate serves it
            const crIncusHw = crIncus && incusCan({ cluster_type: crKind }, 'hardware');
            // LW Dec 2026 - phase 4c: its DNS, /etc/hosts and time over SSH (cr_node.js), where the gate serves them
            const nodeTabs = crIncus ? ['summary', 'monitor', ...incusMemberTabs(crKind), ...crIncusSsh.filter(x => x === 'incus-system'),
                                        ...(crIncusHw ? ['incus-hardware'] : []),
                                        ...crIncusSsh.filter(x => x === 'incus-syslog'), 'vms', ...crIncusSsh.filter(x => x === 'shell')]
                : ['summary', 'monitor', 'configure', 'hardware', 'vms', 'shell', 'subscription'];
            // ... and keeps it until the view shows another node
            useEffect(() => { setCrBmc(null); setUpdAsk(null); }, [clusterId, node]);
            // LW Nov 2026 - unsaved edits of a configure card in the redesign: the cards report them, and a
            // sub tab, a node tab, Back or a click that leaves the view asks first (keep or discard).
            // Classic draws no such card, so every guard below goes straight on there
            const crRootRef = useRef(null);
            const crDirtyRef = useRef({});
            const [crDirty, setCrDirty] = useState(false);
            const [crLeave, setCrLeave] = useState(null);   // { go } while the question is open
            const [crCfgGen, setCrCfgGen] = useState(0);    // a discard draws the cards afresh
            const crOnDirty = useCallback((id, on) => {
                const d = crDirtyRef.current;
                if (on) d[id] = true; else delete d[id];
                setCrDirty(Object.keys(d).length > 0);
            }, []);
            const crIsDirty = () => crHw && Object.keys(crDirtyRef.current).length > 0;
            const crAsk = (go) => setCrLeave({ go });
            const crGuard = (go) => { if (crIsDirty()) crAsk(go); else go(); };
            const crDiscard = () => {
                const go = crLeave && crLeave.go;
                crDirtyRef.current = {};
                setCrDirty(false);
                setCrLeave(null);
                setShowCertUpload(false);
                setCertForm({ cert: '', key: '', restart: true });
                setCrCfgGen(g => g + 1);
                if (go) go();
            };
            useCrNcLeaveGuard(crHw && crDirty, crRootRef, crAsk);

            const metrics = clusterMetrics?.[node] || {};
            const nodeOnline = metrics.status !== 'offline';
            const isMaint = metrics.maintenance_mode;
            const proxmoxUrl = crIncus ? null : getNodeProxmoxUrl(nodeIp, node, nodeUiSuffix);

            const authFetch = async (url, opts = {}) => {
                try { return await fetch(url, { ...opts, credentials: 'include', headers: { ...opts.headers, ...getAuthHeaders() } }); }
                catch(e) { console.error(e); return null; }
            };

            // LW Nov 2026 - Corporate Redesigned draws the answer as crPfPrep (cr_perf.js) reads it: an {error}
            // of the route is a failed read, the XCP-ng wrapper unwrapped, a time without snapshots a gap
            const crPerf = useMemo(() => (isCorpRedesigned ? crPfPrep(data.performance, crKind) : undefined),
                                   [isCorpRedesigned, data.performance, crKind]);
            const crPerfPrep = (d) => (isCorpRedesigned ? crPfPrep(d, crKind) : d);
            // LW Oct 2026 - the performance charts zoom together, finer data for a narrow range
            const perfZoom = useChartZoom({
                preset: perfTimeframe, loaded: isCorpRedesigned ? crPerf : data.performance, resetKey: navKey,
                loadPreset: tf => authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/rrddata?timeframe=${tf}`)
                    .then(r => r?.ok ? r.json() : null).then(crPerfPrep),
                loadRange: (from, to) => authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/metrics-history?from=${Math.floor(from)}&to=${Math.ceil(to)}`)
                    .then(r => r?.ok ? r.json() : null).then(crPerfPrep),
            });
            const perfNet = perfZoom.source('net_in', 'net_out');

            // LW: Feb 2026 - save handler for configure tab edits
            // LW Nov 2026 - it answers whether the write went through, so the redesign keeps an edit open after a refusal
            const handleSave = async (endpoint, payload, successMsg, method) => {
                setSaving(true);
                let ok = false;
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/${endpoint}`, {
                        method: method || 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(payload)
                    });
                    if (res && res.ok) {
                        ok = true;
                        addToast(successMsg, 'success');
                        // Reload relevant data
                        if (endpoint.includes('dns') || endpoint.includes('hosts') || endpoint.includes('time') || endpoint.includes('certificates') || endpoint.includes('syslog')) loadTabData('system');
                        else if (endpoint.includes('disk')) loadTabData('disks');
                        else if (endpoint.includes('repo')) loadTabData('repos');
                        else if (endpoint.includes('network')) loadTabData('network');
                    } else {
                        const err = res ? await res.json().catch(() => ({})) : {};
                        addToast(err.error || 'Error', 'error');
                    }
                } catch (e) { addToast('Error', 'error'); }
                setSaving(false);
                return ok;
            };

            // LW Nov 2026 - the delete of one interface, from the classic table and from the redesign
            const deleteNetIface = async (iface) => {
                if (!confirm(`${t('delete')} ${iface.iface}?`)) return;
                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network/${iface.iface}`, { method: 'DELETE' });
                addToast(res && res.ok ? `${iface.iface} ${t('deleted')}` : 'Error', res && res.ok ? 'success' : 'error'); loadTabData('network');
            };

            // LW Nov 2026 - the repos route sends name / enabled / uri in lower case (settings.py
            // get_node_repos); read as Enabled every repo was off and the button always enabled
            const handleRepoToggle = async (repo) => {
                const payload = { enabled: !repo.enabled };
                if (repo.is_other) { payload.file = repo.file; payload.index = repo.index; payload.name = repo.name; }
                return handleSave(`repos/${repo.id || repo.index}`, payload, repo.enabled ? 'Repository disabled' : 'Repository enabled');
            };

            // LW Nov 2026 - apt update of the node, from the classic button and from the redesign
            const handleAptUpdate = async () => {
                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/repos/refresh`, { method: 'POST' });
                addToast(res && res.ok ? 'apt update started' : 'Error', res && res.ok ? 'success' : 'error');
                return !!(res && res.ok);
            };

            const handleCertUpload = async () => {
                setSaving(true);
                let ok = false;
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/certificates/custom`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ certificates: certForm.cert, key: certForm.key, restart: certForm.restart, force: true })
                    });
                    if (res && res.ok) { ok = true; addToast('Certificate uploaded', 'success'); setShowCertUpload(false); setCertForm({ cert: '', key: '', restart: true }); loadTabData('system'); }
                    else { const err = res ? await res.json().catch(() => ({})) : {}; addToast(err.error || 'Upload failed', 'error'); }
                } catch (e) { addToast('Upload failed', 'error'); }
                setSaving(false);
                return ok;
            };

            // LW Nov 2026 - back to the self-signed certificate, the classic dialog's request (pveproxy restarts)
            const handleCertRevert = async () => {
                setSaving(true);
                let ok = false;
                try {
                    const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/certificates/custom?restart=true`, { method: 'DELETE' });
                    if (res && res.ok) { ok = true; addToast(t('certDeleted') || 'Certificate deleted', 'success'); loadTabData('system'); }
                    else { const err = res ? await res.json().catch(() => ({})) : {}; addToast(err.error || t('deleteFailed') || 'Delete failed', 'error'); }
                } catch (e) { addToast(t('connectionError'), 'error'); }
                setSaving(false);
                return ok;
            };

            const formatBytes = b => {
                if(!b) return '0 B';
                const k = 1024, sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
                const i = Math.floor(Math.log(b) / Math.log(k));
                return `${(b / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
            };

            const formatUptime = (s) => {
                if(!s) return '-';
                const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
                if(d > 0) return `${d}d ${h}h ${m}m`;
                if(h > 0) return `${h}h ${m}m`;
                return `${m}m`;
            };

            // Close actions menu on outside click
            useEffect(() => {
                if (!showActionsMenu) return;
                const close = () => setShowActionsMenu(false);
                document.addEventListener('click', close);
                return () => document.removeEventListener('click', close);
            }, [showActionsMenu]);

            // Fetch tab data
            const loadTabData = async (tab, tf) => {
                // a save that finished after the switch reloads its own node, not this one
                if (navKeyRef.current !== navKey) return;
                const gen = navGenRef.current;
                const seq = (slotSeqRef.current[tab] || 0) + 1;
                slotSeqRef.current[tab] = seq;
                const inflight = inflightRef.current;
                const token = {};
                inflight.add(token);
                setLoading(true);
                try {
                    const endpoints = {
                        summary: [`${API_URL}/clusters/${clusterId}/nodes/${node}/summary`],
                        performance: [`${API_URL}/clusters/${clusterId}/nodes/${node}/rrddata?timeframe=${tf || perfTimeframe}`],
                        tasks: [`${API_URL}/clusters/${clusterId}/nodes/${node}/tasks?limit=50`],
                        network: [`${API_URL}/clusters/${clusterId}/nodes/${node}/network`],
                        system: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/dns`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/hosts`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/time`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/syslog?limit=100`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/certificates`,
                            // LW Nov 2026 - nothing below reads these two; the redesign leaves them out, so a
                            // read after a Save does not wait for sensors over SSH
                            ...(crHw ? [] : [
                                `${API_URL}/clusters/${clusterId}/nodes/${node}/cluster-health`,
                                `${API_URL}/clusters/${clusterId}/nodes/${node}/sensors`,
                            ]),
                        ],
                        sensors: [  // #601 — dedicated load for the hardware tab (lm-sensors + temp history)
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/sensors`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/temperature-history`,
                        ],
                        disks: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/lvm`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/lvmthin`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/disks/zfs`,
                        ],
                        repos: [`${API_URL}/clusters/${clusterId}/nodes/${node}/repos`],
                        // LW Nov 2026 - Corporate Redesigned's Hardware tab lists the PCI devices (the route the guest passthrough reads)
                        pci: [`${API_URL}/clusters/${clusterId}/nodes/${node}/hardware/pci`],
                        subscription: [`${API_URL}/clusters/${clusterId}/nodes/${node}/subscription`],
                        ceph: [
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/status`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/osd`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/mon`,
                            `${API_URL}/clusters/${clusterId}/nodes/${node}/ceph/pool`,
                        ],
                    };
                    const urls = endpoints[tab] || [];
                    if (urls.length === 0) return;
                    // LW Nov 2026 - the redesign keeps why a sensors, disks or tasks read failed (crNdRead, cr_node.js)
                    // LW Nov 2026 (#1218) - Ceph always: the classic view says a refusal too, not "not configured"
                    const crKeep = (crHw && (tab === 'sensors' || tab === 'disks' || tab === 'system' || tab === 'repos' || tab === 'subscription' || tab === 'pci')) || (isCorpRedesigned && tab === 'tasks') || tab === 'ceph';
                    const results = await Promise.all(urls.map(u => u.endsWith('/dns')
                        ? authFetch(u).then(readNodeDns)
                        : crKeep ? authFetch(u).then(crNdRead)
                        : authFetch(u).then(r => r && r.ok ? r.json() : null).catch(() => null)));
                    if (gen !== navGenRef.current || navKeyRef.current !== navKey || slotSeqRef.current[tab] !== seq) return;
                    // NS: Feb 2026 - Use functional setData to avoid stale closure bugs
                    setData(prev => {
                        const newData = { ...prev };
                        if (tab === 'summary') newData.summary = results[0];
                        else if (tab === 'performance') newData.performance = results[0];
                        else if (tab === 'tasks') {
                            if (crKeep) newData.tasksRead = results[0];
                            newData.tasks = crKeep && crNdFail(results[0]) ? null : results[0];
                        }
                        else if (tab === 'network') newData.network = results[0];
                        else if (tab === 'system') {
                            // a failed read stays null, so the next visit to the tab asks again; the redesign
                            // keeps why the others failed and hands the classic fields what they had before
                            const got = crKeep ? results.map(x => (crNdFail(x) ? null : x)) : results;
                            if (crKeep) newData.sysFail = { hosts: crNdFail(results[1]), time: crNdFail(results[2]), syslog: crNdFail(results[3]), certificates: crNdFail(results[4]) };
                            newData.dns = results[0].dns;
                            newData.dnsError = results[0].dnsError;
                            newData.hosts = typeof got[1]?.data === 'string' ? got[1].data : null;
                            newData.time = got[2] || {};
                            newData.syslog = got[3] || [];
                            newData.certificates = got[4] || [];
                        }
                        else if (tab === 'sensors') {  // #601
                            if (crKeep) { newData.sensorsRead = results[0]; newData.sensorsAt = Date.now(); newData.tempsRead = results[1]; }
                            newData.sensors = (results[0] && Array.isArray(results[0].sensors)) ? results[0].sensors : null;
                            newData.tempHistory = (results[1] && Array.isArray(results[1].series)) ? results[1].series : null;
                        }
                        else if (tab === 'disks') {
                            // the tables below get null for a failed read, as before; the redesign keeps the reasons
                            const got = crKeep ? results.map(x => (crNdFail(x) ? null : x)) : results;
                            if (crKeep) newData.disksRead = results;
                            newData.disks = got[0] || [];
                            newData.lvm = nodeLvmVgs(got[1]);
                            newData.lvmthin = nodeThinPools(got[2]);
                            newData.zfs = got[3] || [];
                        }
                        else if (tab === 'repos') {
                            // LW Nov 2026 - the classic table gets what it had; the redesign keeps the answer or why it failed
                            const got = crKeep ? results.map(x => (crNdFail(x) ? null : x)) : results;
                            if (crKeep) newData.reposRead = results[0];
                            newData.repos = got[0]?.repositories || [];
                        }
                        else if (tab === 'pci') newData.pciRead = results[0];
                        else if (tab === 'subscription') {
                            // LW Nov 2026 - Corporate Redesigned keeps the answer or why it failed; the classic grid gets what it had
                            if (crKeep) newData.subscriptionRead = results[0];
                            newData.subscription = (crKeep && crNdFail(results[0]) ? null : results[0]) || {};
                        }
                        else if (tab === 'ceph') {
                            const got = crKeep ? results.map(x => (crNdFail(x) ? null : x)) : results;
                            if (crKeep) newData.cephRead = results;
                            newData.ceph = { status: got[0], osd: got[1] || [], mon: got[2] || [], pools: got[3] || [], available: got[0] !== null,
                                             denied: crNdFail(results[0])?.status === 403 };
                        }
                        return newData;
                    });
                } catch (e) { console.error(e); }
                finally {
                    inflight.delete(token);
                    if (inflight === inflightRef.current) setLoading(inflight.size > 0);
                }
            };

            // LW: Feb 2026 - reset data and load summary when node changes
            useEffect(() => {
                setData({}); setConfigSubTab('network'); setZfsPool(null); setMonitorSubTab('performance'); setActiveDetailTab('summary'); loadTabData('summary');
                return () => { navGenRef.current++; inflightRef.current = new Set(); };
            }, [clusterId, node]);

            useEffect(() => {
                let cancelled = false;
                setNodeIp('');
                setNodeIpSource('');
                // the address route reads the node over the PVE API; an Incus member has none of it
                if (crIncus) return () => { cancelled = true; };
                authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/ip`)
                    .then(r => r && r.ok ? r.json() : null)
                    .then(ipData => {
                        if (!cancelled) { setNodeIp(ipData?.ip || ''); setNodeIpSource(ipData?.source || ''); }
                    })
                    .catch(() => {
                        if (!cancelled) setNodeIp('');
                    });
                return () => { cancelled = true; };
            }, [clusterId, node]);

            // Load data when tab changes
            useEffect(() => {
                if (activeDetailTab === 'summary' && !data.summary) loadTabData('summary');
                else if (activeDetailTab === 'monitor') {
                    if (monitorSubTab === 'performance' && !data.performance) loadTabData('performance');
                    else if (monitorSubTab === 'tasks' && !data.tasks) loadTabData('tasks');
                }
                else if (activeDetailTab === 'configure') {
                    if (configSubTab === 'network' && !data.network) loadTabData('network');
                    // a failed DNS read (null) is asked again from its own tab only, the others wait for the first read
                    else if (['dns', 'hosts', 'time', 'certs', 'syslog'].includes(configSubTab) && (configSubTab === 'dns' ? !data.dns : data.dns === undefined)) loadTabData('system');
                    else if (['disks', 'lvm', 'lvmthin', 'zfs'].includes(configSubTab) && !data.disks) loadTabData('disks');
                    else if (configSubTab === 'repos' && !data.repos) loadTabData('repos');
                    else if (configSubTab === 'ceph' && !data.ceph) loadTabData('ceph');
                }
                else if (activeDetailTab === 'hardware' && data.sensors === undefined) loadTabData('sensors');  // #601
                else if (activeDetailTab === 'subscription' && !data.subscription) loadTabData('subscription');
            }, [activeDetailTab, configSubTab, monitorSubTab]);

            // LW Nov 2026 - Corporate Redesigned's Hardware tab also shows the PCI devices and the disk health: one
            // read each per visit of the node (the disks read is the one Configure > Disks makes)
            useEffect(() => {
                if (!crHw || activeDetailTab !== 'hardware') return;
                if (data.pciRead === undefined) loadTabData('pci');
                if (data.disksRead === undefined) loadTabData('disks');
            }, [crHw, activeDetailTab]);

            const handlePerfTimeframeChange = (tf) => {
                setPerfTimeframe(tf);
                loadTabData('performance', tf);
            };

            const nodeVms = (clusterResources || []).filter(r => r.node === node && (r.type === 'qemu' || r.type === 'lxc'));
            // LW Nov 2026 - the System sub tabs the redesign draws itself for a PVE node
            const crSys = crHw && ['dns', 'hosts', 'time', 'certs', 'syslog'].includes(configSubTab);
            // LW Nov 2026 - and these five from the disks, repos and ceph reads (cr_nodestore.js)
            const crStore = crHw && ['lvm', 'lvmthin', 'zfs', 'repos', 'ceph'].includes(configSubTab);
            // LW Nov 2026 - the disk list sits outside the standby lock: its reads (list, SMART, pool detail) stay
            // open there, its writes (Initialize GPT, Wipe, a new storage) are off on a standby on their own
            const crDisks = crHw && configSubTab === 'disks';
            const runningVms = nodeVms.filter(v => v.status === 'running').length;

            // LW: Feb 2026 - backend sends flat fields: cpu_percent, mem_used, mem_total, disk_used, disk_total
            // Swap only available from summary API, not clusterMetrics
            const cpuPercent = metrics.cpu_percent?.toFixed(1) || '0.0';
            const ramUsed = metrics.mem_used || 0;
            const ramTotal = metrics.mem_total || 0;
            const ramPercent = ramTotal > 0 ? ((ramUsed / ramTotal) * 100).toFixed(1) : '0.0';
            const swapUsed = data.summary?.swap?.used || 0;
            const swapTotal = data.summary?.swap?.total || 0;
            const swapPercent = swapTotal > 0 ? ((swapUsed / swapTotal) * 100).toFixed(1) : '0.0';
            const rootUsed = metrics.disk_used || 0;
            const rootTotal = metrics.disk_total || 0;
            const rootPercent = rootTotal > 0 ? ((rootUsed / rootTotal) * 100).toFixed(1) : '0.0';

            // LW Nov 2026 - one node's update. The redesign takes the count and kernel flag of the last check from the
            // server's copy (it asks no node), read when the question opens; until then the count is '-', never 0
            const { can: crCan } = crVmCan();
            const crAskUpdate = async () => {
                if (!isCorpRedesigned) { setUpdAsk({ classic: true, reboot: true }); return; }
                setUpdAsk({ reading: true, row: { name: node, m: metrics, count: '-', kernel: false } });
                let h = null;
                if (crIncus) {
                    // LW Dec 2026 - the overview leaves Incus clusters out: the member's own list (apt-get -s over SSH);
                    // one that was not read keeps the count '-'
                    const r = await authFetch(`${API_URL}/clusters/${encodeURIComponent(clusterId)}/nodes/${encodeURIComponent(node)}/apt/updates`);
                    const rows = r && r.ok ? await r.json().catch(() => null) : null;
                    if (navKeyRef.current !== navKey) return;
                    if (Array.isArray(rows)) h = { count: rows.length, kernel: rows.some(x => /^linux-image/.test(String((x && x.Package) || ''))) };
                } else {
                    const r = await authFetch(`${API_URL}/updates-overview`);
                    const d = r && r.ok ? await r.json().catch(() => null) : null;
                    if (navKeyRef.current !== navKey) return;
                    h = d && Array.isArray(d.hosts) ? d.hosts.find(x => x && x.kind === 'node' && x.cluster_id === clusterId && String(x.name) === node && x.ok) : null;
                }
                // the reboot default follows the kernel flag, so the question can be started only once this
                // read ended, found or not; the dialog stays mounted and keeps what was chosen in it
                setUpdAsk(a => (a && a.row && a.row.name === node && !a.classic
                    ? { reading: false, row: h ? { ...a.row, count: typeof h.count === 'number' ? h.count : '-', kernel: !!h.kernel } : a.row } : a));
            };
            // the Updates tab's request: the reboot as chosen, force only after the dialog asked again
            const crStartUpdate = async (name, reboot, force) => {
                const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${name}/update`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(force ? { reboot, force: true } : { reboot }),
                });
                const d = res ? await res.json().catch(() => null) : null;
                if (res && !res.ok && d && crUpdNeedsForce(d.error, d.code)) return { needForce: true };
                if (res && (res.ok || (d && d.success))) { setUpdAsk(null); addToast(`${t('updateStartedFor')} ${name}`, 'success'); return { ok: true }; }
                if (d && d.code === 'MISSING_PERMISSION' && d.required === 'node.reboot') return { err: t('crUpdWhyRebootPerm') };
                return { err: (d && d.error) || (res ? `HTTP ${res.status}` : t('crDcNoAnswer')) };
            };
            // LW Nov 2026 - the header of the redesign takes the node's state as its health card does (crNsLive): a
            // node not online has no live figures, and a cluster host /ip fell back to is marked as a stand-in
            const crLive = crNsLive(clusterMetrics?.[node]);
            const crHeadState = crLive.state === 'offline' ? 'offline' : isMaint ? 'maintenance' : crLive.state === 'online' ? 'online' : 'unknown';
            const crIpStandIn = /_fallback$/.test(String(nodeIpSource || ''));

            // the Actions menu of the header, shared with the header of Corporate Redesigned
            const nodeActionsMenu = (
                <div className="relative">
                    <button onClick={(e) => { e.stopPropagation(); setShowActionsMenu(!showActionsMenu); }}>
                        {t('actions')} <Icons.ChevronDown className="w-3 h-3" />
                    </button>
                    {showActionsMenu && (
                        <div className="corp-dropdown absolute right-0 top-full mt-1 w-52 z-50 py-1" onClick={(e) => e.stopPropagation()}>
                            {/* LW Dec 2026 - an Incus member has none of these node actions in phase 1 (#542) */}
                            {!crIncus && (<>
                            {!haReadOnly && (<>
                            <button onClick={() => { if (!isMaint) { setMaintOptions({}); setShowMaintConfirm(true); setShowActionsMenu(false); return; } if(!confirm(`${isMaint ? 'Disable' : 'Enable'} maintenance mode on "${node}"?`)) return; onMaintenanceToggle(node, !isMaint); setShowActionsMenu(false); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}>
                                <Icons.Wrench className="w-3.5 h-3.5" /> {isMaint ? t('disableMaintenance') || 'Disable Maintenance' : t('maintenance')}
                            </button>
                            <button onClick={() => { if(!confirm(`Reboot node "${node}"?`)) return; onNodeAction(node, 'reboot'); setShowActionsMenu(false); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}>
                                <Icons.RefreshCw className="w-3.5 h-3.5" /> {t('rebootNode')}
                            </button>
                            <button onClick={() => { if(!confirm(`Shutdown node "${node}"?`)) return; onNodeAction(node, 'shutdown'); setShowActionsMenu(false); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: '#f54f47'}}>
                                <Icons.Power className="w-3.5 h-3.5" /> {t('shutdownNode')}
                            </button>
                            <button onClick={() => { setShowActionsMenu(false); crAskUpdate(); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}
                                data-corp-node-update="">
                                <Icons.Download className="w-3.5 h-3.5" /> {t('update') || 'Update'}
                            </button>
                            <div className="my-1" style={{borderTop: '1px solid var(--corp-border-medium)'}}></div>
                            </>)}
                            </>)}
                            {/* LW Dec 2026 - phase 3a: an Incus member's maintenance (Incus evacuates and restores it; out
                                through the restore dialog of the dashboard) and its update over SSH (#542) */}
                            {crIncus && !haReadOnly && (crIncusMaint || crIncusUpd) && (<>
                            {crIncusMaint && (
                            <button onClick={() => { setShowActionsMenu(false); if (!isMaint) { setMaintOptions({}); setShowMaintConfirm(true); return; } onMaintenanceToggle(node, false); }}
                                className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}} data-incus-node-maint={isMaint ? 'exit' : 'enter'}>
                                <Icons.Wrench className="w-3.5 h-3.5" /> {isMaint ? t('disableMaintenance') || 'Disable Maintenance' : t('maintenance')}
                            </button>
                            )}
                            {crIncusUpd && (
                            <button onClick={() => { setShowActionsMenu(false); crAskUpdate(); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}
                                data-corp-node-update="">
                                <Icons.Download className="w-3.5 h-3.5" /> {t('update') || 'Update'}
                            </button>
                            )}
                            <div className="my-1" style={{borderTop: '1px solid var(--corp-border-medium)'}}></div>
                            </>)}
                            <button onClick={() => { onOpenNodeConfig(node); setShowActionsMenu(false); }} className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}>
                                <Icons.Settings className="w-3.5 h-3.5" /> {t('nodeSettings')}
                            </button>
                            {/* LW Apr 2026 (#250) - open PVE web UI on this cluster in a new tab.
                                We use the cluster API host; PVE auto-routes to the right node. */}
                            {clusterHost && !crIncus && (
                                <button
                                    onClick={() => {
                                        const h = (clusterHost || '').replace(/^https?:\/\//i, '').replace(/\/+$/, '').split(':')[0];
                                        if (!h) { addToast(t('noHostKnown') || 'No host known for this cluster', 'warning'); return; }
                                        window.open(`https://${h}:8006/`, '_blank', 'noopener,noreferrer');
                                        setShowActionsMenu(false);
                                    }}
                                    className="w-full text-left px-3 py-1.5 text-[13px] flex items-center gap-2" style={{color: 'var(--corp-text-secondary)'}}>
                                    <Icons.ExternalLink className="w-3.5 h-3.5" /> {t('openWebUI') || 'Open Web UI'}
                                </button>
                            )}
                        </div>
                    )}
                </div>
            );
            const nodeTabLabel = (tab) => (tab === 'summary' ? t('summary') : tab === 'monitor' ? t('monitor') : tab === 'configure' ? t('configure') : tab === 'hardware' ? (t('hardware') || 'Hardware') : tab === 'vms' ? 'VMs' : tab === 'shell' ? 'Shell'
                : tab === 'incus-storage' ? t('storage') : tab === 'incus-network' ? t('network') : tab === 'incus-syslog' ? t('syslog')
                : tab === 'incus-hardware' ? t('hardware') : tab === 'incus-system' ? t('nodeTabSystem') : t('subscriptionInfo'));

            return (
                <div className="space-y-0" ref={crRootRef}>
                    {/* Header Bar */}
                    {isCorpRedesigned ? (
                        <CrObjectHeader kind="node" icon={<Icons.Server />} name={node} onBack={() => crGuard(onBack)}
                            status={crHeadState === 'unknown'
                                ? <span data-cr-state="unknown" title={t('crNsStatusNotLive')}><CrBadge tone="neutral">{t('unknown')}</CrBadge></span>
                                : <CrStateBadge state={crHeadState} />}
                            meta={[
                                { key: 'cluster', label: t('cluster'), value: clusterName },
                                { key: 'ip', label: t('ipAddress'), mono: true, value: nodeIp && crIpStandIn
                                    ? <span data-cr-node-ip-standin="" title={t('crNcIpStandIn')}>{nodeIp} <span className="cr-muted">({t('crNcIpStandIn')})</span></span> : nodeIp },
                                crIncus ? { key: 'incus', label: t('incusVersion'), value: data.summary?.incus_version || null }
                                    : { key: 'pve', label: t('pveVersion'), value: data.summary?.pveversion || metrics.pveversion },
                                crIncus && { key: 'kind', label: t('type'), value: t('incusMember') },
                                { key: 'cpu', label: t('cpu'), value: crLive.live && crNsNum(metrics.cpu_percent) != null ? `${cpuPercent}%` : null },
                                { key: 'mem', label: t('memory'), value: crLive.live && ramTotal > 0 ? `${ramPercent}% (${formatBytes(ramUsed)} / ${formatBytes(ramTotal)})` : null },
                                { key: 'guests', label: t('guests'), value: `${runningVms}/${nodeVms.length} ${t('running').toLowerCase()}` },
                                { key: 'uptime', label: t('uptime'), value: crLive.live || crNsNum(data.summary?.uptime) > 0 ? crUptime(data.summary?.uptime || metrics.uptime) : null },
                            ]}
                            actions={(
                                <>
                                    {proxmoxUrl && (
                                        <button type="button" onClick={() => window.open(proxmoxUrl, '_blank', 'noopener,noreferrer')}>
                                            <Icons.ExternalLink className="w-3 h-3" /> {t('openInProxmox')}
                                        </button>
                                    )}
                                    {nodeActionsMenu}
                                </>
                            )} />
                    ) : (
                    <div className="flex items-center justify-between px-4 py-2 border-b border-proxmox-border" style={{background: 'var(--corp-header-bg)'}}>
                        <div className="flex items-center gap-2">
                            <button onClick={onBack} className="p-1 hover:text-white" style={{color: 'var(--corp-text-secondary)'}} title={t('backToList')}>
                                <Icons.ChevronLeft className="w-4 h-4" />
                            </button>
                            <Icons.Server className="w-4 h-4" style={{color: nodeOnline ? '#49afd9' : '#f54f47'}} />
                            <span className="text-[14px] font-medium" style={{color: '#e9ecef'}}>{node}</span>
                            {proxmoxUrl && (
                                <button
                                    onClick={() => window.open(proxmoxUrl, '_blank', 'noopener,noreferrer')}
                                    className="p-1 rounded hover:bg-white/5"
                                    style={{color: '#49afd9'}}
                                    title={t('openInProxmox') || 'Open in Proxmox'}
                                >
                                    <Icons.ExternalLink className="w-3.5 h-3.5" />
                                </button>
                            )}
                            <span className={`corp-badge flex items-center gap-1 ${nodeOnline ? (isMaint ? 'corp-badge-maintenance' : 'corp-badge-online') : 'corp-badge-offline'}`}>
                                {isMaint && <Icons.Wrench className="w-3 h-3" />}
                                {isMaint ? t('maintenance') : nodeOnline ? t('online') : t('offline')}
                            </span>
                        </div>
                        <div className="corp-toolbar flex items-center gap-1">
                            {nodeActionsMenu}
                        </div>
                    </div>
                    )}

                    {/* Tab Strip */}
                    {isCorpRedesigned ? (
                        <CrTabs id="node" active={activeDetailTab} onChange={tab => { if (tab !== activeDetailTab) crGuard(() => setActiveDetailTab(tab)); }} label={node}
                            tabs={nodeTabs.map(tab => ({ id: tab, label: nodeTabLabel(tab) }))} />
                    ) : (
                    <div className="corp-tab-strip px-4">
                        {['summary', 'monitor', 'configure', 'hardware', 'vms', 'shell', 'subscription'].map(tab => (
                            <button key={tab} className={activeDetailTab === tab ? 'active' : ''} onClick={() => setActiveDetailTab(tab)}>
                                {nodeTabLabel(tab)}
                            </button>
                        ))}
                    </div>
                    )}

                    {/* Tab Content */}
                    <div className="p-4">
                        {loading && !data.summary && (
                            <div className="flex items-center justify-center h-32">
                                <Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} />
                            </div>
                        )}

                        {/* LW Nov 2026 - the redesign: the node's health from what the view holds (cr_node.js), for a
                            PVE node the system information and the guests under it in the same cards (cr_nodecfg.js) */}
                        {activeDetailTab === 'summary' && isCorpRedesigned && (
                            <div className={crHw || crIncus ? 'cr-nc-page' : undefined}>
                                <CrBoundary key={navKey} id="node-health">
                                    <CrNodeHealth node={node} clusterId={clusterId} kind={crKind} metrics={clusterMetrics?.[node]} summary={data.summary}
                                        hw={crHw ? { read: data.sensorsRead, readAt: data.sensorsAt, bmc: crBmc } : null} loading={loading}
                                        onPerf={() => { setMonitorSubTab('performance'); setActiveDetailTab('monitor'); }}
                                        onHardware={() => setActiveDetailTab('hardware')} onReload={() => loadTabData('summary')} />
                                </CrBoundary>
                                {crHw && (
                                    <CrBoundary key={`${navKey}/sysinfo`} id="node-sysinfo">
                                        <CrNodeSysInfo node={node} summary={data.summary} metrics={metrics} nodeIp={nodeIp} nodeIpSource={nodeIpSource}
                                            network={data.network} guests={nodeVms} onOpenGuests={() => setActiveDetailTab('vms')}
                                            onOpenNetwork={() => { setConfigSubTab('network'); setActiveDetailTab('configure'); }} />
                                    </CrBoundary>
                                )}
                                {crIncus && (
                                    <CrBoundary key={`${navKey}/incus`} id="node-incus">
                                        <CrNodeIncusInfo node={node} summary={data.summary} guests={nodeVms} onOpenGuests={() => setActiveDetailTab('vms')} />
                                    </CrBoundary>
                                )}
                            </div>
                        )}
                        {/* Summary Tab */}
                        {activeDetailTab === 'summary' && !crHw && !crIncus && (
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                {/* Host Details card */}
                                <div style={{border: '1px solid var(--corp-border-medium)'}}>
                                    <div className="px-3 py-2" style={{background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)'}}>
                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('hostDetails')}</span>
                                    </div>
                                    <table className="corp-property-grid">
                                        <tbody>
                                            <tr><td>{t('status')}</td><td className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full" style={{background: isMaint ? '#efc006' : nodeOnline ? '#60b515' : '#f54f47'}}></span>{isMaint && <Icons.Wrench className="w-3 h-3" style={{color: '#efc006'}} />} {isMaint ? t('maintenance') : nodeOnline ? t('online') : t('offline')}</td></tr>
                                            <tr><td>{t('pveVersion')}</td><td>{data.summary?.pveversion || metrics.pveversion || '-'}</td></tr>
                                            <tr><td>{t('kernelVersion')}</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.summary?.kversion || '-'}</td></tr>
                                            <tr><td>{t('cpuModel')}</td><td>{data.summary?.cpuinfo?.model || '-'}</td></tr>
                                            <tr><td>{t('cores')}</td><td>{data.summary?.cpuinfo?.cores || '-'} ({data.summary?.cpuinfo?.cpus || '-'} {t('logicalProcessors')})</td></tr>
                                            <tr><td>{t('cpuSockets')}</td><td>{data.summary?.cpuinfo?.sockets || '-'}</td></tr>
                                            <tr><td>VMs</td><td>{nodeVms.length} ({runningVms} {t('running').toLowerCase()})</td></tr>
                                            <tr><td>{t('uptime')}</td><td>{formatUptime(data.summary?.uptime || metrics.uptime)}</td></tr>
                                        </tbody>
                                    </table>
                                </div>

                                {/* Capacity & Usage card - LW Nov 2026: the redesign has these figures in its health tiles, with their limits */}
                                {!isCorpRedesigned && (
                                <div style={{border: '1px solid var(--corp-border-medium)'}}>
                                    <div className="px-3 py-2" style={{background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)'}}>
                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('capacityUsage')}</span>
                                    </div>
                                    <div className="p-3 space-y-3">
                                        {[
                                            { label: 'CPU', percent: cpuPercent, used: `${cpuPercent}%`, total: `${data.summary?.cpuinfo?.cpus || '-'} ${t('logicalProcessors')}`, color: '#49afd9' },
                                            { label: 'RAM', percent: ramPercent, used: formatBytes(ramUsed), total: formatBytes(ramTotal), color: '#9b59b6' },
                                            { label: 'Swap', percent: swapPercent, used: formatBytes(swapUsed), total: formatBytes(swapTotal), color: '#ec4899' },
                                            { label: 'Root FS', percent: rootPercent, used: formatBytes(rootUsed), total: formatBytes(rootTotal), color: '#60b515' },
                                            // NS Apr 2026: KSM share — relative to total RAM (matches native PVE UI).
                                            // Only surfaces when backend provided the field (non-Linux hosts omit it).
                                            ...(typeof data.summary?.ksm?.shared === 'number' ? [{
                                                label: t('ksmSharing') || 'KSM Sharing',
                                                percent: ramTotal ? (data.summary.ksm.shared / ramTotal) * 100 : 0,
                                                used: formatBytes(data.summary.ksm.shared),
                                                total: formatBytes(ramTotal),
                                                color: '#a855f7',
                                            }] : []),
                                        ].map(item => (
                                            <div key={item.label}>
                                                <div className="flex items-center justify-between mb-1">
                                                    <span className="text-[12px]" style={{color: 'var(--corp-text-secondary)'}}>{item.label}</span>
                                                    <span className="text-[12px]" style={{color: 'var(--color-text)'}}>{item.used} / {item.total}</span>
                                                </div>
                                                <div className="corp-capacity-bar">
                                                    <div style={{width: `${Math.min(item.percent, 100)}%`, background: item.color}}></div>
                                                </div>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                                )}

                                {/* Hardware card */}
                                <div style={{border: '1px solid var(--corp-border-medium)'}}>
                                    <div className="px-3 py-2" style={{background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)'}}>
                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('hardwareInfo')}</span>
                                    </div>
                                    <table className="corp-property-grid">
                                        <tbody>
                                            <tr><td>CPU</td><td>{data.summary?.cpuinfo?.model || '-'}</td></tr>
                                            <tr><td>{t('totalRam')}</td><td>{isCorpRedesigned && !(ramTotal > 0) ? '-' : formatBytes(ramTotal)}</td></tr>
                                            <tr><td>{t('networkInterfaces')}</td><td>{data.network ? (Array.isArray(data.network) ? data.network.length : '-') : '-'}</td></tr>
                                            <tr><td>{t('rootFilesystem')}</td><td>{isCorpRedesigned && !(rootTotal > 0) ? '-' : formatBytes(rootTotal)}</td></tr>
                                        </tbody>
                                    </table>
                                </div>

                                {/* Related Objects card */}
                                <div style={{border: '1px solid var(--corp-border-medium)'}}>
                                    <div className="px-3 py-2" style={{background: 'var(--corp-header-bg)', borderBottom: '1px solid var(--corp-border-medium)'}}>
                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('relatedObjects')}</span>
                                    </div>
                                    <table className="corp-property-grid">
                                        <tbody>
                                            <tr><td>QEMU VMs</td><td>{nodeVms.filter(v => v.type === 'qemu').length}</td></tr>
                                            <tr><td>LXC CTs</td><td>{nodeVms.filter(v => v.type === 'lxc').length}</td></tr>
                                            <tr><td>{t('running')}</td><td>{runningVms}</td></tr>
                                            <tr><td>{t('stopped')}</td><td>{nodeVms.filter(v => v.status === 'stopped').length}</td></tr>
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        )}

                        {/* Monitor Tab */}
                        {activeDetailTab === 'monitor' && (
                            <div className="flex gap-0" style={{minHeight: '400px'}}>
                                <div className="corp-subnav">
                                    <button className={`corp-subnav-item ${monitorSubTab === 'performance' ? 'active' : ''}`} onClick={() => setMonitorSubTab('performance')}>{t('performance')}</button>
                                    <button className={`corp-subnav-item ${monitorSubTab === 'tasks' ? 'active' : ''}`} onClick={() => { setMonitorSubTab('tasks'); if (monitorSubTab === 'tasks' && !data.tasks) loadTabData('tasks'); }}>{t('tasks')}</button>
                                    <button className={`corp-subnav-item ${monitorSubTab === 'timeline' ? 'active' : ''}`} onClick={() => setMonitorSubTab('timeline')} data-corp-node-timeline>{t('tlTab')}</button>
                                </div>
                                <div className={isCorpRedesigned ? 'flex-1 min-w-0 pl-4' : 'flex-1 min-w-0 pl-4 corp-node-pane'}>
                                    {/* LW Nov 2026 - the figures, the charts and their data quality of the redesign (cr_perf.js) */}
                                    {monitorSubTab === 'performance' && isCorpRedesigned && (
                                        <CrBoundary key={navKey} id="node-perf">
                                            <CrNodePerf node={node} clusterId={clusterId} kind={crKind} live={clusterMetrics?.[node]} summary={data.summary}
                                                p={crPerf} loading={loading} range={perfTimeframe} onRange={handlePerfTimeframeChange}
                                                onReload={() => loadTabData('performance')} zoom={perfZoom} authFetch={authFetch} />
                                        </CrBoundary>
                                    )}
                                    {monitorSubTab === 'performance' && !isCorpRedesigned && (
                                        <div className="space-y-4">
                                            <div className="flex items-center justify-between">
                                                <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('performance')}</span>
                                                <div className="flex items-center gap-1">
                                                    <span className="mr-2"><ChartZoomBar zoom={perfZoom} /></span>
                                                    {['hour', 'day', 'week', 'month', 'year'].map(tf => (
                                                        <button key={tf} onClick={() => handlePerfTimeframeChange(tf)}
                                                            className="px-2 py-1 text-[11px]"
                                                            style={perfTimeframe === tf ? {background: '#324f61', color: '#e9ecef', border: '1px solid #49afd9'} : {color: '#adbbc4', border: '1px solid #485764'}}
                                                        >{tf.charAt(0).toUpperCase() + tf.slice(1)}</button>
                                                    ))}
                                                </div>
                                            </div>
                                            {loading && !data.performance ? (
                                                <div className="flex items-center justify-center h-32"><Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} /></div>
                                            ) : data.performance?.metrics ? (
                                                <ChartZoomContext.Provider value={perfZoom}>
                                                <div className="space-y-3">
                                                    <div className="grid grid-cols-2 gap-3">
                                                        <LineChart {...perfZoom.series('cpu')} label="CPU" color="#49afd9" unit="%" yMin={0} yMax={100} />
                                                        <LineChart {...perfZoom.series('memory')} label="Memory" color="#9b59b6" unit="%" yMin={0} yMax={100} />
                                                        <LineChart {...perfZoom.series('iowait')} label="IO Wait" color="#eab308" unit="%" />
                                                        <LineChart {...perfZoom.series('loadavg')} label="Load Average" color="#22c55e" unit="" />
                                                    </div>
                                                    <LineChart datasets={[{label: t('netIn'), data: perfNet.metrics.net_in, color: '#06b6d4'}, {label: t('netOut'), data: perfNet.metrics.net_out, color: '#8b5cf6'}]} timestamps={perfNet.timestamps} label="Network I/O" unit=" KB/s" />
                                                    <div className="grid grid-cols-2 gap-3">
                                                        <LineChart {...perfZoom.series('swap')} label="Swap" color="#ec4899" unit="%" yMin={0} yMax={100} />
                                                        <LineChart {...perfZoom.series('rootfs')} label="Root FS" color="#a855f7" unit="%" yMin={0} yMax={100} />
                                                    </div>
                                                </div>
                                                </ChartZoomContext.Provider>
                                            ) : (
                                                <div className="text-center py-8" style={{color: '#728b9a'}}><Icons.BarChart className="w-8 h-8 mx-auto mb-2 opacity-50" /><p className="text-[13px]">No performance data available</p></div>
                                            )}
                                        </div>
                                    )}
                                    {/* LW Oct 2026 - what happened on this node, a guest opens its own view */}
                                    {monitorSubTab === 'timeline' && (
                                        <TimelineView key={navKey} clusterId={clusterId} node={node} authFetch={authFetch} t={t}
                                            onOpenGuest={onSelectVm ? (vmid) => {
                                                const vm = (clusterResources || []).find(r => Number(r.vmid) === Number(vmid));
                                                if (vm) onSelectVm(vm);
                                            } : undefined} />
                                    )}
                                    {monitorSubTab === 'tasks' && (isCorpRedesigned ? (
                                        // LW Nov 2026 - the redesign: filters, search and the log of a task (cr_node.js)
                                        <CrBoundary key={navKey} id="node-tasks">
                                            <CrNodeTasks node={node} clusterId={clusterId} kind={crKind} read={data.tasksRead} loading={loading}
                                                authFetch={authFetch} onReload={() => loadTabData('tasks')} guests={nodeVms} onOpenGuest={onSelectVm} />
                                        </CrBoundary>
                                    ) : (
                                        <div>
                                            <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('tasks')}</span>
                                            {loading && !data.tasks ? (
                                                <div className="flex items-center justify-center h-32"><Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} /></div>
                                            ) : (
                                                <table className="corp-datagrid">
                                                    <thead><tr><th>{t('type')}</th><th>{t('status')}</th><th>UPID</th><th>{t('started') || 'Started'}</th></tr></thead>
                                                    <tbody>
                                                        {(data.tasks || []).slice(0, 50).map((task, i) => (
                                                            <tr key={i}>
                                                                <td>{task.type || '-'}</td>
                                                                <td><span className={`corp-badge ${task.status === 'OK' || task.status === 'running' ? 'corp-badge-running' : task.status ? 'corp-badge-offline' : 'corp-badge-stopped'}`}>{task.status || '-'}</span></td>
                                                                <td className="text-[11px] font-mono" style={{color: '#728b9a'}}>{task.upid ? task.upid.substring(0, 30) + '...' : '-'}</td>
                                                                <td>{task.starttime ? new Date(task.starttime * 1000).toLocaleString() : '-'}</td>
                                                            </tr>
                                                        ))}
                                                        {(!data.tasks || data.tasks.length === 0) && <tr><td colSpan={4} className="text-center py-4" style={{color: '#728b9a'}}>No tasks</td></tr>}
                                                    </tbody>
                                                </table>
                                            )}
                                        </div>
                                    ))}
                                </div>
                            </div>
                        )}

                        {/* Configure Tab */}
                        {activeDetailTab === 'configure' && (
                            <div className="flex gap-0" style={{minHeight: '400px'}}>
                                {/* LW Nov 2026 - the effect on the sub tab reads a tab on its first visit; a click on the open
                                    one reads again only what is missing, so a first visit is one read, not two */}
                                <div className="corp-subnav" onClickCapture={crHw ? (e => crNcSubnavHold(e, crIsDirty, crAsk)) : undefined}>
                                    <div className="corp-subnav-header">{t('network')}</div>
                                    <button className={`corp-subnav-item ${configSubTab === 'network' ? 'active' : ''}`} onClick={() => setConfigSubTab('network')}>{t('network')}</button>
                                    <div className="corp-subnav-header">{t('systemInfo')}</div>
                                    <button className={`corp-subnav-item ${configSubTab === 'dns' ? 'active' : ''}`} onClick={() => { setConfigSubTab('dns'); if (configSubTab === 'dns' && !data.dns) loadTabData('system'); }}>{t('dns')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'hosts' ? 'active' : ''}`} onClick={() => { setConfigSubTab('hosts'); if (configSubTab === 'hosts' && data.dns === undefined) loadTabData('system'); }}>{t('hostsFile')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'time' ? 'active' : ''}`} onClick={() => { setConfigSubTab('time'); if (configSubTab === 'time' && data.dns === undefined) loadTabData('system'); }}>{t('timeConfig')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'certs' ? 'active' : ''}`} onClick={() => { setConfigSubTab('certs'); if (configSubTab === 'certs' && data.dns === undefined) loadTabData('system'); }}>{t('certificates')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'syslog' ? 'active' : ''}`} onClick={() => { setConfigSubTab('syslog'); if (configSubTab === 'syslog' && data.dns === undefined) loadTabData('system'); }}>{t('syslog')}</button>
                                    <div className="corp-subnav-header">{t('storage')}</div>
                                    <button className={`corp-subnav-item ${configSubTab === 'disks' ? 'active' : ''}`} onClick={() => { setConfigSubTab('disks'); if (configSubTab === 'disks' && !data.disks) loadTabData('disks'); }}>{t('disks')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'lvm' ? 'active' : ''}`} onClick={() => { setConfigSubTab('lvm'); if (configSubTab === 'lvm' && !data.disks) loadTabData('disks'); }}>{t('lvmStorage')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'lvmthin' ? 'active' : ''}`} onClick={() => { setConfigSubTab('lvmthin'); if (configSubTab === 'lvmthin' && !data.disks) loadTabData('disks'); }}>{t('lvmThinStorage')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'zfs' ? 'active' : ''}`} onClick={() => { setConfigSubTab('zfs'); if (configSubTab === 'zfs' && !data.disks) loadTabData('disks'); }}>{t('zfsStorage')}</button>
                                    <div className="corp-subnav-header">Extras</div>
                                    <button className={`corp-subnav-item ${configSubTab === 'repos' ? 'active' : ''}`} onClick={() => { setConfigSubTab('repos'); if (configSubTab === 'repos' && !data.repos) loadTabData('repos'); }}>{t('repositories')}</button>
                                    <button className={`corp-subnav-item ${configSubTab === 'ceph' ? 'active' : ''}`} onClick={() => { setConfigSubTab('ceph'); if (configSubTab === 'ceph' && !data.ceph) loadTabData('ceph'); }}>Ceph</button>
                                </div>
                                <div className={isCorpRedesigned ? 'flex-1 min-w-0 pl-4' : 'flex-1 min-w-0 pl-4 corp-node-pane'}>
                                    {configSubTab === 'dns' && data.dns === null && !crSys && <div role="alert" className="text-sm text-red-400 mb-3">{t('dnsReadFailed').replace('{reason}', data.dnsError || t('connectionError'))} <button onClick={() => loadTabData('system')} className="underline">{t('retry')}</button></div>}
                                    {configSubTab === 'hosts' && data.hosts === null && !crSys && <div role="alert" className="text-sm text-red-400 mb-3">{t('hostsReadFailed')} <button onClick={() => loadTabData('system')} className="underline">{t('retry')}</button></div>}
                                    {/* LW Nov 2026 - the redesign draws these five of a PVE node in section cards (cr_nodecfg.js), outside
                                        the fieldset so a standby can still read again; the writes take readOnly and the classic handlers */}
                                    {crSys && (
                                        <CrBoundary key={`${navKey}/${configSubTab}/${crCfgGen}`} id="node-cfg">
                                            <CrNodeSystemCfg tab={configSubTab} node={node} data={data} loading={loading} saving={saving} readOnly={haReadOnly}
                                                onRetry={() => loadTabData('system')}
                                                onSaveDns={form => handleSave('dns', form, 'DNS saved')}
                                                onSaveHosts={text => handleSave('hosts', { data: text }, 'Hosts saved', 'POST')}
                                                onSaveTime={tz => handleSave('time', { timezone: tz }, (t('timezoneSaved') || 'Timezone updated'))}
                                                cert={{ open: showCertUpload, setOpen: setShowCertUpload, form: certForm, setForm: setCertForm, upload: handleCertUpload, revert: handleCertRevert }}
                                                onDirty={crOnDirty} />
                                        </CrBoundary>
                                    )}
                                    {/* LW Nov 2026 - LVM, LVM-Thin, ZFS, Repositories and Ceph of a PVE node as cards; reads stay open on a
                                        standby, the repository switch and apt update take readOnly and the classic handlers, the
                                        disk writes the classic requests of NodeModal (cr_nodestore.js, off on a standby) */}
                                    {crStore && (
                                        <CrBoundary key={`${navKey}/${configSubTab}/${crCfgGen}`} id="node-store">
                                            <CrNodeStoreCfg tab={configSubTab} node={node} clusterId={clusterId} data={data} loading={loading} saving={saving} readOnly={haReadOnly}
                                                zfsPool={zfsPool} onZfsPool={setZfsPool} authFetch={authFetch}
                                                onReloadDisks={() => loadTabData('disks')} onReloadRepos={() => loadTabData('repos')} onReloadCeph={() => loadTabData('ceph')}
                                                onToggleRepo={handleRepoToggle}
                                                onAptUpdate={handleAptUpdate} onDirty={crOnDirty} />
                                        </CrBoundary>
                                    )}
                                    {crDisks && (
                                        <CrNodeDisks key={navKey} node={node} clusterId={clusterId} read={data.disksRead} loading={loading}
                                            authFetch={authFetch} onReload={() => loadTabData('disks')} />
                                    )}
                                    <fieldset disabled={haReadOnly} className="contents">
                                    {/* LW Nov 2026 - the redesign keeps its network card (and an open Apply dialog) while a failed list is read again */}
                                    {loading && !data.network && !data.dns && !data.disks && !crSys && !crStore && !crDisks
                                        && !(crHw && configSubTab === 'network' && data.network === null) ? (
                                        <div className="flex items-center justify-center h-32"><Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} /></div>
                                    ) : (
                                        <>
                                            {/* LW: Feb 2026 - full network editing like modern NodeModal */}
                                            {configSubTab === 'network' && (
                                                <div>
                                                    {/* LW Nov 2026 - the redesign: by kind, what waits, Apply and Revert behind a summary (cr_node.js) */}
                                                    {isCorpRedesigned && crKind === 'proxmox' ? (
                                                        <CrNodeNetwork network={data.network} loading={loading} clusterId={clusterId} node={node}
                                                            nodeIp={nodeIp} nodeIpSource={nodeIpSource} clusterHost={clusterHost} authFetch={authFetch} addToast={addToast}
                                                            readOnly={haReadOnly} onReload={() => loadTabData('network')} onDelete={deleteNetIface}
                                                            onEdit={iface => setData(prev => ({...prev, editIface: {...iface, isNew: false}}))}
                                                            onCreate={ifType => setData(prev => ({...prev, editIface: { type: ifType, iface: '', isNew: true, autostart: 1 }}))} />
                                                    ) : (<>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('network')}</span>
                                                        <div className="flex gap-1">
                                                            <div className="relative">
                                                                <button onClick={() => setData(prev => ({...prev, showCreateMenu: !prev.showCreateMenu}))}
                                                                    className="px-2 py-1 text-[11px] flex items-center gap-1" style={{color: '#49afd9', border: '1px solid #485764'}}>
                                                                    <Icons.Plus className="w-3 h-3" /> Create
                                                                </button>
                                                                {data.showCreateMenu && (
                                                                    <div className="absolute top-full right-0 mt-1 z-10 min-w-[160px]" style={{background: 'var(--corp-header-bg)', border: '1px solid var(--corp-border-medium)'}}>
                                                                        {['bridge', 'bond', 'vlan', 'OVSBridge', 'OVSBond', 'OVSIntPort'].map(ifType => (
                                                                            <button key={ifType} onClick={() => setData(prev => ({...prev, showCreateMenu: false, editIface: { type: ifType, iface: '', isNew: true, autostart: 1 }}))}
                                                                                className="w-full px-3 py-1.5 text-left text-[12px] hover:bg-[#324f61]" style={{color: 'var(--corp-text-secondary)'}}>
                                                                                Linux {ifType.charAt(0).toUpperCase() + ifType.slice(1)}
                                                                            </button>
                                                                        ))}
                                                                    </div>
                                                                )}
                                                            </div>
                                                            <button onClick={async () => { const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network`, { method: 'PUT' }); addToast(res && res.ok ? 'Network config applied' : 'Error', res && res.ok ? 'success' : 'error'); loadTabData('network'); }}
                                                                className="px-2 py-1 text-[11px]" style={{color: '#60b515', border: '1px solid rgba(96,181,21,0.3)'}}>Apply</button>
                                                            <button onClick={async () => { const res = await authFetch(`${API_URL}/clusters/${clusterId}/nodes/${node}/network`, { method: 'DELETE' }); addToast(res && res.ok ? 'Changes reverted' : 'Error', res && res.ok ? 'success' : 'error'); loadTabData('network'); }}
                                                                className="px-2 py-1 text-[11px]" style={{color: '#efc006', border: '1px solid rgba(239,192,6,0.3)'}}>Revert</button>
                                                        </div>
                                                    </div>
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>{t('name')}</th><th>{t('type')}</th><th>CIDR</th><th>{t('gateway')}</th><th>{t('active') || 'Active'}</th><th>{t('comment')}</th><th style={{width: '60px'}}></th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.network) ? data.network : []).map((iface, i) => (
                                                                <tr key={i}>
                                                                    <td style={{fontFamily: 'monospace', fontSize: '12px'}}>{iface.iface || iface.name || '-'}</td>
                                                                    <td>{iface.type || '-'}</td>
                                                                    <td style={{fontFamily: 'monospace', fontSize: '12px'}}>{iface.cidr || iface.address || '-'}</td>
                                                                    <td style={{fontFamily: 'monospace', fontSize: '12px'}}>{iface.gateway || '-'}</td>
                                                                    <td><span className="w-2 h-2 rounded-full inline-block" style={{background: iface.active ? '#60b515' : '#728b9a'}}></span></td>
                                                                    <td title={iface.comments || ''} style={{maxWidth: '240px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis'}}>{iface.comments || ''}</td>
                                                                    <td>
                                                                        <div className="flex gap-1">
                                                                            <button onClick={() => setData(prev => ({...prev, editIface: {...iface, isNew: false}}))}
                                                                                className="p-1 hover:bg-[#324f61]" title="Edit" style={{color: '#49afd9'}}>
                                                                                <Icons.Cog className="w-3 h-3" />
                                                                            </button>
                                                                            <button onClick={() => deleteNetIface(iface)}
                                                                                className="p-1 hover:bg-[#324f61]" title="Delete" style={{color: '#e57373'}}>
                                                                                <Icons.Trash className="w-3 h-3" />
                                                                            </button>
                                                                        </div>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                            {(!data.network || data.network.length === 0) && <tr><td colSpan={7} className="text-center py-4" style={{color: '#728b9a'}}>{t('noNetworkInterfaces')}</td></tr>}
                                                        </tbody>
                                                    </table>
                                                    </>)}
                                                    {/* LW: Feb 2026 - edit/create interface modal */}
                                                    {data.editIface && (
                                                        <div className="fixed inset-0 z-[60] flex items-center justify-center p-4" style={{background: 'rgba(0,0,0,0.7)'}}>
                                                            <div className="w-full max-w-xl" style={{background: 'var(--corp-bar-track)', border: '1px solid var(--corp-border-medium)'}}>
                                                                <div className="px-4 py-3 flex items-center justify-between" style={{borderBottom: '1px solid var(--corp-border-medium)', background: 'var(--corp-header-bg)'}}>
                                                                    <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>
                                                                        {data.editIface.isNew ? `Create: Linux ${data.editIface.type}` : `Edit: ${data.editIface.iface}`}
                                                                    </span>
                                                                    <button onClick={() => setData(prev => ({...prev, editIface: null}))} style={{color: '#728b9a'}}><Icons.X className="w-4 h-4" /></button>
                                                                </div>
                                                                <div className="p-4 space-y-3">
                                                                    <div className="grid grid-cols-2 gap-3">
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>{t('name')}</label>
                                                                            <input type="text" value={data.editIface.iface || ''} disabled={!data.editIface.isNew}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, iface: e.target.value}}))}
                                                                                placeholder={data.editIface.type === 'bridge' ? 'vmbr0' : data.editIface.type === 'bond' ? 'bond0' : 'vlan0'}
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white disabled:opacity-50" />
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>IPv4/CIDR</label>
                                                                            <input type="text" value={data.editIface.cidr || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, cidr: e.target.value}}))}
                                                                                placeholder="192.168.1.1/24"
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white font-mono" />
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Gateway (IPv4)</label>
                                                                            <input type="text" value={data.editIface.gateway || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, gateway: e.target.value}}))}
                                                                                placeholder="192.168.1.1"
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white font-mono" />
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>IPv6/CIDR</label>
                                                                            <input type="text" value={data.editIface.cidr6 || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, cidr6: e.target.value}}))}
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white font-mono" />
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Gateway (IPv6)</label>
                                                                            <input type="text" value={data.editIface.gateway6 || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, gateway6: e.target.value}}))}
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white font-mono" />
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>MTU</label>
                                                                            <input type="number" value={data.editIface.mtu || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, mtu: e.target.value}}))}
                                                                                placeholder="1500"
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                        </div>
                                                                    </div>
                                                                    {data.editIface.type === 'bridge' && (
                                                                        <div className="grid grid-cols-2 gap-3">
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Bridge Ports</label>
                                                                                <input type="text" value={data.editIface.bridge_ports || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, bridge_ports: e.target.value}}))}
                                                                                    placeholder="ens18"
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                            </div>
                                                                            <div className="flex items-center pt-4">
                                                                                <label className="flex items-center gap-2 text-[12px]" style={{color: '#adbbc4'}}>
                                                                                    <input type="checkbox" checked={data.editIface.bridge_vlan_aware || false}
                                                                                        onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, bridge_vlan_aware: e.target.checked}}))} />
                                                                                    VLAN aware
                                                                                </label>
                                                                            </div>
                                                                        </div>
                                                                    )}
                                                                    {data.editIface.type === 'bond' && (
                                                                        <div className="grid grid-cols-2 gap-3">
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Slaves</label>
                                                                                <input type="text" value={data.editIface.slaves || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, slaves: e.target.value}}))}
                                                                                    placeholder="ens18 ens19"
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                            </div>
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Mode</label>
                                                                                <select value={data.editIface.bond_mode || 'balance-rr'}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, bond_mode: e.target.value}}))}
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white">
                                                                                    <option value="balance-rr">balance-rr</option>
                                                                                    <option value="active-backup">active-backup</option>
                                                                                    <option value="balance-xor">balance-xor</option>
                                                                                    <option value="broadcast">broadcast</option>
                                                                                    <option value="802.3ad">LACP (802.3ad)</option>
                                                                                    <option value="balance-tlb">balance-tlb</option>
                                                                                    <option value="balance-alb">balance-alb</option>
                                                                                </select>
                                                                            </div>
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Hash Policy</label>
                                                                                <select value={data.editIface.bond_xmit_hash_policy || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, bond_xmit_hash_policy: e.target.value}}))}
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white">
                                                                                    <option value="">Default</option>
                                                                                    <option value="layer2">layer2</option>
                                                                                    <option value="layer2+3">layer2+3</option>
                                                                                    <option value="layer3+4">layer3+4</option>
                                                                                </select>
                                                                            </div>
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Bond Primary</label>
                                                                                <input type="text" value={data.editIface['bond-primary'] || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, 'bond-primary': e.target.value}}))}
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                            </div>
                                                                        </div>
                                                                    )}
                                                                    {data.editIface.type === 'vlan' && (
                                                                        <div className="grid grid-cols-2 gap-3">
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>VLAN raw device</label>
                                                                                <input type="text" value={data.editIface['vlan-raw-device'] || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, 'vlan-raw-device': e.target.value}}))}
                                                                                    placeholder="vmbr0"
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                            </div>
                                                                            <div>
                                                                                <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>VLAN Tag</label>
                                                                                <input type="number" value={data.editIface['vlan-id'] || ''}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, 'vlan-id': e.target.value}}))}
                                                                                    placeholder="100"
                                                                                    className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                            </div>
                                                                        </div>
                                                                    )}
                                                                    <div className="grid grid-cols-2 gap-3">
                                                                        <div className="flex items-center gap-2">
                                                                            <label className="flex items-center gap-2 text-[12px]" style={{color: '#adbbc4'}}>
                                                                                <input type="checkbox" checked={data.editIface.autostart !== 0}
                                                                                    onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, autostart: e.target.checked ? 1 : 0}}))} />
                                                                                Autostart
                                                                            </label>
                                                                        </div>
                                                                        <div>
                                                                            <label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Comment</label>
                                                                            <input type="text" value={data.editIface.comments || ''}
                                                                                onChange={e => setData(prev => ({...prev, editIface: {...prev.editIface, comments: e.target.value}}))}
                                                                                className="w-full px-2 py-1.5 text-[12px] bg-proxmox-dark border border-proxmox-border text-white" />
                                                                        </div>
                                                                    </div>
                                                                </div>
                                                                <div className="px-4 py-3 flex justify-end gap-2" style={{borderTop: '1px solid #485764'}}>
                                                                    <button onClick={() => setData(prev => ({...prev, editIface: null}))}
                                                                        className="px-3 py-1.5 text-[12px]" style={{color: '#adbbc4', border: '1px solid #485764'}}>{t('cancel')}</button>
                                                                    <button onClick={async () => {
                                                                        const iface = data.editIface;
                                                                        if (!iface.iface) { addToast(t('nameRequired') || 'Name required', 'error'); return; }
                                                                        const payload = { ...iface };
                                                                        delete payload.isNew; delete payload.active; delete payload.exists; delete payload.families; delete payload.method; delete payload.method6; delete payload.priority;
                                                                        const url = iface.isNew ? `${API_URL}/clusters/${clusterId}/nodes/${node}/network` : `${API_URL}/clusters/${clusterId}/nodes/${node}/network/${iface.iface}`;
                                                                        const method = iface.isNew ? 'POST' : 'PUT';
                                                                        const res = await authFetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
                                                                        if (res && res.ok) {
                                                                            addToast(iface.isNew ? (t('interfaceCreated') || 'Interface created') : (t('interfaceUpdated') || 'Interface updated'), 'success');
                                                                            setData(prev => ({...prev, editIface: null}));
                                                                            loadTabData('network');
                                                                        } else { addToast('Error', 'error'); }
                                                                    }} className="px-3 py-1.5 text-[12px]" style={{color: '#fff', background: '#49afd9', border: 'none'}}>
                                                                        {data.editIface.isNew ? 'Create' : t('save')}
                                                                    </button>
                                                                </div>
                                                            </div>
                                                        </div>
                                                    )}
                                                </div>
                                            )}
                                            {configSubTab === 'dns' && !crSys && (
                                                <div>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('dns')}</span>
                                                        {!editingDns ? (
                                                            <button onClick={() => { setEditingDns(true); setDnsForm({ search: data.dns?.search || '', dns1: data.dns?.dns1 || '', dns2: data.dns?.dns2 || '', dns3: data.dns?.dns3 || '' }); }} disabled={data.dns == null}
                                                                className="px-2 py-1 text-[11px]" style={{color: '#49afd9', border: '1px solid #485764'}}>{t('edit')}</button>
                                                        ) : (
                                                            <div className="flex gap-1">
                                                                <button onClick={() => setEditingDns(false)} className="px-2 py-1 text-[11px]" style={{color: '#adbbc4', border: '1px solid #485764'}}>{t('cancel')}</button>
                                                                <button onClick={() => { handleSave('dns', dnsForm, 'DNS saved'); setEditingDns(false); }} disabled={saving || data.dns == null}
                                                                    className="px-2 py-1 text-[11px]" style={{color: '#60b515', border: '1px solid rgba(96,181,21,0.3)'}}>{saving ? '...' : t('save')}</button>
                                                            </div>
                                                        )}
                                                    </div>
                                                    {/* a failed read shows the alert above, no '-' rows that look like a node without DNS (#1163) */}
                                                    {editingDns && data.dns ? (
                                                        <div className="space-y-2">
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Search Domain</label><input value={dnsForm.search} onChange={e => setDnsForm({...dnsForm, search: e.target.value})} className="w-full px-2 py-1.5 text-[13px] bg-proxmox-dark border border-proxmox-border text-white" /></div>
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>DNS 1</label><input value={dnsForm.dns1} onChange={e => setDnsForm({...dnsForm, dns1: e.target.value})} className="w-full px-2 py-1.5 text-[13px] bg-proxmox-dark border border-proxmox-border text-white font-mono" /></div>
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>DNS 2</label><input value={dnsForm.dns2} onChange={e => setDnsForm({...dnsForm, dns2: e.target.value})} className="w-full px-2 py-1.5 text-[13px] bg-proxmox-dark border border-proxmox-border text-white font-mono" /></div>
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>DNS 3</label><input value={dnsForm.dns3} onChange={e => setDnsForm({...dnsForm, dns3: e.target.value})} className="w-full px-2 py-1.5 text-[13px] bg-proxmox-dark border border-proxmox-border text-white font-mono" /></div>
                                                        </div>
                                                    ) : data.dns !== null && (
                                                        <table className="corp-property-grid">
                                                            <tbody>
                                                                <tr><td>Search Domain</td><td>{data.dns?.search || '-'}</td></tr>
                                                                <tr><td>DNS 1</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.dns?.dns1 || '-'}</td></tr>
                                                                <tr><td>DNS 2</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.dns?.dns2 || '-'}</td></tr>
                                                                <tr><td>DNS 3</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.dns?.dns3 || '-'}</td></tr>
                                                            </tbody>
                                                        </table>
                                                    )}
                                                </div>
                                            )}
                                            {configSubTab === 'hosts' && !crSys && (
                                                <div>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('hostsFile')}</span>
                                                        {!editingHosts ? (
                                                            <button onClick={() => { setEditingHosts(true); setHostsForm(data.hosts || ''); }} disabled={data.hosts == null}
                                                                className="px-2 py-1 text-[11px]" style={{color: '#49afd9', border: '1px solid #485764'}}>{t('edit')}</button>
                                                        ) : (
                                                            <div className="flex gap-1">
                                                                <button onClick={() => setEditingHosts(false)} className="px-2 py-1 text-[11px]" style={{color: '#adbbc4', border: '1px solid #485764'}}>{t('cancel')}</button>
                                                                <button onClick={() => { handleSave('hosts', { data: hostsForm }, 'Hosts saved', 'POST'); setEditingHosts(false); }} disabled={saving || data.hosts == null}
                                                                    className="px-2 py-1 text-[11px]" style={{color: '#60b515', border: '1px solid rgba(96,181,21,0.3)'}}>{saving ? '...' : t('save')}</button>
                                                            </div>
                                                        )}
                                                    </div>
                                                    {editingHosts ? (
                                                        <textarea value={hostsForm} disabled={data.hosts == null} onChange={e => setHostsForm(e.target.value)} rows={8}
                                                            className="w-full px-3 py-2 text-[12px] bg-proxmox-dark border border-proxmox-border text-white font-mono" style={{resize: 'vertical'}} />
                                                    ) : (
                                                        <pre className="text-[12px] p-3 overflow-auto" style={{background: 'var(--corp-surface-1)', border: '1px solid var(--corp-border-medium)', color: 'var(--corp-text-secondary)', fontFamily: 'monospace', maxHeight: '300px'}}>{data.hosts === null ? '' : (data.hosts ?? 'No data')}</pre>
                                                    )}
                                                </div>
                                            )}
                                            {configSubTab === 'time' && !crSys && (
                                                <div>
                                                    <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('timeConfig')}</span>
                                                    <table className="corp-property-grid">
                                                        <tbody>
                                                            <tr>
                                                                <td>Timezone</td>
                                                                <td>
                                                                    <select
                                                                        value={data.time?.timezone || 'UTC'}
                                                                        onChange={async (e) => {
                                                                            const tz = e.target.value;
                                                                            handleSave('time', { timezone: tz }, (t('timezoneSaved') || 'Timezone updated'));
                                                                        }}
                                                                        className="px-2 py-0.5 text-[13px] bg-transparent border rounded text-white"
                                                                        style={{borderColor: 'var(--corp-border-medium)'}}
                                                                    >
                                                                        {TIMEZONES.map(tz => <option key={tz} value={tz}>{tz}</option>)}
                                                                    </select>
                                                                </td>
                                                            </tr>
                                                            <tr><td>Local Time</td><td>{data.time?.localtime ? new Date(data.time.localtime * 1000).toLocaleString(undefined, { timeZone: 'UTC' }) : '-'}</td></tr>
                                                            <tr><td>UTC Time</td><td>{data.time?.time ? new Date(data.time.time * 1000).toLocaleString(undefined, { timeZone: 'UTC' }) : '-'}</td></tr>
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'certs' && !crSys && (
                                                <div>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('certificates')}</span>
                                                        <button onClick={() => setShowCertUpload(!showCertUpload)}
                                                            className="px-2 py-1 text-[11px]" style={{color: '#49afd9', border: '1px solid #485764'}}>{showCertUpload ? t('cancel') : 'Upload'}</button>
                                                    </div>
                                                    {showCertUpload && (
                                                        <div className="mb-3 p-3 space-y-2" style={{background: 'var(--corp-surface-1)', border: '1px solid var(--corp-border-medium)'}}>
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Certificate (PEM)</label><textarea value={certForm.cert} onChange={e => setCertForm({...certForm, cert: e.target.value})} rows={4} className="w-full px-2 py-1.5 text-[11px] bg-proxmox-dark border border-proxmox-border text-white font-mono" placeholder="-----BEGIN CERTIFICATE-----" /></div>
                                                            <div><label className="text-[11px] block mb-1" style={{color: '#728b9a'}}>Private Key (PEM)</label><textarea value={certForm.key} onChange={e => setCertForm({...certForm, key: e.target.value})} rows={4} className="w-full px-2 py-1.5 text-[11px] bg-proxmox-dark border border-proxmox-border text-white font-mono" placeholder="-----BEGIN PRIVATE KEY-----" /></div>
                                                            <label className="flex items-center gap-2 text-[12px]" style={{color: 'var(--corp-text-secondary)'}}><input type="checkbox" checked={certForm.restart} onChange={e => setCertForm({...certForm, restart: e.target.checked})} /> Restart pveproxy after upload</label>
                                                            <button onClick={handleCertUpload} disabled={saving || !certForm.cert || !certForm.key}
                                                                className="px-3 py-1.5 text-[12px] disabled:opacity-40" style={{color: '#fff', background: '#49afd9', border: 'none'}}>{saving ? '...' : 'Upload Certificate'}</button>
                                                        </div>
                                                    )}
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>Filename</th><th>Subject</th><th>Issuer</th><th>Expires</th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.certificates) ? data.certificates : []).map((cert, i) => (
                                                                <tr key={i}>
                                                                    <td>{cert.filename || '-'}</td>
                                                                    <td className="text-[11px]" style={{maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis'}}>{cert.subject || '-'}</td>
                                                                    <td className="text-[11px]" style={{maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis'}}>{cert.issuer || '-'}</td>
                                                                    <td>{cert.notafter ? new Date(cert.notafter * 1000).toLocaleDateString() : '-'}</td>
                                                                </tr>
                                                            ))}
                                                            {(!data.certificates || data.certificates.length === 0) && <tr><td colSpan={4} className="text-center py-4" style={{color: '#728b9a'}}>No certificates</td></tr>}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'syslog' && !crSys && (
                                                <div>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('syslog')}</span>
                                                        <button onClick={() => loadTabData('system')} className="px-2 py-1 text-[11px] flex items-center gap-1" style={{color: '#49afd9', border: '1px solid #485764'}}>
                                                            <Icons.RefreshCw className="w-3 h-3" /> Refresh
                                                        </button>
                                                    </div>
                                                    <pre className="text-[11px] p-3 overflow-auto" style={{background: 'var(--corp-surface-1)', border: '1px solid var(--corp-border-medium)', color: 'var(--corp-text-secondary)', fontFamily: 'monospace', maxHeight: '400px'}}>
                                                        {Array.isArray(data.syslog) ? data.syslog.map(l => l.t || l.n || l).join('\n') : (data.syslog || 'No data')}
                                                    </pre>
                                                </div>
                                            )}
                                            {configSubTab === 'disks' && !crHw && (
                                                <div>
                                                    <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('disks')}</span>
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>{t('device')}</th><th>{t('type')}</th><th>{t('size')}</th><th>{t('status')}</th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.disks) ? data.disks : []).map((disk, i) => (
                                                                <tr key={i}>
                                                                    <td style={{fontFamily: 'monospace', fontSize: '12px'}}>{disk.devpath || '-'}</td>
                                                                    <td>{disk.type || '-'}</td>
                                                                    <td>{formatBytes(disk.size)}</td>
                                                                    <td>{disk.health || disk.used || '-'}</td>
                                                                </tr>
                                                            ))}
                                                            {(!data.disks || data.disks.length === 0) && <tr><td colSpan={4} className="text-center py-4" style={{color: '#728b9a'}}>No disks</td></tr>}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'lvm' && !crStore && (
                                                <div>
                                                    <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('lvmStorage')}</span>
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>VG</th><th>{t('size')}</th><th>{t('freeSpace')}</th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.lvm) ? data.lvm : []).map((vg, i) => (
                                                                <tr key={i}><td>{vg.vg || '-'}</td><td>{formatBytes(vg.size)}</td><td>{formatBytes(vg.free)}</td></tr>
                                                            ))}
                                                            {(!data.lvm || data.lvm.length === 0) && <tr><td colSpan={3} className="text-center py-4" style={{color: '#728b9a'}}>No LVM volumes</td></tr>}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'lvmthin' && !crStore && (
                                                <div>
                                                    <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('lvmThinStorage')}</span>
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>{t('pool')}</th><th>VG</th><th>{t('size')}</th><th>{t('usedSpace')}</th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.lvmthin) ? data.lvmthin : []).map((tp, i) => (
                                                                <tr key={i}><td>{tp.lv || '-'}</td><td>{tp.vg || '-'}</td><td>{formatBytes(tp.lv_size)}</td><td>{tp.usage !== undefined ? `${tp.usage}%` : '-'}</td></tr>
                                                            ))}
                                                            {(!data.lvmthin || data.lvmthin.length === 0) && <tr><td colSpan={4} className="text-center py-4" style={{color: '#728b9a'}}>No LVM-Thin pools</td></tr>}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'repos' && !crStore && (
                                                <div>
                                                    <div className="flex items-center justify-between mb-3">
                                                        <span className="text-[13px] font-medium" style={{color: 'var(--color-text)'}}>{t('repositories')}</span>
                                                        <button onClick={handleAptUpdate}
                                                            className="px-2 py-1 text-[11px] flex items-center gap-1" style={{color: '#49afd9', border: '1px solid #485764'}}>
                                                            <Icons.RefreshCw className="w-3 h-3" /> apt update
                                                        </button>
                                                    </div>
                                                    <table className="corp-datagrid">
                                                        <thead><tr><th>{t('name')}</th><th>URI</th><th>{t('enabled')}</th><th>{t('actions')}</th></tr></thead>
                                                        <tbody>
                                                            {(Array.isArray(data.repos) ? data.repos : []).map((repo, i) => (
                                                                <tr key={i}>
                                                                    <td>{repo.name || '-'}</td>
                                                                    <td className="text-[11px] font-mono" style={{color: '#728b9a'}}>{repo.uri || (Array.isArray(repo.content?.URIs) ? repo.content.URIs.join(', ') : '') || '-'}</td>
                                                                    <td><span className={`corp-badge ${repo.enabled ? 'corp-badge-online' : 'corp-badge-stopped'}`}>{repo.enabled ? t('enabled') : t('disabled')}</span></td>
                                                                    <td>
                                                                        <button onClick={() => handleRepoToggle(repo)}
                                                                            className="px-2 py-0.5 text-[11px]"
                                                                            style={repo.enabled ? {color: '#f54f47', border: '1px solid rgba(245,79,71,0.3)'} : {color: '#60b515', border: '1px solid rgba(96,181,21,0.3)'}}>
                                                                            {repo.enabled ? t('disable') : t('enable')}
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                            {(!data.repos || data.repos.length === 0) && <tr><td colSpan={4} className="text-center py-4" style={{color: '#728b9a'}}>No repositories</td></tr>}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                            {configSubTab === 'ceph' && !crStore && (
                                                <div>
                                                    <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>Ceph</span>
                                                    {data.ceph?.denied ? (
                                                        <div className="text-center py-8" style={{color: '#728b9a'}} data-ceph-denied=""><Icons.Lock className="w-8 h-8 mx-auto mb-2 opacity-50" /><p className="text-[13px]">{t('cephNoAccess')}</p><p className="text-[12px] mt-1">{t('cephNoAccessDesc')}</p></div>
                                                    ) : data.ceph && !data.ceph.available ? (
                                                        <div className="text-center py-8" style={{color: '#728b9a'}}><Icons.Database className="w-8 h-8 mx-auto mb-2 opacity-50" /><p className="text-[13px]">Ceph not configured on this node</p></div>
                                                    ) : (
                                                        <div className="space-y-3">
                                                            {data.ceph?.status && (
                                                                <table className="corp-property-grid">
                                                                    <tbody>
                                                                        <tr><td>{t('health')}</td><td style={{color: data.ceph.status.health?.status === 'HEALTH_OK' ? '#60b515' : '#efc006'}}>{data.ceph.status.health?.status || '-'}</td></tr>
                                                                        <tr><td>OSDs</td><td>{data.ceph.osd?.length || 0}</td></tr>
                                                                        <tr><td>MONs</td><td>{data.ceph.mon?.length || 0}</td></tr>
                                                                        <tr><td>Pools</td><td>{data.ceph.pools?.length || 0}</td></tr>
                                                                    </tbody>
                                                                </table>
                                                            )}
                                                        </div>
                                                    )}
                                                </div>
                                            )}
                                        </>
                                    )}
                                    </fieldset>
                                    {/* LW Oct 2026 - the pools and the pool view only read: outside the standby lock */}
                                    {configSubTab === 'zfs' && !crStore && !(loading && !data.network && !data.dns && !data.disks) && (
                                        <div>
                                            <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('zfsStorage')}</span>
                                            <table className="corp-datagrid">
                                                <thead><tr><th>{t('name')}</th><th>{t('size')}</th><th>{t('freeSpace')}</th><th>{t('health')}</th><th></th></tr></thead>
                                                <tbody>
                                                    {(Array.isArray(data.zfs) ? data.zfs : []).map((pool, i) => (
                                                        <tr key={i} className={pool.name && zfsPool === pool.name ? 'corp-row-selected' : ''}>
                                                            <td>{pool.name || '-'}</td><td>{formatBytes(pool.size)}</td><td>{formatBytes(pool.free)}</td>
                                                            <td>{pool.health ? <span className={`corp-badge ${pool.health === 'ONLINE' ? 'corp-badge-online' : pool.health === 'DEGRADED' ? 'corp-badge-maintenance' : 'corp-badge-offline'}`}>{pool.health}</span> : '-'}</td>
                                                            <td>{pool.name && (
                                                                <button onClick={() => setZfsPool(zfsPool === pool.name ? null : pool.name)} data-zfs-open={pool.name} title={t('zfsPoolDetails')}
                                                                    className="px-2 py-0.5 text-[11px]" style={{color: '#49afd9', border: '1px solid #485764'}}>{t('details')}</button>
                                                            )}</td>
                                                        </tr>
                                                    ))}
                                                    {(!data.zfs || data.zfs.length === 0) && <tr><td colSpan={5} className="text-center py-4" style={{color: '#728b9a'}}>{t('noZfsPools')}</td></tr>}
                                                </tbody>
                                            </table>
                                            {/* the pool picked above, in full */}
                                            {zfsPool && (
                                                <ZfsPoolDetail corporate clusterId={clusterId} node={node} pool={zfsPool} onClose={() => setZfsPool(null)} />
                                            )}
                                        </div>
                                    )}
                                </div>
                            </div>
                        )}

                        {/* VMs Tab */}
                        {activeDetailTab === 'incus-storage' && crIncus && (
                            <CrBoundary key={`${navKey}/incus-storage`} id="node-incus-storage">
                                <CrNodeIncusStorage clusterId={clusterId} node={node} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'incus-network' && crIncus && (
                            <CrBoundary key={`${navKey}/incus-network`} id="node-incus-network">
                                <CrNodeIncusNetworks clusterId={clusterId} node={node} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'incus-syslog' && crIncus && (
                            <CrBoundary key={`${navKey}/incus-syslog`} id="node-incus-syslog">
                                <CrNodeIncusSyslog clusterId={clusterId} node={node} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'incus-system' && crIncusSsh.includes('incus-system') && (
                            <CrBoundary key={`${navKey}/incus-system`} id="node-incus-system">
                                <CrNodeIncusSystem clusterId={clusterId} node={node} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'incus-hardware' && crIncusHw && (
                            <CrBoundary key={`${navKey}/incus-hardware`} id="node-incus-hardware">
                                <CrNodeIncusHardware clusterId={clusterId} node={node} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'vms' && (isCorpRedesigned ? (
                            // LW Nov 2026 - the redesign: search, filters and sorting of the node's guests (cr_node.js)
                            <CrBoundary key={navKey} id="node-guests">
                                <CrNodeGuests node={node} guests={nodeVms} onSelectVm={onSelectVm} />
                            </CrBoundary>
                        ) : (
                            <div>
                                <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('vmsOnNode')} ({nodeVms.length})</span>
                                <table className="corp-datagrid">
                                    <thead><tr><th>{t('name')}</th><th>VMID</th><th>{t('type')}</th><th>{t('status')}</th><th>CPU</th><th>{t('memory') || 'Memory'}</th></tr></thead>
                                    <tbody>
                                        {nodeVms.sort((a, b) => (a.name || '').localeCompare(b.name || '')).map(vm => (
                                            <tr key={vm.vmid} className="cursor-pointer" onClick={() => onSelectVm && onSelectVm(vm)}>
                                                <td className="flex items-center gap-1.5">
                                                    {vm.type === 'lxc'
                                                        ? <Icons.Box className="w-3 h-3" style={{color: vm.status === 'running' ? '#49afd9' : '#728b9a'}} />
                                                        : <Icons.Monitor className="w-3 h-3" style={{color: vm.status === 'running' ? '#60b515' : '#728b9a'}} />
                                                    }
                                                    <span style={{color: '#49afd9'}}>{vm.name || '-'}</span>
                                                </td>
                                                <td>{vm.vmid}</td>
                                                <td>{vm.type === 'qemu' ? 'QEMU' : 'LXC'}</td>
                                                <td><span className={`corp-badge ${vm.status === 'running' ? 'corp-badge-running' : 'corp-badge-stopped'}`}>{vm.status === 'running' ? t('running') : t('stopped')}</span></td>
                                                <td>{vm.maxcpu ? `${((vm.cpu || 0) * 100).toFixed(1)}%` : '-'}</td>
                                                <td>{vm.maxmem ? `${formatBytes(vm.mem)} / ${formatBytes(vm.maxmem)}` : '-'}</td>
                                            </tr>
                                        ))}
                                        {nodeVms.length === 0 && <tr><td colSpan={6} className="text-center py-4" style={{color: '#728b9a'}}>No VMs on this node</td></tr>}
                                    </tbody>
                                </table>
                            </div>
                        ))}

                        {/* Hardware Tab (#609 in-band BMC) */}
                        {activeDetailTab === 'hardware' && (
                            <div className={crHw ? 'cr-nc-page cr-nh-page' : 'space-y-6'}>
                                {/* LW Nov 2026 - the redesign: every sensor by kind with its limits and state, the history (cr_node.js) */}
                                {crHw && (
                                    <CrBoundary key={`${navKey}-basics`} id="node-hw-basics">
                                        <CrNodeHwBasics summary={data.summary} disks={data.disksRead} loading={loading}
                                            onReadDisks={() => loadTabData('disks')}
                                            onOpenDisks={() => { setConfigSubTab('disks'); setActiveDetailTab('configure'); }} />
                                    </CrBoundary>
                                )}
                                {crHw && (
                                    <CrNodeHardware node={node} read={data.sensorsRead} temps={data.tempsRead} bmc={crBmc}
                                        loading={loading} onReload={() => loadTabData('sensors')}>
                                        <CrBoundary key={`${navKey}-pci`} id="node-pci">
                                            <CrNodePci read={data.pciRead} loading={loading} onReload={() => loadTabData('pci')} />
                                        </CrBoundary>
                                    </CrNodeHardware>
                                )}
                                {crHw && <div data-cr-nh-bmc-anchor="" />}
                                <fieldset disabled={haReadOnly} className={crHw ? 'contents cr-nh-inband' : 'contents'}>
                                    <HardwareMonitoringPanel clusterId={clusterId} node={node} t={t} addToast={addToast} getAuthHeaders={getAuthHeaders}
                                        {...(crHw ? { onCrState: setCrBmc } : {})} />
                                </fieldset>
                                {/* #601 — lm-sensors panel + temperature chart (was fetched but never rendered on the Corporate node view) */}
                                {!crHw && data.sensors && data.sensors.length > 0 && (
                                    <div className="p-4 bg-proxmox-dark rounded-lg border border-proxmox-border">
                                        <div className="flex items-center justify-between mb-3">
                                            <h4 className="font-medium text-white flex items-center gap-2">
                                                <Icons.Activity className="w-4 h-4" />
                                                {t('sensors') || 'Sensors'}
                                                <span className="text-xs text-gray-500 font-normal">({data.sensors.length})</span>
                                            </h4>
                                            <button onClick={() => loadTabData('sensors')} className="p-1.5 hover:bg-proxmox-hover rounded text-gray-400 hover:text-white">
                                                <Icons.RefreshCw className="w-3.5 h-3.5" />
                                            </button>
                                        </div>
                                        <div className="overflow-x-auto">
                                            <table className="w-full text-sm">
                                                <thead className="text-xs text-gray-400">
                                                    <tr>
                                                        <th className="text-left p-2">Chip</th>
                                                        <th className="text-left p-2">{t('sensor') || 'Sensor'}</th>
                                                        <th className="text-right p-2">{t('value') || 'Value'}</th>
                                                        <th className="text-right p-2">Max</th>
                                                        <th className="text-right p-2">Crit</th>
                                                        <th className="text-center p-2">Alarm</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {data.sensors.map((s, idx) => {
                                                        const unit = s.kind === 'temp' ? '°C' : s.kind === 'fan' ? 'RPM' : s.kind === 'volt' ? 'V' : '';
                                                        let clr = '';
                                                        if (s.alarm) clr = '#f54f47';
                                                        else if (s.kind === 'temp' && s.crit && s.value >= s.crit) clr = '#f54f47';
                                                        else if (s.kind === 'temp' && s.max && s.value >= s.max) clr = '#efc006';
                                                        return (
                                                            <tr key={idx} className="border-t border-proxmox-border hover:bg-proxmox-darker/40">
                                                                <td className="p-2 text-gray-500 font-mono text-xs">{s.chip}</td>
                                                                <td className="p-2 text-white">{s.label}</td>
                                                                <td className="p-2 text-right font-mono" style={{color: clr || '#e6edf3'}}>{s.value != null ? `${typeof s.value === 'number' ? s.value.toFixed(1) : s.value} ${unit}` : '-'}</td>
                                                                <td className="p-2 text-right font-mono text-gray-500">{s.max != null ? `${typeof s.max === 'number' ? s.max.toFixed(0) : s.max} ${unit}` : '-'}</td>
                                                                <td className="p-2 text-right font-mono text-gray-500">{s.crit != null ? `${typeof s.crit === 'number' ? s.crit.toFixed(0) : s.crit} ${unit}` : '-'}</td>
                                                                <td className="p-2 text-center">{s.alarm ? <span style={{color: '#f54f47'}}>!</span> : <span style={{color: '#60b515'}}>ok</span>}</td>
                                                            </tr>
                                                        );
                                                    })}
                                                </tbody>
                                            </table>
                                        </div>
                                        <div className="px-2 py-2 text-xs text-gray-500 mt-1">
                                            {t('sensorsHint') || 'Hardware sensors via lm-sensors. Cells in red exceed the critical threshold, yellow exceed max.'}
                                        </div>
                                        {data.tempHistory && data.tempHistory.length >= 2 && (() => {
                                            const vals = data.tempHistory.map(p => p.temp).filter(v => typeof v === 'number');
                                            if (vals.length < 2) return null;
                                            const w = 480, h = 60, pad = 4;
                                            const mx = Math.max(...vals), mn = Math.min(...vals), flat = mx === mn, rng = (mx - mn) || 1;
                                            const pts = vals.map((v, i) => {
                                                const x = pad + (i / (vals.length - 1)) * (w - 2 * pad);
                                                const y = flat ? h / 2 : pad + (1 - (v - mn) / rng) * (h - 2 * pad);
                                                return `${x},${y}`;
                                            }).join(' ');
                                            const cur = vals[vals.length - 1];
                                            const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
                                            const clr = cur >= 85 ? '#f54f47' : cur >= 75 ? '#efc006' : '#60b515';
                                            return (
                                                <div className="mt-3 pt-3 border-t border-proxmox-border">
                                                    <div className="flex items-center justify-between mb-1">
                                                        <span className="text-xs font-medium text-gray-300">{t('tempHistoryTitle') || 'Temperature over time (hottest sensor)'}</span>
                                                        <span className="text-xs text-gray-500">{vals.length} {t('samples') || 'samples'}</span>
                                                    </div>
                                                    <svg width="100%" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className="block" style={{ height: '60px' }}>
                                                        <polyline fill="none" stroke={clr} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" points={pts} />
                                                    </svg>
                                                    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-gray-400 mt-1">
                                                        <span>{t('current') || 'Current'}: <span className="font-mono" style={{ color: clr }}>{cur.toFixed(1)} °C</span></span>
                                                        <span>{t('min') || 'Min'}: <span className="font-mono">{mn.toFixed(1)} °C</span></span>
                                                        <span>{t('max') || 'Max'}: <span className="font-mono">{mx.toFixed(1)} °C</span></span>
                                                        <span>{t('avg') || 'Avg'}: <span className="font-mono">{avg.toFixed(1)} °C</span></span>
                                                    </div>
                                                </div>
                                            );
                                        })()}
                                    </div>
                                )}
                            </div>
                        )}

                        {/* Shell Tab */}
                        {activeDetailTab === 'shell' && haConsolesElsewhere && <HaConsoleOnActive />}
                        {activeDetailTab === 'shell' && !haConsolesElsewhere && (isCorpRedesigned ? (
                            // LW Nov 2026 - Corporate Redesigned: the session's state above the one terminal (cr_nodemisc.js)
                            <CrBoundary key={navKey} id="node-shell">
                                <CrNodeShell node={node} clusterId={clusterId} addToast={addToast} />
                            </CrBoundary>
                        ) : (
                            // NS #727 — clip (not hidden) so Firefox's selection-autoscroll can't
                            // scroll this panel; hidden boxes stay programmatically scrollable, clip doesn't.
                            <div className="bg-black border border-proxmox-border" style={{height: '500px', overflow: 'clip'}}>
                                <NodeShellTerminal node={node} clusterId={clusterId} addToast={addToast} />
                            </div>
                        ))}

                        {/* Subscription Tab - LW Nov 2026: Corporate Redesigned draws what a Proxmox VE node reports (cr_nodemisc.js) */}
                        {activeDetailTab === 'subscription' && crHw && (
                            <CrBoundary key={navKey} id="node-subscription">
                                <CrNodeSubscription node={node} read={data.subscriptionRead} loading={loading}
                                    onReload={() => loadTabData('subscription')} />
                            </CrBoundary>
                        )}
                        {activeDetailTab === 'subscription' && !crHw && (
                            <div>
                                <span className="text-[13px] font-medium mb-3 block" style={{color: '#e9ecef'}}>{t('subscriptionInfo')}</span>
                                {loading && !data.subscription ? (
                                    <div className="flex items-center justify-center h-32"><Icons.RotateCw className="w-5 h-5 animate-spin" style={{color: '#49afd9'}} /></div>
                                ) : (
                                    <table className="corp-property-grid">
                                        <tbody>
                                            <tr><td>{t('status')}</td><td style={{color: data.subscription?.status === 'Active' ? '#60b515' : data.subscription?.status === 'notfound' ? '#728b9a' : '#efc006'}}>{data.subscription?.status || 'No subscription'}</td></tr>
                                            <tr><td>Server ID</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.subscription?.serverid || '-'}</td></tr>
                                            <tr><td>Product</td><td>{data.subscription?.productname || '-'}</td></tr>
                                            <tr><td>Key</td><td style={{fontFamily: 'monospace', fontSize: '12px'}}>{data.subscription?.key || '-'}</td></tr>
                                            <tr><td>Next Due</td><td>{data.subscription?.nextduedate || '-'}</td></tr>
                                        </tbody>
                                    </table>
                                )}
                            </div>
                        )}
                    </div>

                    {showMaintConfirm && !haReadOnly && (
                        <MaintenanceDialog clusterId={clusterId} node={node} options={maintOptions} onOptions={setMaintOptions} incus={crIncus}
                            onCancel={() => setShowMaintConfirm(false)}
                            onConfirm={() => { setShowMaintConfirm(false); onMaintenanceToggle(node, true, maintOptions); }} />
                    )}
                    {crLeave && <CrNcLeave node={node} ids={Object.keys(crDirtyRef.current)} onKeep={() => setCrLeave(null)} onDiscard={crDiscard} />}
                    {updAsk && updAsk.row && !haReadOnly && (
                        <CrUpdNodeDialog key={node} row={updAsk.row} reading={!!updAsk.reading} canReboot={crCan('node.reboot')}
                            onCancel={() => setUpdAsk(null)} onStart={crStartUpdate} />
                    )}
                    {updAsk && updAsk.classic && !haReadOnly && (
                        <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/60" data-corp-node-update-ask="">
                            <div className="w-full max-w-sm bg-proxmox-card border border-proxmox-border p-5">
                                <h3 className="text-[14px] font-semibold mb-2" style={{color: '#e9ecef'}}>{t('startUpdate') || 'Start Update'}: {node}</h3>
                                <label className="flex items-center gap-2 text-[13px] mb-4" style={{color: '#adbbc4'}}>
                                    <input type="checkbox" checked={!!updAsk.reboot} onChange={(e) => { const on = e.target.checked; setUpdAsk(a => ({ ...a, reboot: on })); }} />
                                    {t('rebootAfterUpdate') || 'Reboot after update'}
                                </label>
                                <div className="flex justify-end gap-2">
                                    <button onClick={() => setUpdAsk(null)} className="px-3 py-1.5 text-[13px] border border-proxmox-border hover:text-white" style={{color: '#adbbc4'}}>{t('cancel')}</button>
                                    <button onClick={() => { const rb = !!updAsk.reboot; setUpdAsk(null); onStartUpdate(node, rb); }} className="px-3 py-1.5 text-[13px] text-white" style={{background: '#49afd9', border: '1px solid #3d9bc2'}}>{t('startUpdate') || 'Start'}</button>
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            );
        }
