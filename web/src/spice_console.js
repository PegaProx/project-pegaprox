        // ═══════════════════════════════════════════════
        // LW Dec 2026 (#542, phase 3b) - the graphical console of an Incus VM: SPICE in the page.
        // The server opens a session of PegaProx for the guest (POST .../incus/vms/<vmid>/spice-session)
        // and answers its id and the path of its socket, never a secret of Incus. The glue of the server
        // (static/js/pegaprox-spice.js, around spice-html5 vendored under static/js/spice, LGPL-3.0-or-later,
        // see NOTICE) is loaded once a console opens: spice-html5 opens each of its channels (main, display,
        // inputs, cursor, ...) as a socket to that path, the server relays each one to a channel of the vga
        // console of Incus and closes them all when the session ends, with a close code that says why.
        // The console lock of Incus is shared by the text and the graphical console: one at a time, and
        // only an administrator takes over one that another client holds (force)
        // ═══════════════════════════════════════════════

        const INCUS_SPICE_GLUE = '/static/js/pegaprox-spice.js';
        let incusSpiceLib = null;
        function incusSpiceLoad() {
            // a module script (spice-html5 is ES modules, the bundle is not); it sets window.PegaproxSpice. A load
            // that failed is tried again
            if (!incusSpiceLib) {
                incusSpiceLib = import(INCUS_SPICE_GLUE).then(() => {
                    if (!window.PegaproxSpice || typeof window.PegaproxSpice.open !== 'function') throw new Error('no PegaproxSpice');
                    return window.PegaproxSpice;
                }).catch(e => { incusSpiceLib = null; throw e; });
            }
            return incusSpiceLib;
        }

        // spice-html5 names its canvases spice_surface_<n> in the document, so two sessions in one page draw
        // into each other's: the one that opens ends the one before it
        let incusSpiceOwner = null;
        // LW Dec 2026 - and spice-html5 finds its screen by document.getElementById: one id per mounted screen, a VM 100
        // of another cluster has a screen of its own (a console tab that stepped aside stays mounted)
        let incusSpiceScreens = 0;

        // the session id of an answer: session as the route gives it (sid, session_id taken as well)
        function incusSpiceSid(data) {
            if (!data || typeof data !== 'object') return '';
            const sid = [data.session, data.sid, data.session_id].find(v => typeof v === 'string' && v);
            return sid && /^[A-Za-z0-9_-]{16,128}$/.test(sid) ? sid : '';
        }

        // the socket every channel opens, on this origin: the path the answer names when it is the one of this
        // cluster and session, else the one the route builds. Only the session id of PegaProx is in it
        function incusSpicePath(clusterId, sid, data) {
            const own = `/api/clusters/${encodeURIComponent(clusterId)}/incus/spice/${encodeURIComponent(sid)}/ws`;
            return data && data.path === own ? data.path : own;
        }

        // a refusal of the console lock (the text or the graphical console of the guest is open elsewhere): the main
        // channel closed with 4409 (api/incus_spice_api.py CLOSE_BUSY), or the words of Incus
        const INCUS_SPICE_BUSY = 4409;
        const incusSpiceHeld = (code, message) => code === 'INCUS_CONSOLE_IN_USE' || /already connected|console in use/i.test(String(message || ''));

        // one graphical console. onState(state, message, code): loading, connected, ended or error
        function IncusSpiceScreen({ vm, clusterId, force = false, onState }) {
            const { t } = useTranslation();
            const { getAuthHeaders } = useAuth();
            const [state, setState] = useState('loading');
            const [why, setWhy] = useState('');
            const connRef = useRef(null);
            const onStateRef = useRef(onState);
            onStateRef.current = onState;
            const screenSeq = useRef(0);
            if (!screenSeq.current) screenSeq.current = ++incusSpiceScreens;
            const screenId = `incus-spice-${String(vm.vmid).replace(/[^0-9]/g, '')}-${screenSeq.current}`;

            useEffect(() => {
                let gone = false;
                // ended by another console that opened: what is still starting here opens nothing (LW Dec 2026)
                let ended = false;
                let last = 'loading';
                let wasUp = false;
                const say = (next, message = '', code = '') => {
                    if (gone) return;
                    last = next;
                    setState(next);
                    setWhy(message);
                    if (onStateRef.current) onStateRef.current(next, message, code);
                };
                const stop = () => {
                    const handle = connRef.current;
                    connRef.current = null;
                    if (handle) try { handle.close(); } catch (_) {}
                };
                const mine = { end: (message) => { ended = true; stop(); say('ended', message); } };
                const away = () => gone || ended || incusSpiceOwner !== mine;
                if (incusSpiceOwner && incusSpiceOwner !== mine) incusSpiceOwner.end(t('incusSpiceOtherOpened'));
                incusSpiceOwner = mine;
                (async () => {
                    const r = await incusApi(getAuthHeaders, 'POST',
                        `/clusters/${encodeURIComponent(clusterId)}/incus/vms/${encodeURIComponent(vm.vmid)}/spice-session`,
                        force ? { force: true } : {});
                    if (away()) return;
                    const sid = r.ok ? incusSpiceSid(r.data) : '';
                    if (!sid) {
                        const said = r.ok ? t('incusSpiceNoSession') : PegaProxApiErrors.coded(r.data, t, r.status ? t('incusSpiceRefused') : t('connectionError'));
                        say('error', said, r.code);
                        return;
                    }
                    let glue;
                    try {
                        glue = await incusSpiceLoad();
                    } catch (e) {
                        if (!away()) say('error', t('incusSpiceNoClient'));
                        return;
                    }
                    if (away()) return;
                    try {
                        connRef.current = glue.open({
                            path: incusSpicePath(clusterId, sid, r.data), screenId,
                            onsuccess: () => { wasUp = true; say('connected'); },
                            // spice-html5 tells a channel that ends only as a protocol error: said once, the session is over
                            onerror: (e) => {
                                if (last === 'ended' || last === 'error') return;
                                say(last === 'connected' ? 'ended' : 'error', (e && e.message) || t('incusSpiceLost'));
                            },
                            // the server says why it closed the main channel (its close code and reason: a console another
                            // client holds, no right, idle, ended); a held console is a refusal, whatever had linked by then
                            onclose: (ev) => {
                                // LW Dec 2026 - the client torn down as well (its surfaces and listeners of the
                                // document): spice-html5 does not stop itself when its main socket closes
                                stop();
                                if (!ev || (!ev.reason && ev.code !== INCUS_SPICE_BUSY)) return;
                                const held = ev.code === INCUS_SPICE_BUSY;
                                say(wasUp && !held ? 'ended' : 'error', ev.reason || t('incusSpiceRefused'), held ? 'INCUS_CONSOLE_IN_USE' : '');
                            },
                        });
                    } catch (e) {
                        say('error', (e && e.message) || t('incusSpiceLost'));
                        return;
                    }
                    if (!connRef.current) say('error', t('incusSpiceLost'));
                })();
                return () => {
                    gone = true;
                    if (incusSpiceOwner === mine) incusSpiceOwner = null;
                    stop();
                };
            }, [clusterId, vm.vmid, force]);

            const cad = () => {
                const handle = connRef.current;
                if (handle) try { handle.ctrlAltDel(); } catch (_) {}
            };
            return (
                <div className="w-full h-full relative overflow-auto bg-black" data-incus-spice={vm.vmid} data-incus-spice-state={state}>
                    {state === 'connected' && (
                        <div className="absolute top-2 right-2 z-10 flex gap-2">
                            <button type="button" onClick={cad} data-incus-spice-cad=""
                                className="px-2 py-1 rounded text-xs bg-proxmox-dark border border-proxmox-border text-gray-300 hover:text-white">
                                {t('incusSpiceCad')}
                            </button>
                        </div>
                    )}
                    <div id={screenId} className="spice-screen w-full" data-incus-spice-screen="" />
                    {state === 'loading' && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/80">
                            <span className="text-gray-400">{t('connectingWs')}…</span>
                        </div>
                    )}
                    {(state === 'error' || state === 'ended') && (
                        <div className="absolute inset-0 flex items-center justify-center bg-black/80 p-6">
                            <p className={`text-sm text-center ${state === 'error' ? 'text-red-400' : 'text-yellow-400'}`} data-incus-spice-why={state}
                                style={{ overflowWrap: 'anywhere' }}>
                                {state === 'ended' ? t('incusSpiceEnded') : t('incusSpiceFailed')}{why ? `: ${why}` : ''}
                            </p>
                        </div>
                    )}
                </div>
            );
        }
