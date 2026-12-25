// The SPICE console of an Incus VM: what the console page calls, around spice-html5
// (static/js/spice, vendored unchanged from upstream). LW Dec 2026 - Incus phase 3b (#542)
//
// Load it as a module (<script type="module" src="/static/js/pegaprox-spice.js">); it sets
// window.PegaproxSpice and fires 'pegaprox-spice-ready' on window.
//
//   PegaproxSpice.open({path, screenId, messageId, onsuccess, onerror, onclose}) -> handle
//     path       the "path" POST .../incus/vms/<vmid>/spice-session answered
//     screenId   id of the element spice-html5 draws into; messageId optional
//     onsuccess  the main channel linked
//     onerror    ({message}) of spice-html5, the socket address taken out
//     onclose    ({code, reason}) once the main channel's socket closed; the relay's code
//                says why: 1000 ended, 1003 not SPICE, 1008 refused, 1009 too big,
//                1011 Incus failed, 1013 no room, 4408 idle, 4409 console in use (an
//                admin may open it again with force), 4429 the account has too many
//   handle: close(), ctrlAltDel(), typeText(text), resize()
//
// spice-html5 writes the address of its socket into the browser console and into its
// message element, on success and on errors. It goes through here as '[console socket]';
// the address holds the session id of PegaProx and nothing else anyway.
import * as SpiceHtml5 from './spice/src/main.js';

const HIDDEN = '[console socket]';
const PATH_RE = /^\/api\/clusters\/[^/?#]+\/incus\/spice\/[A-Za-z0-9_-]+\/ws$/;
const ADDRESS_RE = /(?:wss?:\/\/[^\s"'<>]*)?\/api\/clusters\/[^\s"'<>/]+\/incus\/spice\/[^\s"'<>/]+\/ws/g;

function redact(text) {
    return String(text).replace(ADDRESS_RE, HIDDEN);
}

// every channel of spice-html5 logs through these three of its base prototype
(function hideAddress() {
    const base = Object.getPrototypeOf(SpiceHtml5.SpiceMainConn.prototype);
    for (const name of ['log_info', 'log_warn', 'log_err']) {
        const orig = base[name];
        if (typeof orig !== 'function' || orig.pegaproxRedacted) continue;
        const wrapped = function (...args) {
            return orig.apply(this, args.map(redact));
        };
        wrapped.pegaproxRedacted = true;
        base[name] = wrapped;
    }
})();

function socketAddress(path) {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}${path}`;
}

function call(fn, arg) {
    if (typeof fn !== 'function') return;
    try { fn(arg); } catch (e) { console.log('ERROR: ' + redact((e && e.message) || e)); }
}

function open(options) {
    const o = options || {};
    if (typeof o.path !== 'string' || !PATH_RE.test(o.path)) {
        throw new Error('Not the socket of a SPICE console');
    }
    let sc = null;
    let done = false;
    const failed = (e) => call(o.onerror, { message: redact((e && e.message) || (e && e.type) || e || 'error') });
    try {
        sc = new SpiceHtml5.SpiceMainConn({
            uri: socketAddress(o.path),
            password: '',
            screen_id: o.screenId,
            message_id: o.messageId,
            onerror: failed,
            onsuccess: (m) => call(o.onsuccess, m),
            onagent: (conn) => {
                try { SpiceHtml5.resize_helper(conn || sc); } catch (_) { /* no agent size */ }
            },
        });
    } catch (e) {
        failed(e);
        return null;
    }
    sc.ws.addEventListener('close', (ev) => {
        if (done) return;
        done = true;
        call(o.onclose, { code: ev.code, reason: redact(ev.reason || '') });
    });
    return {
        close() {
            done = true;
            try { sc.stop(); } catch (_) { /* gone already */ }
        },
        ctrlAltDel() { SpiceHtml5.sendCtrlAltDel(sc); },
        typeText(text) { SpiceHtml5.typeText(sc, String(text)); },
        resize() {
            try { SpiceHtml5.resize_helper(sc); } catch (_) { /* not linked yet */ }
        },
    };
}

window.PegaproxSpice = { open, redact };
window.dispatchEvent(new CustomEvent('pegaprox-spice-ready'));
