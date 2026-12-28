        // Keep API failures actionable without making every caller repeat the
        // response parsing. A missing or non-JSON response still gets the
        // caller's operation-specific fallback.
        const PegaProxApiErrors = {
            async message(response, fallback) {
                if (!response) return fallback;
                const body = await response.json().catch(() => null);
                const error = typeof body?.error === 'string' ? body.error.trim() : '';
                return error || fallback;
            },
            // LW Nov 2026 - the same for a body read already, where the error can also be what
            // Proxmox VE said per field of a request it refused ({dport: "invalid icmp-type ..."})
            said(body, fallback) {
                const error = body && body.error;
                if (error && typeof error === 'object') {
                    const parts = Object.entries(error).map(([field, msg]) => `${field}: ${String(msg).trim()}`);
                    return parts.length ? parts.join('; ') : fallback;
                }
                return (typeof error === 'string' && error.trim()) || fallback;
            },
            // LW Dec 2026 - codes that get a headline in the UI's language. The server's own
            // sentence (error, or message on a 202) follows it: it names the node, datastore or
            // job, and the headline alone would not say which
            CODES: {
                OCFS2_FILL_LOCKED: 'apiErrOcfs2FillLocked',
                OCFS2_MAINTENANCE_REFUSED: 'apiErrOcfs2MaintRefused',
                OCFS2_REBOOT_HELD: 'apiErrOcfs2RebootHeld',
                OCFS2_REJOIN_STARTED: 'apiErrOcfs2RejoinStarted',
                OCFS2_REJOIN_FAILED: 'apiErrOcfs2RejoinFailed',
                // LW Dec 2026 (#542) - Incus: the CVE scan, the client certificate, a project, a drift finding
                INCUS_SCAN_RUNNING: 'apiErrIncusScanRunning',
                INCUS_APT_NO_LISTS: 'apiErrIncusAptNoLists',
                INCUS_APT_FAILED: 'apiErrIncusAptFailed',
                INCUS_ROTATE_BUSY: 'apiErrIncusRotateBusy',
                INCUS_ROTATION_NOT_STORED: 'apiErrIncusRotationNotStored',
                INCUS_OLD_CERTIFICATES_FULL: 'apiErrIncusOldCertsFull',
                INCUS_RESTRICTION_CHANGED: 'apiErrIncusRestrictionChanged',
                INCUS_ROTATE_FAILED: 'apiErrIncusRotateFailed',
                CLUSTER_CHANGED: 'apiErrClusterChanged',
                INCUS_PROJECT_BUSY: 'apiErrIncusProjectBusy',
                DRIFT_EVENT_NOT_OPEN: 'apiErrDriftEventNotOpen',
            },
            coded(body, t, fallback) {
                const code = body && typeof body.code === 'string' ? body.code : '';
                const key = Object.prototype.hasOwnProperty.call(PegaProxApiErrors.CODES, code) ? PegaProxApiErrors.CODES[code] : '';
                const said = PegaProxApiErrors.said(body, '')
                    || (body && typeof body.message === 'string' ? body.message.trim() : '');
                if (!key) return said || fallback;
                return said ? `${t(key)}: ${said}` : t(key);
            },
            // LW Oct 2026 (#1142) - the codes PegaProx answers a 401 with when the session or
            // token of this browser is gone. A 401 without one is not ours to act on: it came
            // from a system behind PegaProx (an ESXi server with a changed password) or a proxy.
            SESSION_LOST: ['AUTH_REQUIRED', 'ACCOUNT_DELETED', 'ACCOUNT_DISABLED', 'INVALID_SESSION',
                           'INVALID_TOKEN', 'HA_FORWARD_STALE_SIGN_IN'],
            sessionLost(body) {
                return !!body && PegaProxApiErrors.SESSION_LOST.includes(body.code);
            }
        };
