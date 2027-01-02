"""Central SSH host-key verification for every paramiko connection PegaProx makes.

Background
----------
PegaProx connects over SSH to a fleet of hosts (PVE nodes, PBS, ESXi, XCP-ng,
storage boxes) whose host keys are not provisioned ahead of time. The historical
code used ``paramiko.AutoAddPolicy`` / ``WarningPolicy``, which accept an unknown
host key silently — flagged as a critical MitM exposure (an attacker sitting
between the hub and a node could impersonate it and capture credentials/commands).

You cannot simply switch to ``RejectPolicy``: with no pre-seeded known_hosts every
connection would fail, breaking HA fencing, V2P, storage sync, VNC tunnels, etc.

Model
-----
**Trust-on-first-use (TOFU), reject-on-change** — the standard for a fleet tool:

* paramiko itself raises ``BadHostKeyException`` when a host **already in
  known_hosts** presents a *different* key. That is the actual MitM protection,
  and it only works if known_hosts is *loaded* — which several call sites did not
  do. This module makes loading + persisting uniform, so a changed key is rejected
  everywhere on the next connection.
* The *first* time a host is seen (missing key) this policy writes the key to
  known_hosts before the login and continues, as a fleet tool needs it. A key that
  cannot be written is not trusted. It logs every newly-recorded key for audit.
* **Strict mode** (opt-in via ``PEGAPROX_SSH_STRICT_HOST_KEYS=1``) rejects any host
  not already in known_hosts, for high-assurance deployments that seed known_hosts
  out-of-band.

This module imports nothing from ``pegaprox`` so any layer can use it without
circular-import risk. paramiko is passed in by the caller (several call sites
import it lazily).
"""

import os
import stat
import errno
import hashlib
import logging
import tempfile
import threading

# known_hosts lives in the REAL runtime config dir (the one that holds pegaprox.db),
# i.e. <cwd>/config — NOT pegaprox/config inside the package (which does not exist at
# runtime). Using the wrong path silently no-op'd every save(), so the historical
# "TOFU" never actually persisted a key and thus never rejected a changed one.
try:
    from pegaprox.constants import CONFIG_DIR as _CONFIG_DIR
except Exception:
    _CONFIG_DIR = 'config'
_KNOWN_HOSTS = os.path.abspath(os.path.join(_CONFIG_DIR, '.ssh_known_hosts'))

_persist_lock = threading.Lock()
_log = logging.getLogger('pegaprox.ssh')


def strict_host_keys_enabled() -> bool:
    """Whether unknown host keys should be rejected instead of trusted-on-first-use.

    Opt-in and off by default so existing deployments keep working. High-assurance
    setups can turn it on after seeding config/.ssh_known_hosts out-of-band.
    """
    return os.environ.get('PEGAPROX_SSH_STRICT_HOST_KEYS', '').strip().lower() in (
        '1', 'true', 'yes', 'on')


def pins_host_keys_here() -> bool:
    """False on a warm standby (#625). Its known_hosts is the leader's copy and the next
    sync replaces the file, so a key pinned here would not last, and one pinned through
    a man in the middle would be trusted until then. A standby checks against the keys
    it holds and refuses a host it does not know yet.

    Imported when asked, not at the top: this module stays importable from anywhere."""
    try:
        from pegaprox.core import ha
    except Exception:
        return True
    return not ha.is_standby()


def _not_known_here(address):
    # the leader pins a key under the address it connects to, and a standby looks it up
    # under the one it tried: a member that reaches the node elsewhere (another site or
    # VLAN) finds no key, whatever the leader holds
    return (f"host key of {address} is not known here yet - open a shell to it on the "
            f"leader once. This standby only has the keys the leader pinned; if the leader "
            f"reaches this node at another address than {address}, its key is pinned under "
            "that one")


def _unreadable_refusal(address):
    # NS Oct 2026 - paramiko's load() raises on a truncated entry and drops every line after
    # it, so the pins behind it read as unknown hosts. Trusting those on first use is the
    # MitM window the pins close. The reason is logged; the message stays generic.
    return (f"config/.ssh_known_hosts could not be read, so the host key of {address} cannot "
            "be checked against its pin - refusing to trust it on first use. Repair or remove "
            "the damaged line (see the log) and connect again")


def _unwritable_refusal(address):
    # a key we cannot store is trusted on this connect and again on the next one, with
    # any key - so no first use without the pin on disk
    return (f"config/.ssh_known_hosts could not be written, so the host key of {address} "
            "cannot be pinned - refusing to trust it on first use. Check the permissions and "
            "free space of the config folder (see the log) and connect again")


def _known_hosts_writable():
    # the save puts a temp file next to known_hosts and renames it over, so the folder
    # has to take new files and an existing file must not be read-only
    target = os.path.realpath(_KNOWN_HOSTS)
    if os.path.exists(target) and not os.access(target, os.W_OK):
        return False
    return os.access(os.path.dirname(target) or '.', os.W_OK | os.X_OK)


def _write_known_hosts(write):
    """Replace known_hosts with what `write(path)` puts into a temp file next to it.

    paramiko's save() opens the file with 'w', so a write that failed half way (disk
    full) left the lines before it, still parsable, and every pin after them read as an
    unknown host. A temp file renamed over it leaves either the old file or the new one."""
    target = os.path.realpath(_KNOWN_HOSTS)
    st = None
    if os.path.exists(target):
        # what the old in-place write refused, the rename would quietly get past
        if not os.access(target, os.W_OK):
            raise PermissionError(errno.EACCES, 'known_hosts is read-only', target)
        st = os.stat(target)
    fd, tmp = tempfile.mkstemp(prefix='.ssh_known_hosts.', dir=os.path.dirname(target) or '.')
    os.close(fd)
    try:
        write(tmp)
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if st is not None:
            os.chmod(tmp, stat.S_IMODE(st.st_mode))
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _unpinned_type_refusal(paramiko, hostname, keytype):
    return paramiko.SSHException(
        f"host {hostname} is known but presented an unpinned key type "
        f"({keytype}) - refusing (possible downgrade/MitM). Remove its "
        "config/.ssh_known_hosts entry to re-pin.")


def cli_hostkey_opts(host=None, port=22, known_hosts=None):
    """Host-key options for subprocess ``ssh``/``scp``/``sshfs`` commands.

    Returns ``(strict_value, known_hosts_path)`` to replace the insecure
    ``StrictHostKeyChecking=no`` + ``UserKnownHostsFile=/dev/null`` combo:
    * ``accept-new`` accepts a brand-new host but REJECTS a changed key (MitM),
      upgraded to ``yes`` (reject unknown too) under strict mode;
    * pinned to the SAME known_hosts file the paramiko paths use, so a key learned
      by one path is verified by the other.
    ``yes`` on a standby as well, which pins nothing (pins_host_keys_here).

    MK Dec 2026 - ``host`` and ``port``: what the command dials. ``yes`` where
    ``known_hosts`` (the file it reads, ours by default) already pins a key there
    (host_key_pinned), as the paramiko paths take no new key for a known host. OpenSSH
    refuses a key that is not the pinned one either way; ``yes`` keeps it from trusting
    one on first use where it does not find that pin under the name it looks up (it
    lowercases the host, so a hashed entry of a mixed-case name is none to it).
    Without a host, as before.
    """
    kh = known_hosts or _KNOWN_HOSTS
    if strict_host_keys_enabled() or not pins_host_keys_here():
        return 'yes', kh
    if host and host_key_pinned(host, port, known_hosts=kh):
        return 'yes', kh
    return 'accept-new', kh


def _pin_first_use(paramiko, hostname, key):
    """Write the key of a host without a pin into known_hosts, before any credential goes
    out. None once it is on disk, else what the policy raises. The rules of
    verify_transport_host_key: the file is read again inside the lock, and a pin that
    landed there meanwhile decides (the same key needs no write, another key or key type
    is refused); a key that cannot be written is not trusted."""
    keytype = key.get_name()
    try:
        with _persist_lock:
            fresh = paramiko.hostkeys.HostKeys()
            try:
                if os.path.exists(_KNOWN_HOSTS):
                    fresh.load(_KNOWN_HOSTS)
            except Exception as _le:
                # a partial set written back would drop every pin behind the damaged line
                _log.warning("known_hosts unreadable (%s) - not pinning %s this round", _le, hostname)
                return paramiko.SSHException(_unreadable_refusal(hostname))
            pinned = fresh.lookup(hostname)
            if pinned is None:
                fresh.add(hostname, keytype, key)
                _write_known_hosts(fresh.save)
            elif keytype not in pinned:
                return _unpinned_type_refusal(paramiko, hostname, keytype)
            elif pinned[keytype] != key:
                return paramiko.BadHostKeyException(hostname, key, pinned[keytype])
    except Exception as e:
        _log.warning("could not write known_hosts (%s) - not trusting %s on first use", e, hostname)
        return paramiko.SSHException(_unwritable_refusal(hostname))
    return None


def _make_policy(paramiko, unreadable=False):
    strict = strict_host_keys_enabled()

    class _TofuHostKeyPolicy(paramiko.MissingHostKeyPolicy):
        """TOFU on first sight; reject-on-change is handled by paramiko itself
        (BadHostKeyException) once the key is in known_hosts."""

        def missing_host_key(self, client, hostname, key):
            fp = ''
            try:
                fp = key.get_fingerprint().hex()
            except Exception:
                pass
            if not pins_host_keys_here():
                raise paramiko.SSHException(_not_known_here(hostname))
            if unreadable:
                raise paramiko.SSHException(_unreadable_refusal(hostname))
            if strict:
                raise paramiko.SSHException(
                    "strict host-key checking: unknown SSH host key for "
                    f"{hostname} ({key.get_name()} {fp}); seed config/.ssh_known_hosts first")
            # a pin that never reaches the disk trusts any key next time
            if not _known_hosts_writable():
                _log.warning("known_hosts %s is not writable - not trusting %s on first use",
                             _KNOWN_HOSTS, hostname)
                raise paramiko.SSHException(_unwritable_refusal(hostname))
            # NS Jan 2027 - TOFU: the key goes to known_hosts here, between key exchange
            # and the login. Left to the caller's persist_host_keys(), which runs once
            # connect() returned, it was lost whenever the host turned the login down
            # (PermitRootLogin prohibit-password, a wrong user) or the disk was full: the
            # next connect was a first use again and sent the password to any key
            refusal = _pin_first_use(paramiko, hostname, key)
            if refusal is not None:
                raise refusal
            # and into the client's own set, which persist_host_keys() merges
            try:
                client._host_keys.add(hostname, key.get_name(), key)
            except Exception:
                pass
            try:
                _log.info("TOFU: recorded new SSH host key for %s (%s %s)",
                          hostname, key.get_name(), fp)
            except Exception:
                pass

    return _TofuHostKeyPolicy()


def apply_host_key_policy(client, paramiko):
    """Load known_hosts into ``client`` and set the TOFU/strict verifying policy.

    Use in place of ``client.set_missing_host_key_policy(paramiko.AutoAddPolicy())``.
    """
    unreadable = False
    try:
        if os.path.exists(_KNOWN_HOSTS):
            client.load_host_keys(_KNOWN_HOSTS)
    except Exception as e:
        # NS Oct 2026 - the keys loaded before the error still verify; a host that is
        # missing now may be one whose pin sat behind it, so no first use this round
        _log.warning("known_hosts unreadable (%s) - refusing new host keys until it is repaired", e)
        unreadable = True
    client.set_missing_host_key_policy(_make_policy(paramiko, unreadable))
    return client


def pin_as(client, paramiko, hostname, pinned_as, port=22):
    """Let ``client`` accept at ``hostname`` only the host keys pinned for ``pinned_as``.

    For a second address of a host we already know, such as a node's transfer address
    next to its management address: no trust on first use there and no key of its own.
    The client drops every other pin, holds the keys of ``pinned_as`` under ``hostname``
    and refuses anything else, so a different key or key type there ends the connect
    before any credential is sent. False when ``pinned_as`` has no pin to lend or the
    file cannot be read: then do not connect there. The caller persists nothing."""
    try:
        _port = int(port or 22)
    except (TypeError, ValueError):
        _port = 22

    def name(h):
        return h if _port == 22 else '[%s]:%d' % (h, _port)

    pins = paramiko.hostkeys.HostKeys()
    try:
        if os.path.exists(_KNOWN_HOSTS):
            pins.load(_KNOWN_HOSTS)
    except Exception as e:
        _log.warning("known_hosts unreadable (%s) - not lending the pin of %s to %s", e, pinned_as, hostname)
        return False
    entry = pins.lookup(name(pinned_as))
    if not entry:
        return False
    keys = client.get_host_keys()
    keys.clear()
    system = getattr(client, '_system_host_keys', None)
    if system is not None:
        system.clear()
    for keytype in list(entry.keys()):
        keys.add(name(hostname), keytype, entry[keytype])

    class _OnlyThePin(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, _client, host, key):
            raise paramiko.SSHException(
                f"the host key at {host} ({key.get_name()}) is not one pinned for {pinned_as}")

    client.set_missing_host_key_policy(_OnlyThePin())
    return True


# path -> (sha256 of the file, the HostKeys read from it), for host_key_pinned
_pins_read = {}


def _pins_in(path):
    """paramiko's HostKeys of ``path``, read again only when the file changed. Only
    looked things up in, never changed.

    MK Dec 2026 - load() checks every line against the ones before it: about 120 ms for
    the 600 lines of 200 nodes, and cli_hostkey_opts asks for each command of the HA
    checks and node reads. Keyed by the content, so a rewrite within one timestamp tick
    is read again too."""
    import paramiko as _pk

    def digest():
        try:
            with open(path, 'rb') as f:
                return hashlib.sha256(f.read()).digest()
        except FileNotFoundError:
            return None

    seen = digest()
    if seen is None:
        return _pk.hostkeys.HostKeys()
    hit = _pins_read.get(path)
    if hit is not None and hit[0] == seen:
        return hit[1]
    pins = _pk.hostkeys.HostKeys()
    try:
        pins.load(path)
    except Exception as e:
        # load() keeps what it read before the bad line, and so does the connect's
        _log.warning("known_hosts %s unreadable (%s) - only the pins before the damage count", path, e)
    # replaced while it was read: not kept, read again next time
    if digest() == seen:
        if len(_pins_read) >= 8:
            _pins_read.clear()
        _pins_read[path] = (seen, pins)
    return pins


def host_key_pinned(hostname, port=22, known_hosts=None):
    """Whether known_hosts holds a key for ``hostname`` on ``port``.

    Looked up under the name a connect looks it up by: the bare host on port 22,
    ``[host]:port`` on any other, as paramiko's SSHClient, verify_transport_host_key and
    OpenSSH spell it, hashed entries included. True means a connect there checks the key
    it is shown against that pin and takes no new one on first use.

    MK Dec 2026 - for an address PegaProx came up with itself (the DNS step of the node
    lookup) rather than one the cluster or an operator named, and for the strictness of
    the command-line ssh (cli_hostkey_opts). ``known_hosts``: the file to look in, ours
    by default. Pins read before a damaged line count, as they do for the connect; a
    file that cannot be read at all is no pin."""
    if not hostname or not isinstance(hostname, str):
        return False
    try:
        _port = int(port or 22)
    except (TypeError, ValueError):
        _port = 22
    name = hostname if _port == 22 else '[%s]:%d' % (hostname, _port)
    try:
        pins = _pins_in(known_hosts or _KNOWN_HOSTS)
    except Exception as e:
        _log.warning("known_hosts unreadable (%s) - no pin counts for %s", e, name)
        return False
    try:
        return pins.lookup(name) is not None
    except Exception:
        return False


def secure_ssh_client(paramiko, cluster_id=None):
    """Return a fresh ``paramiko.SSHClient`` with known_hosts loaded + policy set.

    Its commands ask the transport guard of an automatic group (#625), and with
    `cluster_id` (the Proxmox VE cluster the host is a node of) the federation's lease."""
    client = paramiko.SSHClient()
    from pegaprox.core import ha_transport
    return ha_transport.guard_client(apply_host_key_policy(client, paramiko),
                                     cluster_id=cluster_id)


def persist_host_keys(client):
    """Persist any newly-learned host keys so the next connection verifies against
    them. Best-effort: the config dir may be read-only. Serialized to avoid two
    greenlets clobbering the file.

    MK Sep 2026 - this used to be a bare ``client.save_host_keys()``, which writes the
    set the client loaded when it was BUILT and truncates the file. Anything pinned in
    between was erased: a keyboard-interactive login going through
    verify_transport_host_key, or simply a second client that learned a host first. The
    host then reads as unknown on its next connect and gets trust-on-first-use again -
    silently, and for exactly the hosts that had just been pinned. So merge instead, and
    let the file win wherever it already has a key for that host and type: an entry on
    disk is either a deliberate pin or newer than what this client is carrying.

    Nothing on a standby (pins_host_keys_here).
    """
    if not pins_host_keys_here():
        return
    try:
        import paramiko as _pk
        with _persist_lock:
            merged = _pk.hostkeys.HostKeys()
            try:
                if os.path.exists(_KNOWN_HOSTS):
                    merged.load(_KNOWN_HOSTS)
            except Exception as _le:
                # MK Sep 2026 - this used to carry on with an EMPTY set and save, which
                # replaced the file with just this client's keys. Measured: paramiko's
                # load() raises ValueError on a truncated entry, which is exactly what an
                # interrupted save leaves behind, and it raises for the whole file - one
                # bad line loses every good pin before it. Writing then is the worst of
                # the two outcomes: a lost pin puts that host back on trust-on-first-use,
                # while a key we fail to add just means the next connect pins it. So do
                # not write when we could not read.
                _log.warning("known_hosts unreadable (%s) - not persisting host keys this "
                             "round rather than overwriting pins we cannot see", _le)
                return
            added = 0
            for hostname, keys in (client.get_host_keys() or {}).items():
                on_disk = merged.lookup(hostname)
                for keytype, key in keys.items():
                    if on_disk is not None and keytype in on_disk:
                        continue
                    merged.add(hostname, keytype, key)
                    added += 1
            if added:
                _write_known_hosts(merged.save)
    except Exception as e:
        # still not fatal for this connection, but these hosts stay unpinned
        _log.warning("could not write known_hosts (%s) - new host keys were not pinned", e)


def _known_hosts_token_host(tok):
    """Extract the bare host from one known_hosts host-field token.

    Handles ``host``, ``192.168.1.2``, the bracketed non-standard-port form
    ``[host]:2222`` / ``[2001:db8::1]:2222`` and a bare IPv6 (``2001:db8::1``).
    A naive ``split(':')[0]`` truncates IPv6 addresses at their first colon, so
    only strip a ``:port`` suffix when the token is in the bracketed form.
    """
    tok = tok.strip()
    if tok.startswith('['):
        rb = tok.rfind(']')
        if rb != -1:
            return tok[1:rb]
    return tok


def _hashed_token_matches(tok, names):
    """True when a hashed known_hosts token (``|1|salt|hmac``) is one of ``names``.

    OpenSSH's own ssh writes these on distributions that default to HashKnownHosts, and
    paramiko reads them, so such a pin enforces a key that a plain-text compare of the
    host field can never find."""
    import base64, hashlib, hmac
    for one in tok.split(','):
        try:
            parts = one.split('|')
            if len(parts) != 4 or parts[1] != '1':
                continue
            salt = base64.b64decode(parts[2])
            want = base64.b64decode(parts[3])
            if any(hmac.compare_digest(hmac.new(salt, n.encode(), hashlib.sha1).digest(), want)
                   for n in names):
                return True
        except Exception:
            continue
    return False


def remove_host_keys(hostnames, ports=(), strict=False, tokens_only=False):
    """Drop known_hosts entries for the given hosts/IPs.

    Hashed entries (``|1|salt|hash``) are matched too, for the bare host and for
    ``[host]:port`` with each of ``ports`` (a hash cannot be read back to its port).


    Call this when a cluster or node is REMOVED from PegaProx so that re-adding it
    later works cleanly: if the box was reinstalled in the meantime it presents a
    new host key, and without this the stale pinned key would trip reject-on-change
    and block the reconnect. Text-based (handles ``host``, ``h1,h2`` and
    ``[host]:port`` line forms); returns the number of lines removed. MK Dec 2026 - a
    file that could not be read or replaced removed nothing: logged, 0, and with
    strict the OSError is raised. tokens_only: a line naming other hosts beside these
    keeps them with its key (``a,pbs.example``: only ``a`` goes), as remove_host_key_pairs.
    """
    targets = set(str(h).strip() for h in (hostnames or []) if h and str(h).strip())
    if not targets:
        return 0
    _ports = {22}
    for p in (ports or ()):
        try:
            _ports.add(int(p))
        except (TypeError, ValueError):
            pass
    hashed_names = set(targets)
    for t in targets:
        hashed_names.update('[%s]:%d' % (t, p) for p in _ports if p != 22)
    try:
        return _drop_known_hosts(lambda tok: _known_hosts_token_host(tok) in targets, hashed_names,
                                 sorted(targets), tokens_only=tokens_only)
    except Exception as e:
        if strict:
            raise
        _log.error("known_hosts entries for %s not removed: %s", sorted(targets), e)
        return 0


def remove_host_key_pairs(pairs):
    """Drop the known_hosts entries of exactly these (host, port) pairs: a plain entry
    names a host on port 22 bare and on another port as ``[host]:port``, a hashed one is
    the hash of that same name. An entry of the host on another port stays, and so does a
    line that names other hosts beside the pair (``a,[a]:2222``): only the pair's name goes.
    Returns the number of lines removed or cut; raises OSError when the file could not be
    read or replaced (a missing file is 0)."""
    names = set()
    for host, port in (pairs or ()):
        h = str(host or '').strip().strip('[]')
        try:
            p = int(port)
        except (TypeError, ValueError):
            continue
        if h:
            names.add(h if p == 22 else '[%s]:%d' % (h, p))
    if not names:
        return 0
    return _drop_known_hosts(lambda tok: tok.strip() in names, names, sorted(names), tokens_only=True)


def _drop_known_hosts(plain_match, hashed_names, label, tokens_only=False):
    """Rewrite known_hosts without the lines plain_match(token) or a hash of hashed_names
    names. tokens_only: a plain line keeps its other host names (and its key and comment),
    it goes only when none is left. 0 for a file that is not there; raises when it could
    not be read or replaced (a directory PegaProx may not enter is no missing file)."""
    removed = 0
    with _persist_lock:
        try:
            with open(_KNOWN_HOSTS) as f:
                lines = f.readlines()
        except FileNotFoundError:
            return 0
        kept = []
        for ln in lines:
            if not ln.strip():
                kept.append(ln)
                continue
            first = ln.split(None, 1)[0]
            if first.startswith('|1|'):
                if _hashed_token_matches(first, hashed_names):
                    removed += 1
                else:
                    kept.append(ln)
                continue
            names = first.split(',')
            left = [h for h in names if not plain_match(h)]
            if len(left) == len(names):
                kept.append(ln)
                continue
            removed += 1
            if tokens_only and left:
                at = ln.index(first)
                kept.append(ln[:at] + ','.join(left) + ln[at + len(first):])
        if removed:
            def _kept(path):
                with open(path, 'w') as f:
                    f.writelines(kept)
            _write_known_hosts(_kept)
            try:
                _log.info("removed %d known_hosts entr%s for %s",
                          removed, 'y' if removed == 1 else 'ies', label)
            except Exception:
                pass
    return removed


def verify_transport_host_key(transport, hostname, paramiko, port=22):
    """Verify the server key of a MANUALLY-built ``paramiko.Transport``.

    Keyboard-interactive auth is done over a Transport we build ourselves
    (``paramiko.Transport(sock); transport.connect()``). paramiko does NOT consult
    the SSHClient missing-host-key policy for that, so those paths had no host-key
    verification at all. Call this **right after ``transport.connect()`` and BEFORE
    sending any credentials** so a changed/unknown key is caught before the password
    is exposed.

    * known host, key matches  -> return (ok)
    * known host, key changed  -> raise BadHostKeyException (MitM protection)
    * unknown host, strict off -> record (TOFU) + persist
    * unknown host, strict on or on a standby -> raise SSHException
    * unknown host, known_hosts unreadable    -> raise SSHException
    * unknown host, its key cannot be saved   -> raise SSHException
    """
    try:
        key = transport.get_remote_server_key()
    except Exception as e:
        # A transport that completed key exchange always carries a server key;
        # a failure here is anomalous. Fail CLOSED — never let auth proceed
        # unverified. Every caller wraps this call in its connect try/except, so
        # the raise is handled exactly like a changed/rejected key.
        raise paramiko.SSHException(
            "could not retrieve SSH host key for %s to verify (failing closed): %s"
            % (hostname, e))
    keytype = key.get_name()
    # known_hosts keys a non-standard port as "[host]:port"; port 22 is the bare
    # host. Look up and pin under the same normalized name or a non-22 host would
    # be treated as unknown on every connect (TOFU re-add, never actually pinned).
    try:
        _port = int(port or 22)
    except (TypeError, ValueError):
        _port = 22
    lookup_name = hostname if _port == 22 else '[%s]:%d' % (hostname, _port)
    hostkeys = paramiko.hostkeys.HostKeys()
    unreadable = None
    try:
        if os.path.exists(_KNOWN_HOSTS):
            hostkeys.load(_KNOWN_HOSTS)
    except Exception as e:
        unreadable = e
    entry = hostkeys.lookup(lookup_name)
    if entry is not None:
        # host is already known — the offered key MUST match one of its pinned keys.
        if keytype in entry:
            if entry[keytype] != key:
                raise paramiko.BadHostKeyException(hostname, key, entry[keytype])
            return  # matches a pinned key — good
        # host is known but presented a key of a type we have NOT pinned. Do NOT
        # trust-on-first-use a new key type for an already-known host — an on-path
        # attacker who holds a key of a different type could otherwise downgrade
        # around the pinned key. Reject; an admin can drop the stale entry to re-pin.
        raise _unpinned_type_refusal(paramiko, hostname, keytype)
    # genuinely unknown host — first time we see it at all
    if not pins_host_keys_here():
        raise paramiko.SSHException(_not_known_here(lookup_name))
    if unreadable is not None:
        _log.warning("known_hosts unreadable (%s) - not trusting %s on first use", unreadable, lookup_name)
        raise paramiko.SSHException(_unreadable_refusal(lookup_name))
    if strict_host_keys_enabled():
        raise paramiko.SSHException(
            "strict host-key checking: unknown SSH host key for "
            f"{hostname} ({keytype}); seed config/.ssh_known_hosts first")
    # MK Sep 2026 - the lock used to cover only the save, and `hostkeys` was loaded far
    # above, before the lookup. Adding to that stale copy and writing the whole set back
    # erased any pin another writer recorded in between - and losing a pin puts the host
    # back on the TOFU path, which is the MitM window this function exists to close.
    # persist_host_keys() already does it the right way; do the same here: re-read inside
    # the lock, add only the key we just verified, save that.
    refusal, recorded = None, False
    try:
        with _persist_lock:
            fresh = paramiko.hostkeys.HostKeys()
            try:
                if os.path.exists(_KNOWN_HOSTS):
                    fresh.load(_KNOWN_HOSTS)
            except Exception as _le:
                # Same call persist_host_keys makes, and for the same reason: if the file
                # cannot be read we cannot merge into it, and writing anyway would replace
                # pins we never saw. Skip the write, and (NS Oct 2026) refuse: we cannot
                # see whether somebody pinned this host since the lookup above.
                _log.warning("known_hosts unreadable (%s) - not pinning %s this round",
                             _le, hostname)
                refusal = paramiko.SSHException(_unreadable_refusal(lookup_name))
                raise
            # NS Oct 2026 (#1025) - another first-use connection may have pinned this host
            # since the lookup above, and add() used to replace that pin with our key, so a
            # racing on-path key could swap itself in. The pin on disk wins: the same key needs no
            # write, another key or key type is refused like any pinned host. Decided in
            # here, raised below, outside the except.
            pinned = fresh.lookup(lookup_name)
            if pinned is None:
                fresh.add(lookup_name, keytype, key)
                _write_known_hosts(fresh.save)
                recorded = True
            elif keytype not in pinned:
                refusal = _unpinned_type_refusal(paramiko, hostname, keytype)
            elif pinned[keytype] != key:
                refusal = paramiko.BadHostKeyException(hostname, key, pinned[keytype])
    except Exception as e:
        if refusal is None:
            # MK Oct 2026 - this used to return as if pinned: the login went ahead and the
            # next connect trusted whatever key it met, again on first use
            _log.warning("could not write known_hosts (%s) - not trusting %s on first use",
                         e, lookup_name)
            refusal = paramiko.SSHException(_unwritable_refusal(lookup_name))
    if refusal is not None:
        raise refusal
    if recorded:
        try:
            _log.info("TOFU: recorded new SSH host key for %s (%s) via transport", hostname, keytype)
        except Exception:
            pass
