# -*- coding: utf-8 -*-
"""
Incus node operations over SSH - Layer 5
What the REST API of Incus does not do on a member: its packages, its updates and reboot,
its log.

MK Dec 2026 - Incus support, phase 3a (#542). Mixed into IncusManager:

  _ssh_open, _ssh_exec      one command on a member, with the stored key of the cluster,
                            to the address of that member (member_node_ip) on its port
                            (node_ssh_port) and nowhere else, under the host key policy of
                            PegaProx (TOFU, strict by env or on a standby); sudo -n for a
                            login that is not root. rc -1 when there was no SSH
  get_node_syslog           the journal of a member, newest line first (journalctl)
  get_node_apt_updates      what `apt-get -s dist-upgrade` would install, in the rows of
                            Proxmox VE's apt list. An UnreadList when it was not read, and
                            after an apt-get update on the member failed: a member without
                            its mirror is not up to date. A member without apt-get is
                            refused, per member (phase 4)
  refresh_node_apt          apt-get update, over when it answers: {'success', 'task': None}
  start_node_update         the upgrade of a member as an UpdateTask: apt-get update and
                            dist-upgrade, then the reboot where one is due. The reboot is
                            proven by a new boot_id and Incus serving the member again, not
                            by an uptime; the node watcher is told (#1219). The member stays
                            in maintenance: its exit is a restore with a choice in it (the
                            rolling update's or the admin's), the task does not make it
  get_update_status, clear_update_status
  node_reboot_look          a member right now, for the rolling update: online with
                            `booted` (a boot_id other than the one before PegaProx sent its
                            reboot), or None while that is not seen

Commands are built from constants and integers only, no name or text of a request goes into
one. What a write carries (the text of a file, a zone name, a digest) goes on the stdin of
such a command, never into its line (stdin= of _ssh_exec, phase 4c). The key is never logged
nor handed out. incus.socket and incus.service are never
stopped: that takes the guests of the member down.
"""

import collections
import contextlib
import io
import re
import socket
import threading
import time
from datetime import datetime

from pegaprox.core import ha, ha_transport
from pegaprox.core.incus_client import member_path
from pegaprox.utils.ssh import (_collect, _feed_stdin, _ssh_track_connection, get_paramiko, node_login,
                                node_ssh_port, read_capped, ssh_blocked_for)

# seconds; the tests turn them down
CONNECT_TIMEOUT = 15
QUEUE_WAIT = 60
LOOK_TIMEOUT = 8
SYSLOG_TIMEOUT = 30
APT_REFRESH_TIMEOUT = 150
APT_PLAN_TIMEOUT = 120
UPGRADE_TIMEOUT = 3600
UPGRADE_IDLE = 900
REBOOT_ANSWER = 10
REBOOT_WAIT = 600           # as Proxmox VE, where no rolling update says otherwise
REBOOT_POLL = 5
CLEAR_AFTER = {'completed': 30, 'failed': 120}     # #592, as Proxmox VE

SYSLOG_MAX = 20000          # lines one read asks journalctl for
UPDATES_MAX = 10000
LINE_MAX = 4096
STREAM_KEEP = 2000

# the commands, constants only
BOOT_LOOK = 'cat /proc/sys/kernel/random/boot_id /proc/uptime'
NO_APT = 97
HAS_APT = f'command -v apt-get >/dev/null || exit {NO_APT}'
# MK Dec 2026 - a member whose apt-get update never ran has no Packages file: its plan is
# "0 upgraded" and says nothing of what is due
NO_LISTS = 96
HAS_LISTS = f"ls /var/lib/apt/lists 2>/dev/null | grep -q _Packages || exit {NO_LISTS}"
APT_ENV = 'env DEBIAN_FRONTEND=noninteractive LC_ALL=C '
# a mirror that did not answer is an error, not the W: lines of apt 3.0 with exit code 0
APT_REFRESH = 'apt-get -q -o APT::Update::Error-Mode=any update'
APT_PLAN = 'env LC_ALL=C apt-get -s -q dist-upgrade'
APT_UPGRADE = ('apt-get -y -q -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef '
               '-o Dpkg::Options::=--force-confold dist-upgrade')
# exit 0: no reboot due. A member that says nothing (no reboot-required file, no needrestart)
# is rebooted, as Proxmox VE reboots a node without needrestart
REBOOT_DUE = ('test -f /run/reboot-required && exit 10; command -v needrestart >/dev/null || exit 11; '
              '{sudo}needrestart -p >/dev/null || exit 12')
REBOOT = 'systemctl reboot'
JOURNAL = 'journalctl --no-pager -q -o short-iso -n {n}'

NOT_A_MEMBER = 'INCUS_NOT_A_MEMBER'     # the code of api/helpers.incus_member_refusal
NO_SSH = 'INCUS_NO_SSH'
NOT_APT = 'INCUS_NOT_APT'
SUDO_REFUSED = 'INCUS_SSH_SUDO'
APT_FAILED = 'INCUS_APT_FAILED'
APT_NO_LISTS = 'INCUS_APT_NO_LISTS'

# why _ssh_open gave no client: (HTTP status, code); anything else is a 502 NO_SSH
_KINDS = {
    'not_member': (404, NOT_A_MEMBER), 'unread': (503, 'INCUS_MEMBERS_UNREAD'),
    'blocked': (409, 'SSH_DISABLED'), 'no_key': (409, 'INCUS_NO_SSH_KEY'),
    'key': (409, 'INCUS_SSH_KEY_INVALID'), 'host_key': (502, 'INCUS_SSH_HOST_KEY'),
    'auth': (502, 'INCUS_SSH_LOGIN_REFUSED'), 'busy': (503, NO_SSH),
}
# MK Dec 2026 - what the update task says of a failed login: its rows reach a caller confined to
# the guests of the member (/node-progress), so no login and no address, those go to the log
_PLAIN = {'host_key': 'the host key of {node} is not the one PegaProx knows',
          'auth': '{node} refused the login with the stored SSH key',
          'error': 'the SSH connection to {node} failed', 'unreachable': '{node} did not answer on its SSH port'}

_BOOT_ID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
# Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
_INST = re.compile(r'^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*?)(?: \[([^\]]*)\])?\)')
_UPGRADED = re.compile(r'^(\d+) upgraded, (\d+) newly installed')


class _NotSent(Exception):
    """The member refused the reboot command while its login stayed up: nothing went out."""


def _load_key(paramiko, text):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except Exception:
            continue
    return None


def _first_errors(*texts):
    """The E: lines apt printed (else the last two lines), cut for an error text."""
    lines = [ln.strip() for t in texts for ln in str(t or '').splitlines() if ln.strip()]
    said = [ln for ln in lines if ln.startswith('E:')] or lines[-2:]
    return ' '.join(said)[:300] or 'no output'


def _sudo_refused(rc, err):
    text = str(err or '')
    return rc == 1 and ('sudo:' in text or 'sudoers' in text) and (
        'password is required' in text or 'not in the sudoers' in text or 'not allowed' in text)


def _no_apt(node):
    return f'{node} has no apt-get: PegaProx updates Debian and Ubuntu members only'


def _no_lists(node):
    return (f'{node} has no package lists (apt-get update never went through there): what an upgrade would '
            f'install is not known')


def _refresh_cmd(sudo):
    """apt-get update ended on the member as well, a little before PegaProx stops reading:
    an apt-get left running there holds the lists lock for the next one (seen on Incus 7.0.2: on a member
    without internet it waits minutes on DNS). An update cut short changes nothing."""
    return f'{sudo}{APT_ENV}timeout -k 5 {max(1, int(APT_REFRESH_TIMEOUT * 0.9))} {APT_REFRESH}'


def plan_rows(text):
    """The Inst lines of `apt-get -s dist-upgrade` as rows of Proxmox VE's apt list. Of
    several origins the security one names Origin and Section (the suite)."""
    rows = []
    for line in str(text or '').splitlines():
        m = _INST.match(line.strip())
        if not m:
            continue
        origins = [o.strip() for o in (m.group(4) or '').split(',') if o.strip()]
        pick = next((o for o in origins if 'security' in o.lower()), origins[0] if origins else '')
        origin, _, rest = pick.partition(':')
        rows.append({'Package': m.group(1), 'OldVersion': m.group(2) or '', 'Version': m.group(3),
                     'Origin': origin, 'Section': rest.partition('/')[2] or rest, 'Arch': m.group(5) or ''})
        if len(rows) >= UPDATES_MAX:
            break
    return rows


@contextlib.contextmanager
def _session_watch(client, failure):
    """MK Dec 2026 - failure['unopened'] when the session channel of the exec_command inside
    does not open: paramiko's SSHClient.exec_command opens it (Transport.open_session) and
    only then sends the exec request on it, so nothing went out. Nothing is marked without a
    failure dict or a transport to watch: a failure then counts as one that may have run."""
    transport = None
    if failure is not None:
        try:
            transport = client.get_transport()
        except Exception:
            transport = None
    real = getattr(transport, 'open_session', None)
    if real is None:
        yield
        return

    def open_session(*args, **kwargs):
        try:
            return real(*args, **kwargs)
        except BaseException:
            failure['unopened'] = True
            raise
    transport.open_session = open_session
    try:
        yield
    finally:
        try:
            del transport.open_session
        except AttributeError:
            pass


class IncusSshMixin:
    """The SSH side of a member (see the module docstring)."""

    # -- the connection -------------------------------------------------------------------

    def _ssh_sudo(self):
        return '' if node_login(self.config) == 'root' else 'sudo -n '

    def _ssh_state(self, name):
        """A dict this manager keeps by name: the boot ids, the stale package lists."""
        held = self.__dict__.get(name)
        if held is None:
            held = self.__dict__.setdefault(name, {})
        return held

    def _ssh_open(self, node, *, timeout=CONNECT_TIMEOUT, failure=None, quiet=False):
        """A paramiko client logged in to member `node`, its commands asking the HA and
        federation guards; None when there is none, and `failure` gets kind and detail.
        Nothing is dialled for a name that is no member, while SSH is off or the cluster
        paused, or without a stored key. quiet: a failure is logged at debug (a poll)."""
        failure = {} if failure is None else failure
        from pegaprox.core.manager import UnreadList
        if self._members_unread(UnreadList) is not None:
            failure.update(kind='unread', detail='the members of this cluster were not read yet')
            return None
        host = self.member_node_ip(node) if isinstance(node, str) else None
        if not host:
            failure.update(kind='not_member', detail=f'{str(node)[:64]} is no member PegaProx dials over SSH')
            return None
        blocked = ssh_blocked_for(self, host)
        if blocked:
            failure.update(kind='blocked', code=blocked,
                           detail='the cluster is paused' if blocked == 'CLUSTER_PAUSED'
                           else 'SSH is switched off for this cluster')
            return None
        text = getattr(self.config, 'ssh_key', '') or ''
        if not isinstance(text, str) or not text.strip():
            failure.update(kind='no_key', detail='no SSH key is stored for this cluster (Re-configure > SSH)')
            return None
        paramiko = get_paramiko()
        if paramiko is None:
            failure.update(kind='local', detail='paramiko is not installed on this PegaProx')
            return None
        pkey = _load_key(paramiko, text)
        if pkey is None:
            failure.update(kind='key', detail='the stored SSH key could not be loaded')
            return None
        port = node_ssh_port(self.config, node, host)
        user = node_login(self.config)
        failure.update(host=host, port=port, user=user, node=str(node)[:64])

        import pegaprox.globals as _g
        from pegaprox.utils.ssh_security import apply_host_key_policy, persist_host_keys
        sem = _g._ssh_semaphore
        if sem is not None and not sem.acquire(timeout=QUEUE_WAIT):
            failure.update(kind='busy',
                           detail=f'every SSH connection slot of this PegaProx was taken for {QUEUE_WAIT}s')
            return None
        _ssh_track_connection('normal', +1)
        client = paramiko.SSHClient()
        try:
            apply_host_key_policy(client, paramiko)
            client.connect(hostname=host, port=port, username=user, pkey=pkey, timeout=timeout,
                           banner_timeout=timeout, auth_timeout=timeout, allow_agent=False, look_for_keys=False)
        except paramiko.BadHostKeyException:
            client.close()
            failure.update(kind='host_key', detail=f'the host key of {node} at {host}:{port} is not the one '
                                                   'PegaProx knows')
        except paramiko.AuthenticationException:
            client.close()
            failure.update(kind='auth', detail=f'the login as {user} at {host}:{port} was refused')
        except paramiko.SSHException as e:
            client.close()
            said = ' '.join(str(e).split())[:240]
            failure.update(kind='host_key' if 'host key' in said.lower() else 'error',
                           detail=f'{host}:{port}: {said or type(e).__name__}')
        except (OSError, EOFError) as e:
            client.close()
            failure.update(kind='unreachable', detail=f'{node} did not answer on {host}:{port} ({type(e).__name__})')
        except BaseException:
            # a gevent Timeout of the caller: nobody else holds the client
            client.close()
            raise
        else:
            persist_host_keys(client)
            return ha_transport.guard_client(client, host, cluster_id=self.id)
        finally:
            _ssh_track_connection('normal', -1)
            if sem is not None:
                sem.release()
        (self.logger.debug if quiet else self.logger.warning)(
            f"SSH to member {str(node)[:64]} failed: {failure['detail']}")
        return None

    def _ssh_failed(self, failure, plain=False):
        """(http_status, code, text) of an _ssh_open that gave no client. plain: a text that
        names neither the login nor the address (_PLAIN)."""
        status, code = _KINDS.get(failure.get('kind'), (502, NO_SSH))
        if failure.get('kind') == 'blocked':
            code = failure.get('code') or code
        if plain and failure.get('kind') in _PLAIN:
            return status, code, _PLAIN[failure['kind']].format(node=failure.get('node') or 'the member')
        return status, code, str(failure.get('detail') or 'no SSH connection')[:300]

    def _ssh_exec(self, node, cmd, timeout=60, *, failure=None, quiet=False, stdin=None):
        """(rc, out, err) of one command on member `node`; rc -1 when there was no SSH (err
        says why, `failure` gets its kind), 124 when it did not end within `timeout`. A
        refusal of the HA guard or the federation's lease is raised: nothing went out.
        stdin: bytes or text for the command's stdin, closed after it. MK Dec 2026 - a command
        that broke off marks failure['sent'] (phase 4c): True once its exec request may have
        gone out (it may have run), False where its session channel did not open (nothing
        went out). failure['started'] is when exec_command came back."""
        failure = {} if failure is None else failure
        from pegaprox.core.federation import LeaseRefused
        client = self._ssh_open(node, timeout=min(CONNECT_TIMEOUT, max(1, timeout)), failure=failure,
                                quiet=quiet)
        if client is None:
            return -1, '', self._ssh_failed(failure)[2]
        try:
            return self._ssh_run(client, cmd, timeout, stdin=stdin, failure=failure)
        except (ha.NoLease, LeaseRefused):
            raise
        except Exception as e:
            failure.update(kind='error', sent=not failure.pop('unopened', False),
                           detail=f'the command broke off ({type(e).__name__})')
            return -1, '', failure['detail']
        finally:
            try:
                client.close()
            except Exception:
                pass

    @staticmethod
    def _ssh_run(client, cmd, timeout, stdin=None, failure=None):
        """(rc, out, err) of one command on an open client, bounded as utils/ssh._collect is.
        stdin goes to the command, then its end: a command that reads it to the end stops there.
        failure: gets 'unopened' (_session_watch) and 'started', when exec_command came back."""
        deadline = time.monotonic() + max(1, timeout)
        with _session_watch(client, failure):
            _in, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        if failure is not None:
            failure['started'] = time.monotonic()
        if stdin is not None:
            _feed_stdin(_in, stdin)
        return _collect(stdout, stderr, timeout, deadline)

    # -- the journal ----------------------------------------------------------------------

    def get_node_syslog(self, node, start=0, limit=500, since=0):
        """The journal of member `node`, newest line first, `limit` lines from `start` on;
        `since` a UNIX time. An UnreadList when it was not read."""
        from pegaprox.core.manager import UnreadList
        try:
            start, limit, since = max(0, int(start)), max(1, int(limit)), max(0, int(since or 0))
        except (TypeError, ValueError):
            start, limit, since = 0, 500, 0
        n = min(start + limit, SYSLOG_MAX)
        cmd = self._ssh_sudo() + JOURNAL.format(n=n) + (f' --since=@{since}' if since else '')
        failure = {}
        with ha.reading():
            rc, out, err = self._ssh_exec(node, cmd, timeout=SYSLOG_TIMEOUT, failure=failure)
        if rc == -1:
            status, code, why = self._ssh_failed(failure)
            return UnreadList(why, status=status if status < 500 else 0, code=code)
        if rc != 0:
            if _sudo_refused(rc, err):
                return UnreadList(f'{node_login(self.config)} may not run journalctl with sudo -n on {node}',
                                  status=409, code=SUDO_REFUSED)
            return UnreadList(f'journalctl ended with exit code {rc}: {_first_errors(err)}'[:300])
        lines = [ln for ln in out.splitlines() if ln.strip() and not (ln.startswith('-- ') and ln.endswith(' --'))]
        lines.reverse()
        return lines[start:start + limit]

    # -- apt -------------------------------------------------------------------------------

    def get_node_apt_updates(self, node):
        """What an upgrade of member `node` would install, as Proxmox VE's apt list: Package,
        OldVersion ('' for a new package), Version, Origin, Section (the suite) and Arch. An
        UnreadList when it was not read, after a failed apt-get update on the member too,
        for a member without apt-get and for one without package lists (409)."""
        from pegaprox.core.manager import UnreadList
        stale = self._ssh_state('_incus_apt_stale').get(node)
        if stale:
            return UnreadList(f'the package lists of {node} could not be refreshed: {stale}'[:300])
        failure = {}
        with ha.reading():
            rc, out, err = self._ssh_exec(node, f'{HAS_APT}; {HAS_LISTS}; {APT_PLAN}', timeout=APT_PLAN_TIMEOUT,
                                          failure=failure)
        if rc == -1:
            status, code, why = self._ssh_failed(failure)
            return UnreadList(why, status=status if status < 500 else 0, code=code)
        if rc == NO_APT:
            return UnreadList(_no_apt(node), status=409, code=NOT_APT)
        if rc == NO_LISTS:
            return UnreadList(_no_lists(node), status=409, code=APT_NO_LISTS)
        if rc != 0:
            return UnreadList(f'apt-get -s dist-upgrade ended with exit code {rc}: {_first_errors(err, out)}'[:300])
        return plan_rows(out)

    def _ssh_apt_failure(self, node, rc, out, err, failure, plain=False):
        """The failure dict of an apt step that did not go through (plain: _ssh_failed)."""
        if rc == -1:
            status, code, why = self._ssh_failed(failure, plain)
            return {'success': False, 'error': why, 'code': code, 'http_status': status}
        if rc == NO_APT:
            return {'success': False, 'error': _no_apt(node), 'code': NOT_APT, 'http_status': 409}
        if _sudo_refused(rc, err):
            who = 'The SSH login of this cluster' if plain else node_login(self.config)
            return {'success': False, 'code': SUDO_REFUSED, 'http_status': 409,
                    'error': f'{who} may not run apt-get with sudo -n on {node}'}
        if rc == 124:
            return {'success': False, 'code': APT_FAILED, 'http_status': 502,
                    'error': f'apt-get on {node} did not end in time (its mirrors or DNS did not answer): '
                             f'{_first_errors(err, out)}'[:300]}
        return {'success': False, 'code': APT_FAILED, 'http_status': 502,
                'error': f'apt-get on {node} ended with exit code {rc}: {_first_errors(err, out)}'[:300]}

    def refresh_node_apt(self, node):
        """apt-get update on member `node`, over when this answers: {'success': True,
        'task': None}, or a failure with its http_status. A member whose apt-get update
        failed reads as unread (get_node_apt_updates) until one goes through."""
        failure = {}
        rc, out, err = self._ssh_exec(node, f'{HAS_APT}; {_refresh_cmd(self._ssh_sudo())}',
                                      timeout=APT_REFRESH_TIMEOUT, failure=failure)
        stale = self._ssh_state('_incus_apt_stale')
        if rc == 0:
            stale.pop(node, None)
            return {'success': True, 'task': None}
        if rc not in (-1, NO_APT):
            # apt-get ran, and the member could not refresh: its list is the one of before
            stale[node] = _first_errors(err, out)
        return self._ssh_apt_failure(node, rc, out, err, failure)

    # -- the update -----------------------------------------------------------------------

    def start_node_update(self, node_name, reboot=True, force=False):
        """The upgrade of member `node_name` as an UpdateTask, as on Proxmox VE: only for a
        member in maintenance whose evacuation is through, unless `force`. The running task
        of the member when there is one; None when nothing was started."""
        from pegaprox.models.tasks import UpdateTask
        if not isinstance(node_name, str) or not self.member_node_ip(node_name):
            self.logger.error(f"Cannot update {str(node_name)[:64]}: no member PegaProx dials")
            return None
        if not force:
            held = self.nodes_in_maintenance.get(node_name)
            if held is None:
                self.logger.error(f"Cannot update {node_name}: not in maintenance mode")
                return None
            if getattr(held, 'status', None) not in ('completed', 'completed_with_errors'):
                self.logger.error(f"Cannot update {node_name}: its evacuation is not through")
                return None
        with self.update_lock:
            existing = self.nodes_updating.get(node_name)
            if existing is not None and existing.status not in ('completed', 'failed'):
                return existing
            task = UpdateTask(node_name, reboot)
            self.nodes_updating[node_name] = task
        self.logger.info(f"Starting the update of member {node_name} (reboot: {bool(reboot)}, force: {bool(force)})")
        # a user job: in an automatic group each of its commands asks for the lease (#625)
        threading.Thread(target=ha.as_job(self._ssh_update, f'update of {node_name}'),
                         args=(node_name, task), daemon=True).start()
        return task

    def _ssh_update(self, node, task):
        client = None
        try:
            task.status, task.phase = 'updating', 'connecting'
            task.add_output(f"Connecting to {node}...")
            failure = {}
            client = self._ssh_open(node, failure=failure)
            if client is None:
                raise RuntimeError(f'No SSH connection to {node}: {self._ssh_failed(failure, plain=True)[2]}')
            # the rows of the task reach a confined caller: who logged in where is the log's
            self.logger.debug(f"Update of {node}: logged in as {failure.get('user')} at {failure.get('host')}")
            task.add_output("SSH connection established")
            sudo = self._ssh_sudo()
            self._ssh_go_on(node, 'The update')
            if self._ssh_run(client, HAS_APT, 30)[0] == NO_APT:
                raise RuntimeError(_no_apt(node))

            self._ssh_go_on(node, 'apt-get update')
            task.phase = 'apt_update'
            task.add_output("Running apt-get update...")
            rc, out, err = self._ssh_stream(client, _refresh_cmd(sudo), task, APT_REFRESH_TIMEOUT,
                                            APT_REFRESH_TIMEOUT)
            stale = self._ssh_state('_incus_apt_stale')
            if rc != 0:
                stale[node] = _first_errors(err, out)
                raise RuntimeError(self._ssh_apt_failure(node, rc, out, err, {}, plain=True)['error'])
            stale.pop(node, None)

            self._ssh_go_on(node, 'apt-get dist-upgrade')
            task.phase = 'apt_dist_upgrade'
            task.add_output("Running apt-get dist-upgrade...")
            seen = {}
            rc, out, err = self._ssh_stream(client, f'{sudo}{APT_ENV}{APT_UPGRADE}', task, UPGRADE_TIMEOUT,
                                            UPGRADE_IDLE, seen=seen)
            if rc != 0:
                raise RuntimeError(self._ssh_apt_failure(node, rc, out, err, {}, plain=True)['error'])
            # the count apt said before it began: installed only once it went through
            task.packages_upgraded = seen.get('upgraded', 0)
            task.add_output(f"[OK] apt-get dist-upgrade ({task.packages_upgraded} packages)")

            if task.reboot:
                self._ssh_go_on(node, 'The reboot')
                transport = client.get_transport()
                if transport is None or not transport.is_active():
                    # the upgrade restarted sshd, say: a login of its own for the reboot
                    client.close()
                    failure = {}
                    client = self._ssh_open(node, failure=failure)
                    if client is None:
                        raise RuntimeError(f'The reboot could not be sent, no SSH connection to {node}: '
                                           f'{self._ssh_failed(failure, plain=True)[2]}')
                    # MK Dec 2026 - the login took a while: a pause meanwhile sends nothing more
                    self._ssh_go_on(node, 'The look whether a reboot is due')
                if self._ssh_run(client, REBOOT_DUE.format(sudo=sudo), 60)[0] == 0:
                    task.add_output(f"{node} needs no reboot")
                else:
                    self._ssh_go_on(node, 'The look at the boot id')
                    self._ssh_reboot_member(node, task, client, self._ssh_boot_id(client), sudo)
                    if task.status == 'failed':
                        return
            task.status, task.phase = 'completed', 'done'
            task.completed_at = datetime.now()
            task.add_output("[OK] Update completed")
            self.logger.info(f"Update of member {node} completed")
        except Exception as e:
            self.logger.error(f"Update of member {node} failed: {e}")
            task.status, task.error = 'failed', str(e)[:500] or type(e).__name__
            task.completed_at = task.completed_at or datetime.now()
            task.add_output(f"[ERROR] {task.error}")
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            if task.status in ('completed', 'failed'):
                self._ssh_clear_later(node, task)

    def _ssh_go_on(self, node, what):
        """MK Dec 2026 - between two commands of an update: a command that runs is let end, none
        goes out after the cluster was paused, re-configured or deleted (its manager stopped)
        or SSH was switched off meanwhile, nor once the maintenance of the member is ending
        (_halt, set by incus_maintenance._mnt_update_over)."""
        blocked = ssh_blocked_for(self, self.member_node_ip(node))
        if self.stop_event.is_set() or blocked:
            why = 'SSH was switched off' if blocked == 'SSH_DISABLED' else 'the cluster was paused or re-configured'
            raise RuntimeError(f'{what} was not sent to {node}: {why} while it was updated')
        halt = getattr(self.nodes_updating.get(node), '_halt', None)
        if halt:
            raise RuntimeError(f'{what} was not sent to {node}: {halt}')

    def _ssh_boot_id(self, client):
        rc, out, _ = self._ssh_run(client, BOOT_LOOK, LOOK_TIMEOUT)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        # a banner of ~/.bashrc may come first: the boot id is the last line but one
        if rc != 0 or len(lines) < 2 or not _BOOT_ID.match(lines[-2]):
            raise RuntimeError('the boot id of the member could not be read, so no reboot could be proven')
        return lines[-2]

    def _ssh_reboot_member(self, node, task, client, before, sudo):
        rolling = getattr(self, '_rolling_update', None) or {}
        in_run = rolling.get('status') == 'running' and rolling.get('current_node') == node
        waited = int((rolling.get('reboot_timeout') if in_run else None) or REBOOT_WAIT)
        task.phase, task.status = 'reboot', 'rebooting'
        task.add_output(f"Rebooting {node}...")
        # what proves this reboot: a boot id other than this one
        self._ssh_state('_incus_boot_ids')[node] = before
        try:
            # what ran before it (the reboot check, the boot id) may have outlasted a pause
            self._ssh_go_on(node, 'The reboot')
            self._ssh_send_reboot(client, sudo)
        except _NotSent as e:
            task.reboot_issued = False
            raise RuntimeError(f'The reboot was not sent: {e}')
        task.reboot_issued = True
        task.add_output("Reboot command sent")
        # MK Dec 2026 (#1219) - PegaProx sent this reboot: the watcher of the node status pages the
        # member as down only once this wait is over
        try:
            from pegaprox.background.alerts import note_update_reboot
            note_update_reboot(self.id, node, waited)
        except Exception as e:
            self.logger.debug(f"Could not tell the node watcher of the update reboot of {node}: {e}")
        if rolling.get('status') == 'running':
            try:
                from pegaprox.background.alerts import emit_rolling_update_reboot_event
                emit_rolling_update_reboot_event(self.id, node)
                task.rolling_reboot_alert_emitted = True
            except Exception as e:
                self.logger.debug(f"Could not publish the rolling-update reboot alert for {node}: {e}")
        if in_run and rolling.get('wait_for_reboot') is False:
            task.add_output(f"Not waiting for {node}")
            return
        task.phase, task.status = 'wait_online', 'waiting_online'
        task.add_output(f"Waiting for {node} to come back (timeout: {waited}s)...")
        if self._ssh_wait_rebooted(node, waited):
            task.back_online = True
            task.add_output(f"[OK] {node} rebooted and is back")
            return
        task.status, task.phase = 'failed', 'wait_timeout'
        task.error = f'{node} was not seen rebooting and back within {waited}s (its boot id did not change)'
        task.completed_at = datetime.now()
        task.add_output(f"[ERROR] {task.error}")

    def _ssh_send_reboot(self, client, sudo):
        """`systemctl reboot` on an open login. Returns once it went out, also when the login
        dropped on the way, as a reboot drops it; _NotSent when the member said no."""
        from pegaprox.core.federation import LeaseRefused
        transport = client.get_transport()
        try:
            _in, out, err = client.exec_command(f'{sudo}{REBOOT}', timeout=REBOOT_ANSWER)
        except (ha.NoLease, LeaseRefused):
            raise
        except Exception as e:
            if transport is not None and transport.is_active():
                raise _NotSent(f'the member refused the command ({type(e).__name__})')
            return
        ch = out.channel
        deadline = time.monotonic() + REBOOT_ANSWER
        while not ch.exit_status_ready() and time.monotonic() < deadline:
            time.sleep(0.2)
        if not ch.exit_status_ready():
            return
        rc = ch.recv_exit_status()
        if rc not in (0, -1):
            said = ' '.join(read_capped(err, limit=4096).split())[:200]
            raise _NotSent(f'{REBOOT} ended with exit status {rc}' + (f': {said}' if said else ''))

    def _ssh_wait_rebooted(self, node, timeout):
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            try:
                look = self.node_reboot_look(node)
            except Exception as e:
                look = None
                self.logger.debug(f"Waiting for {node}: {e}")
            if look and look.get('booted') is True:
                return True
            time.sleep(REBOOT_POLL)
        return False

    def node_reboot_look(self, node_name):
        """A member right now, for the rolling update. Once PegaProx sent it a reboot:
        {'status': 'online', 'uptime', 'booted'}, booted True only for a boot id other than
        the one before and Incus serving the member again; None while neither is seen (no
        answer proves nothing either way, and an evacuated member is never Offline in
        Incus). Without a reboot of ours the row has no booted, and it is offline only where
        SSH gives no answer and Incus says Offline."""
        before = self._ssh_state('_incus_boot_ids').get(node_name)
        seen = self._ssh_boot_look(node_name)
        if seen is None:
            if before is None and self._ssh_member_status(node_name) == 'Offline':
                return {'status': 'offline', 'uptime': 0}
            return None
        boot_id, uptime = seen
        if before is None:
            return {'status': 'online', 'uptime': uptime}
        if boot_id == before:
            return {'status': 'online', 'uptime': uptime, 'booted': False}
        if not self._ssh_member_serves(node_name):
            return None
        return {'status': 'online', 'uptime': uptime, 'booted': True}

    def _ssh_boot_look(self, node):
        """(boot_id, uptime in seconds) of a member over SSH, None without an answer."""
        with ha.reading():
            rc, out, _ = self._ssh_exec(node, BOOT_LOOK, timeout=LOOK_TIMEOUT, quiet=True)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if rc != 0 or len(lines) < 2 or not _BOOT_ID.match(lines[-2]):
            return None
        try:
            return lines[-2], int(float(lines[-1].split()[0]))
        except (ValueError, IndexError):
            return None

    def _ssh_member_status(self, node):
        m = next((m for m in self._cache.get('members') or () if m['name'] == node), None)
        return m['status'] if m else None

    def _ssh_member_serves(self, node):
        """Whether Incus answers for the member again: its state comes from the member itself
        (GET /1.0/cluster/members/<m>/state is forwarded to it)."""
        m = next((m for m in self._cache.get('members') or () if m['name'] == node), None)
        client = self._client
        if m is None or client is None:
            return False
        try:
            with ha.reading():
                client.get(member_path(m['api'], 'state'))
            return True
        except Exception as e:
            self.logger.debug(f"Member {node} is not served yet: {e}")
            return False

    def _ssh_stream(self, client, cmd, task, total, idle, seen=None):
        """(rc, out, err) of a long command, its lines into the task as they come. 124 when no
        line came for `idle` seconds or it did not end within `total`. stderr is read beside it
        to its end: a channel's window is per stream, and one full of unread stderr stops the
        member sending stdout too. seen gets 'upgraded', the count of apt's summary line."""
        deadline = time.monotonic() + max(1, total)
        _in, stdout, stderr = client.exec_command(cmd, timeout=idle)
        ch = stdout.channel
        kept = collections.deque(maxlen=STREAM_KEEP)
        tail, drained = collections.deque(maxlen=16), threading.Event()

        def drain():
            try:
                while True:
                    try:
                        block = stderr.read(65536)
                    except (socket.timeout, TimeoutError):
                        # stderr quiet for the idle time while stdout goes on: read on to its end
                        if time.monotonic() > deadline or ch.closed:
                            break
                        continue
                    if not block:
                        break
                    tail.append(block)
            except Exception:
                pass
            finally:
                drained.set()
        threading.Thread(target=drain, daemon=True, name='incus-ssh-stderr').start()
        try:
            while True:
                line = stdout.readline(LINE_MAX)
                if not line:
                    break
                line = line.rstrip('\r\n')
                if line.strip():
                    kept.append(line)
                    task.add_output(line)
                    # counted as it comes: the tail kept drops it on a long upgrade
                    m = _UPGRADED.match(line.strip())
                    if m and seen is not None:
                        seen['upgraded'] = int(m.group(1))
                if time.monotonic() > deadline:
                    return 124, '\n'.join(kept), f'it did not end within {total}s'
        except (socket.timeout, TimeoutError):
            return 124, '\n'.join(kept), f'no output for {idle}s'
        drained.wait(max(0.1, deadline - time.monotonic()))
        err = b''.join(bytes(b) for b in tail).decode('utf-8', 'replace')[-65536:]
        for line in err.splitlines()[-20:]:
            if line.strip():
                task.add_output(f"[stderr] {line.strip()[:LINE_MAX]}")
        while not ch.exit_status_ready() and time.monotonic() < deadline:
            time.sleep(0.2)
        if not ch.exit_status_ready():
            return 124, '\n'.join(kept), f'no exit status within {total}s'
        return ch.recv_exit_status(), '\n'.join(kept), err

    def _ssh_clear_later(self, node, task):
        """MK #592 - a finished task leaves the node rows after a grace (30 s, 2 min after a
        failure), as on Proxmox VE: nothing else clears it when no page is open."""
        def clear():
            with self.update_lock:
                if self.nodes_updating.get(node) is task and task.status in ('completed', 'failed'):
                    del self.nodes_updating[node]
        t = threading.Timer(CLEAR_AFTER.get(task.status, 120), clear)
        t.daemon = True
        t.start()

    def get_update_status(self, node_name):
        with self.update_lock:
            task = self.nodes_updating.get(node_name)
            return task.to_dict() if task is not None else None

    def clear_update_status(self, node_name):
        with self.update_lock:
            task = self.nodes_updating.get(node_name)
            if task is not None and task.status in ('completed', 'failed'):
                del self.nodes_updating[node_name]
                return True
        return False
