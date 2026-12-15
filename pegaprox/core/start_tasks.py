# -*- coding: utf-8 -*-
"""The start of a guest, followed to the end of its task - MK Dec 2026

Proxmox VE answers a start with the id of its task at once; whether the guest came up stands
in the task. A start the VM start guard of the OCFS2 datastores refuses (core/ocfs2_vmguard.py)
ends there after the guard's wait of 10 s per image, with the exit status "hookscript error for
<vmid> on pre-start: command '.../pegaprox-ocfs2-vmlock.sh <vmid> pre-start' failed: exit code 1"
and, the line before it in the log, the guard's own words naming the images another node holds.
The answer to the start was 200 all the same, and PegaProx wrote it down as started.

  said()        (refused, text) of a start task that failed: the guard's line where the guard
                refused it, else the exit status of the task or the last line of its log
  follow()      a start PegaProx sent and does not wait for (one guest from the API, a
                scheduled start, the HA recovery and the start of the guests it moved, the
                failover of a site), followed in a thread of its own until its task ended.
                A caller that audits the start says it was asked for, not that it was done.
                One that failed is audited for whoever asked for it,
                vm.start_refused where the guard refused it and vm.start_failed otherwise,
                and pushed to the live view and the task list. One that went through writes
                nothing more. Never in the way of the start, nor of the answer to it
  follow_node() the same for the start of every guest of a node (startall), whose task starts
                one task per guest and writes the ones that failed into its own log

Where a job of PegaProx waits for a start itself (guests-recover of the OCFS2 datastores), it
takes said() and audit() for a start that did not come up.
"""

import logging
import re
import threading
import time
from urllib.parse import quote

from pegaprox.core import ocfs2_files
from pegaprox.utils.sanitization import valid_upid, validate_hostname

log = logging.getLogger(__name__)

# the guard's line in the log of a start it refused (packaging/ocfs2/ocfs2-vmlock)
GUARD_LINE = re.compile(r'pegaprox-ocfs2-vmlock: (VM \d{1,9} was not started: .{1,2048})')
# the status Proxmox VE gives the task when the guard's hookscript stopped the start
GUARD_STATUS = re.compile(r"hookscript error for \d{1,9} on pre-start: command '[^']*/"
                          + re.escape(ocfs2_files.SNIPPET) + r" \d{1,9} pre-start' failed: exit code [1-9]")
# what the start of every guest of a node writes for one that did not start (pve-manager)
NODE_FAILED = re.compile(r'Starting (VM|CT) (\d{1,9}) failed: (.{1,2048})')

TEXT_MAX = 600
LOG_LINES = 500
NODE_LOG_LINES = 5000
API_TIMEOUT = 15
# how often a task is asked, from its start on; a start task ends in seconds, the guard's
# refusal after 10 s per image
EVERY = (1, 1, 2, 3, 5, 10, 30)
WAIT_S = 30 * 60
NODE_WAIT_S = 6 * 3600
# a task whose status cannot be read this many times in a row is let go
UNREAD_MAX = 6
FOLLOW_MAX = 500

_mono = time.monotonic
_sleep = time.sleep
_followed = set()
_lock = threading.Lock()


def _ok(status):
    status = str(status or '')
    return status == 'OK' or status.upper().startswith('WARNINGS')


def _one_line(text, most=TEXT_MAX):
    return ' '.join(str(text or '').split())[:most]


def _log(mgr, node, upid, lines=LOG_LINES):
    """The lines of a task log, [] when it cannot be read."""
    try:
        r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{quote(node, safe='')}/tasks/"
                         f"{quote(upid, safe='')}/log", params={'start': 0, 'limit': lines}, timeout=API_TIMEOUT)
        if r is None or r.status_code != 200:
            return []
        return [str(e.get('t') or '') for e in r.json().get('data') or () if isinstance(e, dict)]
    except Exception as e:
        log.debug(f"log of {upid} unreadable: {e}")
        return []


def said(mgr, node, upid, status):
    """(refused, text) of the start task `upid` that ended with `status`: refused when the VM
    start guard stopped it, text its line then (the images another node holds), else the
    status of the task, or the last line of its log where the task gave none."""
    status = _one_line(status)
    lines = _log(mgr, node, upid) if valid_upid(upid) and validate_hostname(node or '') else []
    guard = None
    for ln in lines:
        m = GUARD_LINE.search(ln)
        if m:
            guard = m.group(1)
    if guard:
        return True, _one_line(guard)
    refused = bool(GUARD_STATUS.search(status))
    if status:
        return refused, status
    last = next((ln.strip() for ln in reversed(lines) if ln.strip()), '')
    if last.startswith('TASK ERROR:'):
        last = last[len('TASK ERROR:'):]
    return refused, _one_line(last) or 'the task failed without saying why'


def audit(user, cid, cluster, node, vmid, vm_type, refused, text, via='', ip=None):
    """The audit line of a start that did not come up: vm.start_refused (a warning) where the VM
    start guard refused it, vm.start_failed otherwise."""
    from pegaprox.utils.audit import log_audit
    what = f"{str(vm_type).upper()} {vmid} on {node}"
    how = f" ({via})" if via else ''
    if refused:
        log_audit(user or 'system', 'vm.start_refused', f"{what} - start refused by the VM start guard{how}: {text}",
                  ip_address=ip, cluster=cluster, cluster_id=cid, severity='warning')
    else:
        log_audit(user or 'system', 'vm.start_failed', f"{what} - start failed{how}: {text}",
                  ip_address=ip, cluster=cluster, cluster_id=cid)


def _cluster_name(mgr, cid):
    name = getattr(getattr(mgr, 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def _failed(mgr, cid, node, vmid, vm_type, upid, user, status, via, ip=None):
    refused, text = said(mgr, node, upid, status)
    return _say(mgr, cid, node, vmid, vm_type, upid, user, refused, text, via, ip)


def _say(mgr, cid, node, vmid, vm_type, upid, user, refused, text, via, ip=None):
    log.warning(f"[START] {vm_type}/{vmid} on {node} did not start ({'refused by the VM start guard' if refused else 'failed'}): "
                f"{text}")
    try:
        audit(user, cid, _cluster_name(mgr, cid), node, vmid, vm_type, refused, text, via, ip=ip)
    except Exception as e:
        log.warning(f"[START] audit of the failed start of {vmid} not written: {e}")
    try:
        from pegaprox.utils.realtime import broadcast_action, push_immediate_update
        broadcast_action('start_refused' if refused else 'start_failed', vm_type, str(vmid),
                         {'node': node, 'upid': upid, 'error': text}, cid, user)
        # the task list and the guest's state, which the UI showed running once it asked
        push_immediate_update(cid, delay=0.5)
    except Exception as e:
        log.debug(f"[START] live view not told of {vmid}: {e}")
    return refused, text


def _wait(mgr, node, upid, deadline):
    """The exit status of the task once it ended, None when it did not within `deadline`
    seconds or could not be read UNREAD_MAX times in a row."""
    end, k, unread = _mono() + deadline, 0, 0
    while True:
        _sleep(EVERY[min(k, len(EVERY) - 1)])
        k += 1
        try:
            st = mgr.get_task_status(node, upid)
        except Exception:
            st = None
        if isinstance(st, dict):
            unread = 0
            if st.get('status') == 'stopped':
                return str(st.get('exitstatus') or '')
        else:
            unread += 1
            if unread >= UNREAD_MAX:
                log.warning(f"[START] the status of {upid} could not be read, not followed further")
                return None
        if _mono() > end:
            log.warning(f"[START] {upid} did not end within {deadline // 60} min, not followed further")
            return None


def _request_ip():
    """The address of the request a start came with, None outside of one (a scheduled start,
    a recovery): the audit of a start that failed later names where it was asked from."""
    try:
        from flask import has_request_context
        if has_request_context():
            from pegaprox.utils.audit import get_client_ip
            return get_client_ip()
    except Exception:
        pass
    return None


def _launch(upid, target, *args, cid=None, unmonitored=None):
    """Run target(*args) in a thread of its own. MK Dec 2026 - a task is told by its cluster
    and its UPID: two clusters can have nodes of one name and a UPID alike. `unmonitored` is
    called when the start cannot be followed (too many at once, no thread): it then says so,
    as no failure."""
    key = (str(cid or ''), upid)
    with _lock:
        if key in _followed:
            return False
        full = len(_followed) >= FOLLOW_MAX
        if not full:
            _followed.add(key)
    if full:
        log.warning(f"[START] {len(_followed)} starts followed already, {upid} is left to the task list")
        if unmonitored:
            unmonitored(f'{FOLLOW_MAX} starts are followed already')
        return False

    def run():
        try:
            target(*args)
        except Exception as e:
            log.warning(f"[START] following {upid} broke off: {type(e).__name__}: {e}")
        finally:
            with _lock:
                _followed.discard(key)
    try:
        threading.Thread(target=run, daemon=True, name=f'start-task-{upid[-24:]}').start()
    except Exception as e:
        with _lock:
            _followed.discard(key)
        if unmonitored:
            unmonitored(f'no thread to follow it ({type(e).__name__})')
        return False
    return True


def _unmonitored(mgr, cid, node, what, upid, user, ip, why):
    """The audit line of a start Proxmox VE took that PegaProx does not follow: its outcome
    stands in the task list only, which this says. No failure: nobody saw one."""
    try:
        from pegaprox.utils.audit import log_audit
        log_audit(user or 'system', 'vm.start_unmonitored',
                  f"{what} on {node} - start taken by Proxmox VE (task {upid}), its outcome is not followed "
                  f"({why}): see the task list", ip_address=ip, cluster=_cluster_name(mgr, cid), cluster_id=cid,
                  severity='warning')
    except Exception as e:
        log.warning(f"[START] audit of the unfollowed start {upid} not written: {e}")


def follow(mgr, cid, node, vmid, vm_type, upid, user, via=''):
    """Follow the start task `upid` of guest `vmid` on `node` to its end, in a thread of its
    own, and say a failed one (see the module text). False when nothing is followed: no task
    id of Proxmox VE (XCP-ng answers with one of its own), or too many at once."""
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return False
    if mgr is None or not valid_upid(upid) or not validate_hostname(node or '') or vm_type not in ('qemu', 'lxc'):
        return False
    ip = _request_ip()
    return _launch(upid, _follow, mgr, cid, node, vmid, vm_type, upid, user, via, ip, cid=cid,
                   unmonitored=lambda why: _unmonitored(mgr, cid, node, f"{vm_type.upper()} {vmid}", upid,
                                                        user, ip, why))


def _follow(mgr, cid, node, vmid, vm_type, upid, user, via, ip=None):
    status = _wait(mgr, node, upid, WAIT_S)
    if status is None or _ok(status):
        return
    _failed(mgr, cid, node, vmid, vm_type, upid, user, status, via, ip)


def follow_node(mgr, cid, node, upid, user, guests):
    """Follow the start of every guest of `node` (the startall task `upid`) and say each guest
    of `guests` {vmid: 'qemu' or 'lxc'} its log names as not started. False as follow()."""
    if mgr is None or not valid_upid(upid) or not validate_hostname(node or '') or not guests:
        return False
    kinds = {}
    for v, t in dict(guests).items():
        try:
            kinds[int(v)] = 'lxc' if t == 'lxc' else 'qemu'
        except (TypeError, ValueError):
            continue
    ip = _request_ip()
    return _launch(upid, _follow_node, mgr, cid, node, upid, user, kinds, ip, cid=cid,
                   unmonitored=lambda why: _unmonitored(mgr, cid, node, 'the guests', upid, user, ip, why))


def _since(upid):
    """The start time a UPID carries (hex), 0 when it holds none."""
    try:
        return int(upid.split(':')[4], 16)
    except (IndexError, ValueError):
        return 0


def _start_task_of(mgr, node, vmid, since):
    """The newest failed start task of `vmid` on `node` since `since`, None when none is listed."""
    try:
        r = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{quote(node, safe='')}/tasks",
                         params={'vmid': vmid, 'typefilter': 'qmstart', 'errors': 1, 'limit': 1, 'since': since},
                         timeout=API_TIMEOUT)
        if r is None or r.status_code != 200:
            return None
        rows = [t for t in r.json().get('data') or () if isinstance(t, dict) and valid_upid(t.get('upid'))]
        return rows[0]['upid'] if rows else None
    except Exception as e:
        log.debug(f"start tasks of {vmid} on {node} unreadable: {e}")
        return None


def _follow_node(mgr, cid, node, upid, user, kinds, ip=None):
    if _wait(mgr, node, upid, NODE_WAIT_S) is None:
        return
    seen = set()
    for ln in _log(mgr, node, upid, NODE_LOG_LINES):
        m = NODE_FAILED.search(ln)
        if not m or int(m.group(2)) not in kinds or int(m.group(2)) in seen:
            continue
        vmid = int(m.group(2))
        seen.add(vmid)
        status = m.group(3)
        via = f'the start of every guest of {node}'
        refused = bool(GUARD_STATUS.search(_one_line(status)))
        # the guard's words stand in the log of the guest's own start task
        own = _start_task_of(mgr, node, vmid, _since(upid)) if refused and kinds[vmid] == 'qemu' else None
        if own:
            refused, text = said(mgr, node, own, status)
        else:
            text = _one_line(status)
        _say(mgr, cid, node, vmid, kinds[vmid], own or upid, user, refused, text, via, ip)
