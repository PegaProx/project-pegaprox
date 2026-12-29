"""The fake server of the phase 4b parity views of an Incus cluster (#542): what the routes of the
member check, the CVE scan, drift, the report summary, the network map, the hardware of a member and the
active alerts answer for the Incus cluster i1, on top of the phase 3b fake of tests/_incus_ui3b.py (which
refuses every other route of i1 as the gate does). The Proxmox VE cluster c1 (node pve1) of the same page
is the counterproof: its routes are what `extra` gives, as in tests/test_ha_ui.py.

Shapes as the server answers them: the hardening GET as reports.check_hardening answers it
(node, controls, verbose, profile 'incus-debian-cis', requested_profile, summary; verbose controls
{status, evidence, command[, not_checked]}, a control that was not read is None, never False); the CVE
scan as reports.scan_all_nodes_cves ({cluster_id, scanned_at, nodes, summary}, a member row of
scan_node_packages with incus_version, a member without SSH {node, error, code}); drift status, events
and policy as api/drift.py answers them with the Incus kinds (policy {checks: [], last_scan_at, kinds});
the topology graph (bridge networks per member with meta {address, type, managed, nat},
OVN as sdn_vnet, counts.networks); the hardware of a member; active alerts as
alerts.get_active_alerts with a row of metric incus_warning.

`flags` serves the bundle with the parity flags of INCUS_FEATURES on (each one the build has not got
yet is added) or off (each one it has is taken
out), so both sides of incusCan() run in the browser whatever constants.js holds; with the flags off
the routes of these flags are refused as the gate refuses a route it does not list. The words of the
new keys come from web/src/translations.js once they are merged; until then say3a() gives the key the
page shows. LW Dec 2026
"""
import ast
import copy
import json
import os
import re
import time

import pytest

from _incus_ui3a import say3a  # noqa: F401
from _incus_ui3b import Phase3bServer
from test_ha_ui import _App, _read
from test_incus_cluster_views_ui import GIB, NOW

CID = 'i1'
_SEG = r'[^/]+'
# the flags of 4b the parity views ask, with the endpoints each needs
PARITY_FLAGS = {
    'drift': ['drift.drift_status', 'drift.list_events', 'drift.manual_scan', 'drift.reset_baseline', 'drift.get_policy',
              'drift.set_policy'],
    'compliance': ['reports.check_hardening'],
    'cveScan': ['reports.scan_all_nodes_cves', 'reports.scan_single_node_cves'],
    'reportSummary': ['reports.get_cluster_report_summary'],
    'topology': ['topology.topology'],
    'hardware': ['incus_cluster.member_hardware'],
}
# the routes of i1 behind each flag, below /api/clusters/i1
_FLAG_ROUTES = {
    'compliance': re.compile(rf'/nodes/{_SEG}/hardening'),
    'cveScan': re.compile(rf'/reports/cve-scan|/nodes/{_SEG}/cve-scan'),
    'drift': re.compile(r'/drift/(status|events|policy|scan|baseline)'),
    'reportSummary': re.compile(r'/reports/summary'),
    'topology': re.compile(r'/topology'),
    'hardware': re.compile(rf'/incus/members/{_SEG}/hardware'),
}


def say4b(key):
    """What the page shows for a key in English: its text in single or double quotes (say3a reads the first kind
    only), else the key, which the page echoes for a key it does not know."""
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('            en: {'):src.index('            zh: {')]
    m = re.search(r"^ {16}%s: ('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"),$" % re.escape(key), en, re.M)
    return ast.literal_eval(m.group(1)) if m else key


def incus_flag(name):
    """Whether web/src/constants.js lists the feature."""
    src = _read('web', 'src', 'constants.js')
    block = src[src.index('const INCUS_FEATURES = {'):src.index('const incusCan')]
    return re.search(rf'^\s*{re.escape(name)}: \[', block, re.M) is not None


_BUNDLE = {}


def bundle(on):
    """web/index.html with the parity flags of 4b on or off in its INCUS_FEATURES. PEGAPROX_INCUS_UI_BUNDLE=<file>
    serves another build (a counterproof built from a changed copy of web/src)."""
    path = os.environ.get('PEGAPROX_INCUS_UI_BUNDLE') or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'index.html')
    key = (on, path, os.path.getmtime(path))
    if key in _BUNDLE:
        return _BUNDLE[key]
    with open(path, encoding='utf-8') as fh:
        html = fh.read()
    head = 'const INCUS_FEATURES={'
    start = html.index(head) + len(head)
    end = html.index('};const incusCan', start)
    block = html[start:end]
    has = lambda k: re.search(rf'(?<![A-Za-z0-9_$]){k}:\[', block) is not None  # noqa: E731
    if on:
        block = ''.join(f'{k}:{json.dumps(v)},' for k, v in PARITY_FLAGS.items() if not has(k)) + block
    else:
        for k in PARITY_FLAGS:
            block = re.sub(rf'(?<![A-Za-z0-9_$]){k}:\[', f'_off_{k}:[', block)
    out = html[:start] + block + html[end:]
    _BUNDLE.clear()
    _BUNDLE[key] = out
    return out


def _iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))


# --- the check of a member: (status, evidence, command, not_checked) per control of incus-debian-cis
HARDENING = {
    'ssh_root_login': (True, 'permitrootlogin no', "sshd -T | grep -i '^permitrootlogin'", None),
    'ssh_password_auth': (False, 'passwordauthentication yes', "sshd -T | grep -i '^passwordauthentication'", None),
    'core_dumps': (True, '* hard core 0', 'grep -rh core /etc/security/limits.conf /etc/security/limits.d', None),
    'apparmor': (True, 'apparmor module is loaded.', 'aa-status --enabled', None),
    'firewall_active': (None, '', 'nft list ruleset', 'nft needs root, and sudo refused the command'),
    'incus_api_listen': (True, 'core.https_address=10.0.0.61:8443', 'incus config get core.https_address', None),
}


def hardening(node, verbose, controls=None):
    ctl = HARDENING if controls is None else controls
    if verbose:
        out = {}
        for cid, (st, ev, cmd, why) in ctl.items():
            out[cid] = dict({'status': st, 'evidence': ev, 'command': cmd}, **({'not_checked': why} if why else {}))
    else:
        out = {cid: v[0] for cid, v in ctl.items()}
    sts = [v[0] for v in ctl.values()]
    summary = {'total': len(sts), 'passed': sts.count(True), 'failed': sts.count(False), 'not_checked': sts.count(None)}
    summary['checked'] = summary['passed'] + summary['failed']
    return {'node': node, 'controls': out, 'verbose': verbose, 'profile': 'incus-debian-cis',
            'requested_profile': 'cis-l1', 'summary': summary}


# --- the CVE scan: incus-1 with debsecan, incus-2 without it, incus-3 without SSH
def _cve_row(node, debsecan=True):
    cves = [{'cve': 'CVE-2026-4101', 'package': 'libssl3t64', 'urgency': 'high', 'status': 'fixed, remotely exploitable',
             'fixed': True, 'remote': True, 'obsolete': False, 'first_seen': '2026-12-20T08:00:00', 'fix_type': 'apt'}] if debsecan else []
    return {'node': node, 'timestamp': _iso(NOW - 30), 'os': 'Debian GNU/Linux 13 (trixie)', 'kernel': '6.12.57+deb13-amd64',
            'pve_version': '', 'incus_version': '7.0.2', 'reboot_required': False, 'debsecan_available': debsecan,
            'suite': 'trixie' if debsecan else '', 'cve_mode': 'fixed' if debsecan else '', 'cve_total': len(cves),
            'cve_truncated': False, 'cves': cves,
            'packages': [{'name': 'libssl3t64', 'current': '3.5.1-1', 'available': '3.5.4-1~deb13u1',
                          'source': 'Debian-Security:13/stable-security [amd64]', 'security': True, 'severity': 'critical'}],
            'cve_count': len(cves), 'security_count': 1, 'total_count': 1}


# what the hardening check answers for a member whose debsecan is installed but could not reach the Debian security tracker
CVE_ERROR = ('debsecan did not answer (exit code 1): the Debian security tracker could not be read from this member, '
             'its CVEs are not known')


def cve(debsecan=(True, False), tracker_down=False):
    second = _cve_row('incus-2', debsecan[1])
    if tracker_down:
        second.update(debsecan_installed=True, cve_error=CVE_ERROR)
    rows = [_cve_row('incus-1', debsecan[0]), second,
            {'node': 'incus-3', 'error': 'incus-3 did not answer on its SSH port', 'code': 'INCUS_NO_SSH'}]
    return {'cluster_id': CID, 'cluster_name': 'Lab', 'scanned_at': _iso(NOW - 20), 'nodes': rows, 'summary': cve_summary(rows)}


def cve_summary(rows):
    """The summary of the member rows as api/reports.py counts them on Incus: ok only with its CVEs read and nothing
    found, a member without a debsecan answer not checked; ok, with findings, failed and not checked add up."""
    read = [r for r in rows if not r.get('error')]
    checked = [r for r in read if r.get('debsecan_available')]
    clean = sum(1 for r in checked if r.get('cve_count', 0) == 0 and r.get('security_count', 0) == 0)
    return {'nodes_scanned': len(rows), 'nodes_ok': clean, 'nodes_with_findings': len(checked) - clean,
            'nodes_failed': len(rows) - len(read), 'nodes_not_checked': len(read) - len(checked),
            'total_cves': sum(r.get('cve_count', 0) for r in checked),
            'total_security': sum(r.get('security_count', 0) for r in read),
            'total_updates': sum(r.get('total_count', 0) for r in read), 'debsecan_available': bool(checked)}


# --- drift with the kinds of core/incus_drift.py
INCUS_KINDS = ['incus_instance', 'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool']
SCAN_AT = '2026-12-26T08:30:00.000000'
DRIFT_STATUS = {
    'cluster_id': CID, 'open_total': 2,
    'by_kind': {'incus_instance': {'critical': 0, 'warning': 1, 'info': 0}, 'incus_profile': {'critical': 0, 'warning': 0, 'info': 1}},
    'by_severity': {'critical': 0, 'warning': 1, 'info': 1}, 'by_category': {'deviation': 2, 'policy_violation': 0, 'incident': 0},
    'planned': 0, 'baselines': 9, 'last_event_at': '2026-12-26T08:30:01.000000',
    'kinds': {'incus_instance': 'checked', 'incus_profile': 'checked', 'incus_project': 'checked', 'incus_network': 'partial',
              'incus_storage_pool': 'checked'},
    'coverage': {'incus_instance': {'scopes': 5, 'baselined': 5}, 'incus_profile': {'scopes': 2, 'baselined': 2},
                 'incus_project': {'scopes': 2, 'baselined': 2}, 'incus_network': {'scopes': 2, 'baselined': 2},
                 'incus_storage_pool': {'scopes': 2, 'baselined': 2}},
    'last_scan_at': SCAN_AT,
}
DRIFT_EVENTS = [
    {'id': 41, 'cluster_id': CID, 'kind': 'incus_instance', 'scope': 'tenant-a/web1', 'severity': 'warning',
     'summary': 'incus_instance tenant-a/web1: config', 'detected_at': '2026-12-26T08:30:01.000000', 'status': 'open',
     'acknowledged_at': None, 'acknowledged_by': None, 'category': 'deviation', 'confirmed_by': None, 'confirmed_at': None,
     'change_id': None,
     'diff': [{'path': 'config', 'op': 'changed', 'before': {'limits.cpu': '1', 'cloud-init.user-data': '<redacted:0123456789abcdef>'},
               'after': {'limits.cpu': '2', 'cloud-init.user-data': '<redacted:fedcba9876543210>'}}]},
    {'id': 40, 'cluster_id': CID, 'kind': 'incus_profile', 'scope': 'default/default', 'severity': 'info',
     'summary': 'incus_profile default/default: description', 'detected_at': '2026-12-26T08:30:00.500000', 'status': 'open',
     'acknowledged_at': None, 'acknowledged_by': None, 'category': 'deviation', 'confirmed_by': None, 'confirmed_at': None,
     'change_id': None, 'diff': [{'path': 'description', 'op': 'changed', 'before': '', 'after': 'Default Incus profile'}]},
]
DRIFT_POLICY = {'checks': [], 'last_scan_at': SCAN_AT, 'kinds': list(INCUS_KINDS)}


# --- the report summary of a cluster, as reports.get_cluster_report_summary answers it
def summary(cid=CID):
    ts = [_iso(NOW - 300 * (11 - i)) for i in range(12)]
    series = lambda v: {'samples': [v] * 12, 'avg': v, 'min': v, 'max': v}  # noqa: E731
    return {'cluster_id': cid, 'period': 'day', 'timestamps': ts, 'data_points': 12, 'cpu': series(14.0),
            'memory': series(37.5), 'vms_running': {'samples': [4] * 12}, 'from': NOW - 86400, 'to': NOW,
            'live': {'cpu': 14.2, 'mem_used': 9 * GIB, 'mem_total': 24 * GIB, 'vms_running': 4, 'vms_total': 5}}


# --- the network map
TOPOLOGY = {
    'cluster': {'id': CID, 'name': 'Lab'},
    'nodes': [
        {'id': f'cluster:{CID}', 'kind': 'cluster', 'label': 'Lab'},
        {'id': 'node:incus-1', 'kind': 'node', 'label': 'incus-1', 'parent_id': f'cluster:{CID}',
         'meta': {'status': 'online', 'cpu_pct': 12.5, 'mem_pct': 37.5}},
        {'id': 'node:incus-2', 'kind': 'node', 'label': 'incus-2', 'parent_id': f'cluster:{CID}',
         'meta': {'status': 'online', 'cpu_pct': 30.0, 'mem_pct': 37.5}},
        {'id': 'node:incus-3', 'kind': 'node', 'label': 'incus-3', 'parent_id': f'cluster:{CID}', 'meta': {'status': 'offline'}},
        {'id': 'br:incus-1:incusbr0', 'kind': 'bridge', 'label': 'incusbr0', 'parent_id': 'node:incus-1',
         'meta': {'address': '10.61.0.1/24', 'type': 'bridge', 'managed': True, 'nat': True}},
        {'id': 'br:incus-1:macv0', 'kind': 'bridge', 'label': 'macv0', 'parent_id': 'node:incus-1',
         'meta': {'address': '', 'type': 'macvlan', 'managed': True, 'nat': False}},
        {'id': 'br:incus-2:incusbr0', 'kind': 'bridge', 'label': 'incusbr0', 'parent_id': 'node:incus-2',
         'meta': {'address': '10.61.0.1/24', 'type': 'bridge', 'managed': True, 'nat': True}},
        {'id': 'sdn:ovn1', 'kind': 'sdn_vnet', 'label': 'ovn1', 'parent_id': f'cluster:{CID}',
         'meta': {'address': '10.70.0.1/24', 'type': 'ovn', 'managed': True, 'nat': True}},
        {'id': 'ct:100', 'kind': 'ct', 'label': 'web1', 'parent_id': 'node:incus-1', 'meta': {'vmid': 100, 'status': 'running'}},
        {'id': 'ct:101', 'kind': 'ct', 'label': 'web1', 'parent_id': 'node:incus-2', 'meta': {'vmid': 101, 'status': 'running'}},
        {'id': 'vm:102', 'kind': 'vm', 'label': 'vm1', 'parent_id': 'node:incus-2', 'meta': {'vmid': 102, 'status': 'running'}},
        {'id': 'ct:103', 'kind': 'ct', 'label': 'alp1', 'parent_id': 'node:incus-1', 'meta': {'vmid': 103, 'status': 'stopped'}}],
    'links': [
        {'source': f'cluster:{CID}', 'target': 'node:incus-1', 'kind': 'tree'},
        {'source': f'cluster:{CID}', 'target': 'node:incus-2', 'kind': 'tree'},
        {'source': f'cluster:{CID}', 'target': 'node:incus-3', 'kind': 'tree'},
        {'source': 'node:incus-1', 'target': 'br:incus-1:incusbr0', 'kind': 'has-iface'},
        {'source': 'node:incus-1', 'target': 'br:incus-1:macv0', 'kind': 'has-iface'},
        {'source': 'node:incus-2', 'target': 'br:incus-2:incusbr0', 'kind': 'has-iface'},
        {'source': f'cluster:{CID}', 'target': 'sdn:ovn1', 'kind': 'sdn'},
        {'source': 'ct:100', 'target': 'br:incus-1:incusbr0', 'kind': 'attached'},
        {'source': 'ct:101', 'target': 'br:incus-2:incusbr0', 'kind': 'attached'},
        {'source': 'vm:102', 'target': 'sdn:ovn1', 'kind': 'attached'}],
    'counts': {'nodes': 3, 'bridges': 3, 'vms': 1, 'cts': 3, 'networks': 3},
}


# --- the hardware of a member
def hardware(member):
    return {
        'success': True, 'member': member, 'read_at': NOW - 5,
        'cpu': {'architecture': 'x86_64', 'total': 8,
                'sockets': [{'socket': 0, 'vendor': 'AuthenticAMD', 'name': 'AMD EPYC 7302P 16-Core Processor', 'cores': 4,
                             'threads': 8, 'frequency': 3000, 'frequency_turbo': 3300}]},
        'memory': {'total': 8 * GIB, 'used': 3 * GIB, 'hugepages_total': 0, 'hugepages_used': 0, 'numa_nodes': 1},
        'gpus': [],
        'nics': [{'vendor': 'Red Hat, Inc.', 'product': 'Virtio network device', 'driver': 'virtio_net', 'pci_address': '0000:01:00.0',
                  'ports': [{'id': 'enp1s0', 'address': '52:54:00:12:34:56', 'link_detected': True, 'link_speed': 10000,
                             'link_duplex': 'full', 'protocol': 'ethernet'}]}],
        'disks': [{'id': 'sda', 'model': 'QEMU HARDDISK', 'serial': 'drive-scsi0', 'size': 24 * GIB, 'type': 'scsi', 'rpm': 0,
                   'removable': False, 'read_only': False, 'wwn': ''},
                  {'id': 'sdb', 'model': 'QEMU HARDDISK', 'serial': 'drive-scsi1', 'size': 10 * GIB, 'type': 'scsi', 'rpm': 0,
                   'removable': False, 'read_only': False, 'wwn': ''}],
        'usb': [],
        'pci': [{'vendor': 'Intel Corporation', 'product': '82G33/G31/P35/P31 Express DRAM Controller', 'vendor_id': '8086',
                 'product_id': '29c0', 'pci_address': '0000:00:00.0', 'driver': '', 'iommu_group': 0, 'numa_node': 0}],
        'system': {'vendor': 'QEMU', 'product': 'Standard PC (Q35 + ICH9, 2009)', 'family': '', 'version': 'pc-q35-9.2',
                   'type': 'virtual', 'firmware': {'vendor': 'EDK II', 'version': '4.2025.02-3', 'date': '04/03/2025'},
                   'motherboard': {'vendor': '', 'product': '', 'version': ''},
                   'chassis': {'vendor': 'QEMU', 'type': 'Other', 'version': 'pc-q35-9.2'}},
        'cut': {'pci': 12},
    }


# --- active alerts: a warning Incus reported, and one of a threshold rule
def alert_row(rid, metric, message, severity='warning', target=('node', 'incus-3')):
    return {'id': rid, 'alert_id': f'rule-{rid}', 'severity': severity, 'message': message, 'target_type': target[0],
            'target_name': target[1], 'metric': metric, 'current_value': None, 'threshold': None, 'operator': None,
            'triggered_at': _iso(NOW - 600), 'last_fired_at': _iso(NOW - 60), 'acked_at': None, 'acked_by': None,
            'escalation_step': 0, 'object_key': f'k{rid}', 'muted_until': None}


ACTIVE = [alert_row(7, 'incus_warning', 'Offline cluster member: incus-3')]


class ParityServer(Phase3bServer):
    """Phase3bServer with the routes of the 4b parity views of i1.

    flags: the parity flags on or off (the routes of a flag that is off are refused as the gate does).
    answers: {(method, regex on the path below the cluster): (status, body)} for any of them, as in the
    phase 3a fake. hw: {member: (status, body)} for the hardware of one member."""

    def __init__(self, flags=True, hw=None, active=None, **kw):
        super().__init__(**kw)
        self.flags = flags
        self.hw = dict(hw or {})
        self.active = copy.deepcopy(ACTIVE if active is None else active)

    def _flag_of(self, sub):
        return next((k for k, rx in _FLAG_ROUTES.items() if rx.fullmatch(sub)), None)

    def _incus(self, method, sub, body):
        query = self._q()
        flag = self._flag_of(sub)
        if flag and not self.flags:
            self.seen.append((method, sub, query, body))
            return None
        if method == 'GET' and sub == '/active-alerts':
            self.seen.append((method, sub, query, body))
            return self._answer(method, sub, (200, {'active_alerts': self.active}))
        m = re.fullmatch(rf'/nodes/({_SEG})/hardening', sub)
        if m and method == 'GET':
            self.seen.append((method, sub, query, body))
            node = m.group(1)
            if node not in self.status_map:
                return 404, {'error': f'{node} is no member of this cluster', 'code': 'INCUS_NOT_A_MEMBER'}
            if self.status_map[node].get('status') != 'online':
                return self._answer(method, sub, (503, {'error': f'{node} is offline', 'code': 'INCUS_MEMBER_OFFLINE'}))
            verbose = str(query.get('verbose', '')).lower() in ('1', 'true', 'yes')
            return self._answer(method, sub, (200, hardening(node, verbose)))
        if method == 'POST' and sub == '/reports/cve-scan':
            self.seen.append((method, sub, query, body))
            self.writes.append((method, sub, query, body))
            return self._answer(method, sub, (200, cve()))
        if flag == 'drift':
            self.seen.append((method, sub, query, body))
            if method == 'GET':
                good = {'/drift/status': DRIFT_STATUS, '/drift/events': {'events': DRIFT_EVENTS}, '/drift/policy': DRIFT_POLICY}.get(sub)
                return self._answer(method, sub, (200, copy.deepcopy(good)) if good is not None else (404, {'error': 'no route'}))
            self.writes.append((method, sub, query, body))
            if sub == '/drift/scan':
                return self._answer(method, sub, (200, {'ok': True, 'events_count': 0, 'already_open': 2, 'unread': [],
                                                        'not_checked': []}))
            return self._answer(method, sub, (200, {'ok': True, 'baselines': 9, 'unread': []}))
        if method == 'GET' and sub == '/reports/summary':
            self.seen.append((method, sub, query, body))
            return self._answer(method, sub, (200, summary()))
        if method == 'GET' and sub == '/topology':
            self.seen.append((method, sub, query, body))
            return self._answer(method, sub, (200, copy.deepcopy(TOPOLOGY)))
        m = re.fullmatch(rf'/incus/members/({_SEG})/hardware', sub)
        if m and method == 'GET':
            self.seen.append((method, sub, query, body))
            node = m.group(1)
            if node in self.hw:
                return self.hw[node]
            if node not in self.status_map:
                return 404, {'error': f'{node} is no member of this cluster', 'code': 'INCUS_NOT_A_MEMBER'}
            if self.status_map[node].get('status') != 'online':
                return 503, {'error': f'Cluster member "{node}" is offline', 'code': 'INCUS_MEMBER_OFFLINE'}
            return 200, hardware(node)
        return super()._incus(method, sub, body)

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if path in ('/', '/index.html'):
            return route.fulfill(status=200, body=bundle(self.flags), headers={'Content-Type': 'text/html; charset=utf-8'})
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, ParityServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def seen(app, method, part):
    return [(p, q) for m, p, q, _b in app.server.seen if m == method and part in p]
