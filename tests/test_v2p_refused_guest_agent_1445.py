"""A guest agent call Proxmox VE refuses to the API user (#1445).

MK Dec 2026 - PVE 9 checks a privilege per kind of agent call (qemu-server, API2/Qemu/Agent.pm):
VM.GuestAgent.Audit for the ping, VM.GuestAgent.FileRead (or .Unrestricted) for file-read,
VM.GuestAgent.Unrestricted for exec; PVE 8 checks VM.Monitor for all of them. With a role that
had VM.GuestAgent.Audit only, the two-stage boot of a Windows Server 2025 got its ping answered
and file-read / exec refused with 403, waited 20 min for a report it could not read, said
"vioscsi is not bound" and kept the boot disk on SATA. A refusal is a missing permission now:
logged once, no wait, a warning that names the privileges. The connection check, the role recipe
and the dry run of a migration ask for them up front.
"""
import re
import time

import pytest

from pegaprox.core import conncheck, pve_access, v2p_twostage as ts, v2p_winprep as wp

from test_v2p_two_stage_boot import BOOT_VOL, DATA_VOL, FILES, Pve, Resp, _staged, _task, lab  # noqa: F401
from test_esxi_mapping_verify import route  # noqa: F401 (fixture)
from test_v2p_node_packages_1252 import probe  # noqa: F401 (fixture)
from test_v2p_winprep_api import _windows

PVE9_READ = 'Permission check failed (/vms/120, VM.GuestAgent.FileRead|VM.GuestAgent.Unrestricted)\n'
PVE9_EXEC = 'Permission check failed (/vms/120, VM.GuestAgent.Unrestricted)\n'
PVE8 = 'Permission check failed (/vms/120, VM.Monitor)\n'


class Refused(Resp):
    """An answer of Proxmox VE with its message, as the JSON formatter sends an error"""

    def __init__(self, status, message):
        super().__init__(None, status, '{"data":null,"message":%r}' % message)
        self.message = message

    def json(self):
        return {'data': None, 'message': self.message}


class RefusingPve(Pve):
    """The agent answers its ping; Proxmox VE refuses what the role does not hold"""

    def __init__(self, qm, refuse=('file-read', 'exec'), answer=None, **kw):
        super().__init__(qm, **kw)
        self.refuse = set(refuse)
        self.answer = answer or {'file-read': (403, PVE9_READ), 'exec': (403, PVE9_EXEC),
                                 'ping': (403, 'Permission check failed (/vms/120, VM.GuestAgent.Audit|'
                                               'VM.GuestAgent.Unrestricted)\n')}
        self.asked = {}

    def _no(self, call):
        self.asked[call] = self.asked.get(call, 0) + 1
        return Refused(*self.answer[call])

    def _api_post(self, url, data=None, **kw):
        for call in ('exec', 'ping'):
            if url.endswith(f'/agent/{call}') and call in self.refuse:
                return self._no(call)
        return super()._api_post(url, data, **kw)

    def _api_get(self, url, params=None, **kw):
        if url.endswith('/agent/file-read') and 'file-read' in self.refuse:
            return self._no('file-read')
        return super()._api_get(url, params, **kw)


def _refusing(lb, **kw):
    # the guest has written its report: only a refusal keeps it from being read
    lb.pve = RefusingPve(lb.qm, files=FILES, **kw)
    return lb.pve


def _stamped(t):
    """the task's log lines with the (fake) clock of each"""
    lines, real = [], t.log

    def log(msg):
        lines.append((time.monotonic(), msg))
        real(msg)
    t.log = log
    return lines


# --------------------------------------------------------------------------- the two-stage boot

@pytest.mark.parametrize('answer', [
    None,
    # PVE 8, and a refusal a proxied call hands on inside a 500
    {'file-read': (403, PVE8), 'exec': (403, PVE8)},
    {'file-read': (500, 'proxy handler failed: 403 Permission check failed (/vms/120, VM.GuestAgent.FileRead)'),
     'exec': (500, 'proxy handler failed: 403 Permission check failed (/vms/120, VM.GuestAgent.Unrestricted)')},
])
def test_a_refused_report_and_driver_check_end_the_wait_and_keep_sata(lab, answer):
    lb = lab(disks=2, files=FILES)
    t = _staged(lb)
    pve = _refusing(lb, answer=answer)
    t0 = time.monotonic()
    assert ts.boot(pve, t) == ('running', '')
    took = time.monotonic() - t0
    # the report wait alone was 20 min, the driver check 10 more
    assert took < 600, f'{took:.0f}s: the run waited for calls it was refused'
    assert lb.qm.disks() == {'sata0': BOOT_VOL, 'sata1': DATA_VOL} and lb.pve.boots == ['order=sata0', 'order=sata0']
    assert t._two_stage['state'] == 'kept_sata' and pve.shutdowns == 1
    two = [w for w in t.warnings if w.startswith('Two-stage boot:')]
    assert len(two) == 1, t.warnings
    assert 'VM.GuestAgent.FileRead' in two[0] and 'VM.GuestAgent.Unrestricted' in two[0] and 'VM.Monitor' in two[0]
    assert 'whether vioscsi is bound could not be checked' in two[0] and 'not bound to any device' not in two[0]
    assert 'sata0' in two[0] and 'docs/proxmox-permissions.md' in two[0]
    win = [w for w in t.warnings if w.startswith('Windows:')]
    assert len(win) == 1 and 'could not be read' in win[0] and 'VM.GuestAgent.FileRead' in win[0], t.warnings
    assert not any('did not report within' in w for w in t.warnings)
    # each refused call once in the log, as a missing permission with its privilege, however often it was asked
    missing = [ln for ln in t.log_lines if 'Missing permission' in ln]
    assert len(missing) == 2, missing
    assert any("guest agent's file-read" in ln and 'VM.GuestAgent.FileRead or VM.GuestAgent.Unrestricted' in ln
               for ln in missing)
    assert any("guest agent's exec" in ln and 'needs VM.GuestAgent.Unrestricted on the VM' in ln for ln in missing)
    assert all('(VM.Monitor on Proxmox VE 8)' in ln and 'Permission check failed' in ln for ln in missing)
    assert pve.asked['exec'] >= 2


def test_a_role_that_may_read_but_not_exec_gets_its_report_and_stops_at_the_driver_check(lab):
    lb = lab(files=FILES)
    t = _staged(lb)
    pve = _refusing(lb, refuse=('exec',))
    t0 = time.monotonic()
    assert ts.boot(pve, t) == ('running', '')
    assert time.monotonic() - t0 < 600
    assert any('static IPv4 10.0.0.5 is on interface 12' in ln for ln in t.log_lines)
    assert [w for w in t.warnings if w.startswith('Windows:')] == []
    assert t._two_stage['state'] == 'kept_sata' and lb.qm.disks() == {'sata0': BOOT_VOL}
    assert any("refused the guest agent's exec" in w and 'VM.GuestAgent.Unrestricted' in w for w in t.warnings)


def test_an_agent_that_is_not_up_yet_is_no_refusal(lab):
    # 500 "not running" and a missing file: waited for as before, nothing said of permissions
    lb = lab(disks=1)
    t = _staged(lb)
    lb.pve.agent_boots = {1, 2}
    t0 = time.monotonic()
    ts._firstboot(lb.pve, t, 120)
    assert time.monotonic() - t0 >= 120
    assert not any('Missing permission' in ln for ln in t.log_lines)
    assert any('did not report within 2 min' in w for w in t.warnings)


def test_a_refused_ping_is_said_as_one_and_the_disk_stays_on_sata(lab):
    lb = lab(files=FILES)
    t = _staged(lb)
    pve = _refusing(lb, refuse=('ping', 'file-read', 'exec'))
    assert ts.boot(pve, t) == ('running', '')
    assert t._two_stage['state'] == 'kept_sata' and lb.qm.disks()['sata0'] == BOOT_VOL
    assert any("refused the guest agent's ping" in w and 'VM.GuestAgent.Audit' in w for w in t.warnings), t.warnings
    assert not any('did not answer within' in w for w in t.warnings)
    assert len([ln for ln in t.log_lines if 'Missing permission' in ln]) == 1


def test_live_mirror_says_the_refusal_instead_of_an_unbound_driver(lab):
    lb = lab(files=FILES)
    t = _task()
    pve = _refusing(lb)
    pve.running, pve.boots = True, ['order=sata0']
    t0 = time.monotonic()
    assert ts.live_switch(pve, t) == 'sata'
    assert time.monotonic() - t0 < 600
    assert any(w.startswith('Live Mirror: Proxmox VE refused') and 'VM.GuestAgent.Unrestricted' in w
               for w in t.warnings), t.warnings


def test_a_start_without_the_two_stage_boot_says_the_report_was_refused(lab):
    lb = lab(files=FILES)
    t = _task()
    pve = _refusing(lb)
    pve.running, pve.boots = True, ['order=scsi0']
    t0 = time.monotonic()
    wp.first_boot_report(pve, t, agent_wait=300, wait=600)
    assert time.monotonic() - t0 < 60
    assert len(t.warnings) == 1 and 'could not be read' in t.warnings[0] and 'VM.GuestAgent.FileRead' in t.warnings[0]


# --------------------------------------------------------------------------- what the log says it waits

def _announced(lines):
    head = next(msg for _, msg in lines if 'Waiting for the guest agent' in msg)
    return [int(n) for n in re.findall(r'up to (\d+) min', head)], head


def test_the_log_says_how_long_it_waits_for_the_agent_and_then_for_the_report(lab):
    # the agent answers at once, the report never comes: the second wait is what the log said
    lb = lab()
    t = _staged(lb)
    lines = _stamped(t)
    ts.boot(lb.pve, t)
    waits, head = _announced(lines)
    assert len(waits) == 2, f'the log names one wait only: {head!r}'
    started = next(at for at, msg in lines if 'Waiting for the guest agent' in msg)
    ended = next(at for at, msg in lines if 'the first boot task did not report' in msg)
    assert round((ended - started) / 60) == waits[1], (ended - started, head)


def test_the_agent_wait_the_log_names_is_the_one_it_waits(lab):
    lb = lab(agent_boots=())
    t = _staged(lb)
    lines = _stamped(t)
    ts.boot(lb.pve, t)
    waits, head = _announced(lines)
    started = next(at for at, msg in lines if 'Waiting for the guest agent' in msg)
    gave_up = next(at for at, msg in lines if 'did not answer within' in msg)
    assert round((gave_up - started) / 60) == waits[0], (gave_up - started, head)


# --------------------------------------------------------------------------- up front

PVE9_AUDIT_ONLY = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.GuestAgent.Audit': 1, 'VM.Allocate': 1,
                                                    'VM.Config.Disk': 1}, '/storage': {'Datastore.AllocateSpace': 1}}
PVE9_UNRESTRICTED = {'/': {'Sys.Audit': 1}, '/vms': dict(PVE9_AUDIT_ONLY['/vms'], **{'VM.GuestAgent.Unrestricted': 1}),
                     '/storage': {'Datastore.AllocateSpace': 1}}
PVE8_MONITOR = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Monitor': 1, 'VM.Allocate': 1,
                                                 'VM.Config.Disk': 1}, '/storage': {'Datastore.AllocateSpace': 1}}


def _windows_needs(perms):
    return [m for m in conncheck.missing_privileges(perms) if 'esxiWindows' in m['features']]


def test_the_connection_check_names_what_a_pve9_role_with_the_agent_read_only_lacks():
    missing = _windows_needs(PVE9_AUDIT_ONLY)
    assert [m['privs'][0] for m in missing] == ['VM.GuestAgent.FileRead', 'VM.GuestAgent.Unrestricted']
    assert all(m['path'] == '/vms' and 'VM.Monitor' in m['privs'] for m in missing)
    # .Unrestricted covers the read as well, and PVE 8's VM.Monitor covers both
    assert _windows_needs(PVE9_UNRESTRICTED) == [] and _windows_needs(PVE8_MONITOR) == []


def test_the_role_recipe_offers_them_by_release():
    r9 = pve_access.recipe(None, pve=9)
    opt = {o['feature']: o['privileges'] for o in r9['optional']}
    assert opt['esxiWindows'] == ['VM.GuestAgent.FileRead', 'VM.GuestAgent.Unrestricted']
    assert 'VM.GuestAgent.Unrestricted' in r9['commands']['token'][0]
    assert 'VM.GuestAgent.Unrestricted' not in pve_access.recipe([], pve=9)['privileges']
    # PVE 8 has no such privileges, its VM.Monitor of the core role does it
    r8 = pve_access.recipe(None, pve=8)
    assert {o['feature']: o['privileges'] for o in r8['optional']}['esxiWindows'] == []
    assert not [p for p in r8['privileges'] if p.startswith('VM.GuestAgent.')]


class _Mgr:
    host, api_port, is_connected = 'pve1.lab', 8006, True

    def __init__(self, perms):
        self.perms = perms

    def _api_get(self, url, **kw):
        assert url.endswith('/access/permissions')
        return Resp(self.perms)


def test_the_capability_matrix_says_the_windows_preparation_needs_them():
    import types
    mgr = _Mgr(PVE9_AUDIT_ONLY)
    mgr.config = types.SimpleNamespace(user='pegaprox@pve', pass_='pw', ssh_key='', ssh_disabled=False)
    item = conncheck.check_privileges(mgr)
    caps = pve_access.capabilities('c1', mgr, item, 'read')
    row = next(f for f in caps['features'] if f['id'] == 'esxiWindows')
    assert row['status'] == 'no'
    assert {n['privs'][0] for n in row['needs'] if n['code'] == 'priv'} == {'VM.GuestAgent.FileRead',
                                                                             'VM.GuestAgent.Unrestricted'}


def _permissions(route, monkeypatch, perms):
    real = route.pve._api_get

    def get(url, **kw):
        if url.endswith('/access/permissions'):
            return Resp(perms)
        return real(url, **kw)
    monkeypatch.setattr(route.pve, '_api_get', get)


def test_the_dry_run_of_a_windows_guest_says_what_the_api_user_lacks(route, probe, monkeypatch):
    _windows(route.esxi)
    _permissions(route, monkeypatch, PVE9_AUDIT_ONLY)
    p = route.post(dry_run=True, esxi_password=None).get_json()
    assert p['ok'] is True, 'a run without them completes, on SATA'
    ap = p['agent_privileges']
    assert ap['checked'] is True and [m['privs'][0] for m in ap['missing']] == ['VM.GuestAgent.FileRead',
                                                                                 'VM.GuestAgent.Unrestricted']
    said = [w for w in p['warnings'] if 'API user of cluster lab-cluster' in w]
    assert len(said) == 1 and 'VM.GuestAgent.FileRead, VM.GuestAgent.Unrestricted on /vms' in said[0]
    assert 'VM.Monitor' in said[0] and 'two-stage boot' in said[0]


def test_the_dry_run_with_the_privileges_says_nothing(route, probe, monkeypatch):
    _windows(route.esxi)
    _permissions(route, monkeypatch, PVE9_UNRESTRICTED)
    p = route.post(dry_run=True, esxi_password=None).get_json()
    assert p['agent_privileges'] == {'checked': True, 'missing': [], 'error': ''}
    assert not any('API user of cluster' in w for w in p['warnings'])


def test_a_linux_guest_or_a_wizard_read_asks_nothing(route, probe, monkeypatch):
    asked = []
    real = route.pve._api_get
    monkeypatch.setattr(route.pve, '_api_get', lambda url, **kw: asked.append(url) or real(url, **kw))
    p = route.post(dry_run=True, esxi_password=None).get_json()
    assert p['agent_privileges'] is None
    _windows(route.esxi)
    p = route.post(dry_run=True, esxi_password=None, check_packages=False).get_json()
    assert 'agent_privileges' not in p
    assert not [u for u in asked if u.endswith('/access/permissions')]
