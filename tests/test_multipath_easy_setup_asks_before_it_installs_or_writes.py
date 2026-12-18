"""The multipath Easy Setup installs a package only when it was allowed to, runs as root
through sudo -n for a login that is not root, and never writes multipath.conf where
Proxmox VE manages multipath.

Before, it ran apt-get on every node that lacked multipath-tools, sent every command
without sudo (a cluster SSH user that is not root got a half setup), overwrote
/etc/multipath.conf on nodes whose multipath Proxmox VE keeps in /etc/pve and conf.d (its
blacklist_exceptions for every device undid the WWID allow-list there), looked only at
/etc/multipath.conf when told to keep an existing configuration, and counted "inactive"
as a running service.

For a root login, with the package allowed, on a node Proxmox VE does not manage, the
commands are the ones it always ran.

MK Nov 2026
"""
import hashlib
import socket
import threading

import pytest
from gevent import Timeout

from pegaprox.api import datacenter as dc
from _multipath_node import BASE, CID, FakeNode, cluster

URL = f'{BASE}/datacenter/multipath/setup'


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.fixture(autouse=True)
def _no_claim_left_behind():
    # the claims of the Easy Setup live as long as the process: a test that failed half
    # way must not hold the cluster for the ones after it
    yield
    dc._MP_SETUPS.clear()


def _setup(admin, **body):
    r = admin.post(URL, json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:400]
    return r.get_json()


def _one(body):
    assert len(body['results']) == 1
    return body['results'][0]


# --- consent to the package ------------------------------------------------------------------

@pytest.mark.parametrize('body', [{}, {'allow_package_install': False}])
def test_without_consent_a_node_missing_the_package_is_refused_and_apt_never_runs(api, admin, body):
    node = FakeNode(pkg=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, **body))
    assert got['success'] is False and got['code'] == 'package_missing'
    assert 'multipath-tools is not installed on pve1' in got['error']
    assert 'apt-get install multipath-tools' in got['error']
    assert not node.sent('apt')
    # nothing else happened on it either
    assert not node.sent('mktemp') and not node.sent('systemctl enable')


def test_with_consent_the_package_is_installed_and_checked_again(api, admin):
    node = FakeNode(pkg=False, active=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert got['success'] is True, got
    assert len(node.sent('apt-get install -y multipath-tools')) == 1
    probes = [s for s in node.scripts() if "echo '#end'" in s]
    assert len(probes) == 2      # before and after apt-get
    assert [s['action'] for s in got['steps']] == ['install', 'config', 'service', 'scan']


def test_an_install_that_left_the_package_missing_ends_the_node(api, admin):
    node = FakeNode(pkg=False, apt_installs=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert got['success'] is False and got['code'] == 'install_failed'
    assert not node.sent('mktemp') and not node.sent('systemctl enable')


def test_a_failed_apt_get_is_named_as_such(api, admin):
    node = FakeNode(pkg=False, apt_rc=100)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert got['success'] is False and got['code'] == 'install_failed'
    assert 'apt-get install multipath-tools failed on pve1 (exit code 100)' in got['error']
    assert not node.sent('mktemp') and not node.sent('systemctl enable')


# dpkg's ${Status} is "want ok state": what counts is that the files are there
@pytest.mark.parametrize('status,installed', [
    ('install ok installed', True),
    ('hold ok installed', True),            # apt-mark hold
    ('deinstall ok installed', True),       # marked for removal, still there
    ('deinstall ok config-files', False),   # removed, its configuration left behind
    ('purge ok not-installed', False),
    ('install ok half-configured', False),
    ('install ok unpacked', False),
    ('install reinstreq half-installed', False),
    ('', False),
])
def test_installed_is_the_state_dpkg_gives_not_what_was_wanted(status, installed):
    fields = {'uid': '0', 'bin': '1', 'pkg': status, 'active': 'inactive', 'conf': '0',
              'pvefs': '1', 'pvecfg': '0'}
    assert dc._mp_state(fields)['package_installed'] is installed


def test_a_held_package_is_installed_and_apt_never_runs(api, admin):
    node = FakeNode(pkg_status='hold ok installed')
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is True, got
    assert got['steps'][0] == {'action': 'install', 'success': True, 'output': 'Already installed'}
    assert not node.sent('apt')


def test_a_package_removed_down_to_its_config_files_is_not_installed(api, admin):
    node = FakeNode(pkg=False, pkg_status='deinstall ok config-files')
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is False and got['code'] == 'package_missing'
    assert 'deinstall ok config-files' in got['steps'][0]['output']
    assert not node.sent('apt') and not node.sent('mktemp')


@pytest.mark.parametrize('value', ['true', 'yes', 1, None, {}])
def test_consent_is_a_boolean_or_nothing(api, admin, value):
    node = FakeNode(pkg=False)
    m = cluster(api, {'pve1': node})
    r = admin.post(URL, json={'allow_package_install': value})
    assert r.status_code == 400 and 'allow_package_install' in r.get_json()['error']
    assert not m._ssh_connect.called


# --- root and sudo -----------------------------------------------------------------------------

def test_a_login_that_is_not_root_runs_everything_through_sudo_n(api, admin):
    node = FakeNode(uid=1000, pkg=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert got['success'] is True, got
    assert node.cmds[0] == 'id -u'
    assert node.cmds[1:] and all(c.startswith('sudo -n bash -c ') for c in node.cmds[1:])
    assert node.sent('apt-get') and node.sent('mktemp')


def test_a_root_login_needs_no_sudo(api, admin):
    node = FakeNode(uid=0)
    cluster(api, {'pve1': node})
    assert _one(_setup(admin))['success'] is True
    assert not [c for c in node.cmds if 'sudo' in c]
    assert all(c.startswith('bash -c ') for c in node.cmds[1:])


def test_a_refused_sudo_is_a_clear_error_and_nothing_is_done(api, admin):
    node = FakeNode(uid=1000, sudo=False, pkg=False)
    other = FakeNode(uid=0)
    cluster(api, {'pve1': node, 'pve2': other})
    body = _setup(admin, allow_package_install=True)
    bad, good = body['results']
    assert bad['node'] == 'pve1' and bad['success'] is False and bad['code'] == 'sudo_refused'
    assert 'not root' in bad['error'] and 'sudo -n refused' in bad['error']
    assert 'a password is required' in bad['error'] and 'passwordless sudo' in bad['error']
    # the probe was the only thing it tried
    assert len(node.cmds) == 2 and "echo '#end'" in node.scripts()[0]
    assert good['success'] is True and body['success'] is False


# --- what Proxmox VE manages --------------------------------------------------------------------

@pytest.mark.parametrize('kw', [
    {'conf_d': [('pve-multipath.conf', True)]},
    {'pvecfg': True},
    {'pvecfg': True, 'conf': True, 'pkg': False},
])
def test_a_node_proxmox_ve_manages_never_gets_multipath_conf_written(api, admin, kw):
    node = FakeNode(**kw)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    # the probe reads it; nothing else names the file
    assert not node.sent('mktemp') and not node.sent('mv -f')
    assert not [x for x in node.scripts() if "echo '#end'" not in x and 'multipath.conf' in x]
    assert not node.sent('systemctl enable') and not node.sent('multipathd reconfigure')
    assert got['managed_by_pve'] is True and got['skipped_config'] is True
    assert 'Datacenter > SAN' in got['hint']
    assert got['success'] is True
    if kw.get('pkg') is False:
        # the package itself may still come, with consent
        assert node.sent('apt-get install -y multipath-tools')


def test_a_managed_node_with_multipathd_stopped_says_so(api, admin):
    node = FakeNode(pvecfg=True, active=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is False and 'Proxmox VE manages multipath' in got['error']
    assert not node.sent('systemctl enable')


def test_without_etc_pve_nothing_is_written_because_nobody_can_tell(api, admin):
    node = FakeNode(pvefs=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is False and got['code'] == 'pve_state_unknown'
    assert not node.sent('mktemp') and not node.sent('systemctl enable')


# --- keeping what is there ----------------------------------------------------------------------

def test_keep_existing_config_respects_a_file_in_conf_d(api, admin):
    node = FakeNode(conf=False, conf_d=[('local.conf', False)])
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, skipExistingConfig=True))
    assert got['success'] is True and got['skipped_config'] is True
    assert not node.sent('mktemp')
    assert '/etc/multipath/conf.d/local.conf' in got['steps'][1]['output']
    # the service is still started, as with /etc/multipath.conf kept
    assert node.sent('systemctl enable multipathd')


def test_with_nothing_there_keep_existing_config_still_writes(api, admin):
    node = FakeNode()
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, skipExistingConfig=True))
    assert got['skipped_config'] is False and len(node.sent('mktemp')) == 1


# --- the write and the service ------------------------------------------------------------------

def test_root_with_consent_on_an_unmanaged_node_runs_what_it_always_ran(api, admin):
    node = FakeNode(pkg=False, conf=True)
    cluster(api, {'pve1': node})
    body = _setup(admin, allow_package_install=True, vendor='netapp', policy='round-robin')
    got = _one(body)
    assert got['success'] is True and body['success'] is True
    ran = [s for s in node.scripts() if "echo '#end'" not in s]
    assert [s.split('\n')[-1] if 'apt-get' in s else s for s in ran if 'mktemp' not in s] == [
        'apt-get update -qq && apt-get install -y multipath-tools 2>&1',
        'systemctl enable multipathd && systemctl restart multipathd && sleep 2 && systemctl is-active multipathd',
        'multipathd reconfigure || exit $?\nsleep 1\nout=$(multipath -ll 2>/dev/null) || exit $?\n'
        '[ -n "$out" ] || out="No multipath devices found"\nprintf \'%s\\n\' "$out" | head -20',
    ]
    # the file that went down is the generated one, and only its digest is in the command
    conf = body['config_used']
    assert 'Vendor: netapp' in conf and 'path_selector "round-robin 0"' in conf
    assert node.stdin_of('mktemp') == [conf.encode()]
    write = node.sent('mktemp')[0]
    assert hashlib.sha256(conf.encode()).hexdigest() in write and 'defaults' not in write
    assert got['steps'][1]['backup'] == '/etc/multipath.conf.bak.20261128120000.Qx7KpA'


def test_a_scan_that_failed_fails_the_node(api, admin):
    """MK Dec 2026 - a multipathd reconfigure that failed read as a scan that found nothing,
    and the scan did not count for the node at all: the answer said multipath was active."""
    node = FakeNode(scan_rc=1)
    cluster(api, {'pve1': node})
    body = _setup(admin)
    got = _one(body)
    assert got['steps'][-1]['action'] == 'scan' and got['steps'][-1]['success'] is False
    assert got['success'] is False and body['success'] is False
    assert 'the multipath scan failed on pve1 (exit code 1)' in got['error']
    assert 'now active' not in body['message']


def test_a_scan_that_found_no_devices_is_a_scan_that_worked():
    import subprocess
    stub = ('multipathd() { return 0; }\nmultipath() { return 0; }\nsleep() { :; }\n')
    r = subprocess.run(['bash', '-c', stub + dc._MP_SCAN], capture_output=True, text=True)
    assert (r.returncode, r.stdout) == (0, 'No multipath devices found\n')
    failed = stub.replace('multipathd() { return 0; }', 'multipathd() { return 1; }')
    r = subprocess.run(['bash', '-c', failed + dc._MP_SCAN], capture_output=True, text=True)
    assert r.returncode == 1 and 'No multipath devices found' not in r.stdout


# the write script's own exits, all before its rename: 70 mktemp, 72 the file arrived
# damaged, 74 no backup, 75 the rename itself
@pytest.mark.parametrize('rc', [70, 72, 74, 75])
def test_a_write_that_failed_before_the_rename_says_the_old_file_is_unchanged(api, admin, rc):
    node = FakeNode(write_rc=rc, conf=True)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is False and got['code'] == 'command_failed'
    assert f'(exit code {rc})' in got['error']
    assert 'The old file is unchanged' in got['error'] and 'may have been replaced' not in got['error']
    assert not node.sent('systemctl restart')


@pytest.mark.parametrize('kw,code', [
    ({'write_raises': socket.timeout('timed out')}, 'timeout'),   # rc 124, the deadline
    ({'write_raises': EOFError()}, 'command_failed'),             # rc 255, the login broke
    ({'write_rc': 1}, 'command_failed'),                          # none of the script's own
])
def test_a_write_cut_off_says_the_file_may_have_been_replaced_and_names_the_backup(api, admin, kw, code):
    node = FakeNode(conf=True, **kw)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['success'] is False and got['code'] == code
    assert 'unchanged' not in got['error']
    assert '/etc/multipath.conf may have been replaced all the same: check it on pve1.' in got['error']
    assert 'kept next to it as /etc/multipath.conf.bak.<YYYYMMDDhhmmss>.<6 random characters>' in got['error']
    assert not node.sent('systemctl restart')


def test_a_write_cut_off_where_there_was_no_file_names_no_backup(api, admin):
    node = FakeNode(conf=False, write_raises=socket.timeout('timed out'))
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    assert got['code'] == 'timeout' and 'may have been replaced' in got['error']
    assert '.bak.' not in got['error']


# 3 is what systemctl is-active exits with; 0 for a wrapper that lost the exit code
@pytest.mark.parametrize('rc', [3, 0])
def test_inactive_is_not_a_running_service(api, admin, rc):
    node = FakeNode(service='inactive', service_rc=rc)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin))
    service = next(s for s in got['steps'] if s['action'] == 'service')
    assert service['success'] is False and got['success'] is False
    assert 'starting multipathd' in got['error']


@pytest.mark.parametrize('vendor', ['default\ndefaults { user_friendly_names no }', 'ibm', ''])
def test_only_a_known_vendor_reaches_the_file(api, admin, vendor):
    m = cluster(api, {'pve1': FakeNode()})
    r = admin.post(URL, json={'vendor': vendor})
    assert r.status_code == 400 and 'vendor' in r.get_json()['error']
    assert not m._ssh_connect.called


def test_a_node_list_proxmox_ve_did_not_give_is_not_a_success(api, admin):
    cluster(api, {}, listed=[])
    r = admin.post(URL, json={})
    assert r.status_code == 502 and 'success' not in r.get_json()


def test_no_online_node_is_not_a_success(api, admin):
    cluster(api, {}, offline=('pve1',))
    r = admin.post(URL, json={})
    assert r.status_code == 409 and r.get_json()['error']


def test_a_body_that_is_no_object_is_refused(api, admin):
    cluster(api, {'pve1': FakeNode()})
    r = admin.post(URL, json=['pve1'])
    assert r.status_code == 400


def test_the_audit_row_says_whether_packages_were_allowed(api, admin, monkeypatch):
    rows = []
    monkeypatch.setattr(dc, 'log_audit', lambda user, action, details, **k: rows.append((action, details)))
    cluster(api, {'pve1': FakeNode(pvecfg=True)})
    _setup(admin, allow_package_install=False)
    assert rows and rows[0][0] == 'multipath.setup'
    assert 'package_install=not allowed' in rows[0][1] and 'managed_by_pve=1' in rows[0][1]


def test_without_etc_pve_no_package_is_installed_either(api, admin):
    node = FakeNode(pkg=False, pvefs=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert got['success'] is False and got['code'] == 'pve_state_unknown'
    assert 'Nothing was changed' in got['error']
    # the probe and nothing after it
    assert not node.sent('apt') and not node.sent('mktemp') and not node.sent('systemctl enable')
    assert len(node.scripts()) == 1


class _LosesEtcPveDuringApt(FakeNode):
    def _answer(self, cmd):
        got = super()._answer(cmd)
        if 'apt-get' in cmd:
            self.pvefs = False
        return got


def test_the_answer_after_apt_must_still_say_who_manages_multipath(api, admin):
    node = _LosesEtcPveDuringApt(pkg=False)
    cluster(api, {'pve1': node})
    got = _one(_setup(admin, allow_package_install=True))
    assert node.sent('apt-get install -y multipath-tools')
    assert got['success'] is False and got['code'] == 'pve_state_unknown'
    assert 'Only multipath-tools was installed, nothing written' in got['error']
    assert not node.sent('mktemp') and not node.sent('systemctl enable')


def test_the_hostname_warning_of_sudo_is_not_a_refusal():
    warn = 'sudo: unable to resolve host pve1: Name or service not known\n'
    e = dc._mp_failure('pve1', 74, warn + 'could not back up /etc/multipath.conf\n', 'writing /etc/multipath.conf')
    assert e.code == 'command_failed' and 'could not back up' in str(e)
    # with the refusal behind it, it still is one
    e = dc._mp_failure('pve1', 1, warn + 'sudo: a password is required\n', 'the multipath probe')
    assert e.code == 'sudo_refused'


# --- one Easy Setup per cluster at a time -------------------------------------------------------

class _HeldAtTheWrite(FakeNode):
    """Holds the write of multipath.conf until the test lets it go."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.at_write, self.go = threading.Event(), threading.Event()

    def _answer(self, cmd):
        if 'mktemp' in cmd:
            self.at_write.set()
            self.go.wait(10)
        return super()._answer(cmd)


def _claimed():
    return dc._MP_SETUPS.holder(('cluster', CID))


def test_a_second_setup_on_the_same_cluster_is_refused_while_the_first_runs(api, admin):
    node = _HeldAtTheWrite()
    m = cluster(api, {'pve1': node})
    first = {}
    t = threading.Thread(target=lambda: first.update(r=admin.post(URL, json={})), daemon=True)
    t.start()
    try:
        assert node.at_write.wait(10), 'the first setup never reached its write'
        sent, logins = len(node.cmds), m._ssh_connect.call_count
        r = admin.post(URL, json={})
        assert r.status_code == 409
        assert 'Easy Setup runs on this cluster already' in r.get_json()['error']
        # the refused one logged in nowhere and sent nothing
        assert (len(node.cmds), m._ssh_connect.call_count) == (sent, logins)
    finally:
        node.go.set()
        t.join(30)
    assert first['r'].status_code == 200 and first['r'].get_json()['success'] is True
    assert _claimed() is None
    # with the first one done the next one runs
    assert _setup(admin)['success'] is True


def test_the_claim_goes_when_the_setup_raises(api, admin, monkeypatch):
    cluster(api, {'pve1': FakeNode()})

    def broken(*a, **k):
        raise RuntimeError('broken')
    monkeypatch.setattr(dc, '_mp_setup_node', broken)
    r = admin.post(URL, json={})
    assert r.status_code == 500 and _claimed() is None


def test_the_claim_goes_when_a_deadline_cuts_the_setup_off(api, admin, monkeypatch):
    cluster(api, {'pve1': FakeNode()})
    real = dc._mp_setup_node

    def cut_off(*a, **k):
        raise Timeout()
    monkeypatch.setattr(dc, '_mp_setup_node', cut_off)
    with pytest.raises(Timeout):
        admin.post(URL, json={})
    assert _claimed() is None
    monkeypatch.setattr(dc, '_mp_setup_node', real)
    assert _setup(admin)['success'] is True


def test_a_setup_on_another_cluster_is_not_held_up(api, admin):
    cluster(api, {'pve1': FakeNode()})
    other = dc.nodejobs.Job(dc._MP_SETUPS, 'setup', 'someone', None)
    dc._MP_SETUPS.register(other, [('cluster', 'cluster_2')], dc._mp_setup_busy)
    assert _setup(admin)['success'] is True


@pytest.mark.parametrize('raw', ['{"nodes": ["pve1"', 'skipExistingConfig=true', '\x00'])
def test_a_body_that_is_no_json_is_refused_and_nothing_runs(api, admin, raw):
    """MK Dec 2026 - read as no body it chose every online node and wrote over existing
    configs, skipExistingConfig and all; no body at all is still the setup with its defaults."""
    node = FakeNode(conf=True)
    m = cluster(api, {'pve1': node})
    r = admin.post(URL, data=raw, headers={'Content-Type': 'application/json'})
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    assert not m._ssh_connect.called and node.cmds == []
