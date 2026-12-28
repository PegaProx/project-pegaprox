"""The hardening check of an Incus member (core/incus_hardening.py) through
GET /api/clusters/<cid>/nodes/<node>/hardening, phase 4b (#542, D21).

  * the control set incus-debian-cis, read only, one SSH command per check: a script of
    constants with a marker per control, as root (sudo -n for the lab's debian login) under
    a timeout of the member's own
  * a control is OK or FAIL only from what the member printed; one that printed nothing,
    or whose section never came back, is None (not checked), never FAIL
  * no SSH, a sudo that wants a password, a script that did not run: an error with the code
    of that attempt, never a list of failed controls
  * node.maintenance and an unconfined caller first, a name that is no member reaches
    nothing; apply and rollback stay refused
  * compensations and the compliance mapping know the ids; a Proxmox VE node answers as
    before

On the lab's SSH side (tests/_incus_ssh_fake.py), paramiko on the wire. MK Dec 2026
"""
import re
import subprocess

import pytest

from _incus_ssh_lab import CID, ssh_lab
from pegaprox.core import compliance_compensations, compliance_mapping, incus_hardening, incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin

IDS = ['ssh_root_login', 'ssh_password_auth', 'core_dumps', 'fs_modules', 'sysctl_hardening', 'apparmor',
       'auditd_service', 'unattended_upgrades', 'time_sync', 'incus_dir_perms', 'incus_admin_group',
       'incus_api_listen', 'firewall_active']


@pytest.fixture
def env(api, seed, db, tmp_path, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'reports.check_hardening'})
    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        save_config()
        yield _admin(api, seed), fake, ssh, mgr


def _check(client, node, query=''):
    return client.get(f'/api/clusters/{CID}/nodes/{node}/hardening{query}')


def _scripts(ssh, member):
    return [r for r in ssh.runs_on(member) if r.sections]


def test_each_control_says_what_the_member_printed(env):
    admin, fake, ssh, mgr = env
    ssh.set_cis('incus-2', ssh_root_login='OK', core_dumps='FAIL', firewall_active=None, time_sync='FAIL')
    r = _check(admin, 'incus-2')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    c = body['controls']
    assert sorted(c) == sorted(IDS)
    assert c['ssh_root_login'] is True and c['core_dumps'] is False and c['time_sync'] is False
    assert c['firewall_active'] is None
    assert body['profile'] == 'incus-debian-cis' and body['node'] == 'incus-2'
    s = body['summary']
    assert s['total'] == 13 and s['not_checked'] == 1 and s['passed'] + s['failed'] == s['checked'] == 12
    # one command, as root, under the member's own timeout, the markers of every control
    (run,) = _scripts(ssh, 'incus-2')
    assert run.sudo and run.sudo_n and run.command.startswith('sudo -n timeout -k 5 50 sh -c ')
    assert run.sections == IDS + ['END']
    assert ssh.runs_on('incus-1') == [] and ssh.runs_on('incus-3') == []


def test_the_command_is_the_same_whatever_the_request_says(env):
    admin, fake, ssh, mgr = env
    assert _check(admin, 'incus-1', '?profile=cis-l2').status_code == 200
    assert _check(admin, 'incus-3', '?profile=incus-debian-cis&x=;reboot').status_code == 200
    (one,), (three,) = _scripts(ssh, 'incus-1'), _scripts(ssh, 'incus-3')
    assert one.command == three.command
    for word in ('incus-1', 'incus-3', 'reboot', 'cis-l2'):
        assert word not in one.command
    # what the answer names is the set that ran
    assert _check(admin, 'incus-1', '?profile=cis-l2').get_json()['profile'] == 'incus-debian-cis'


def test_no_ssh_is_an_error_and_never_a_failed_control(env):
    admin, fake, ssh, mgr = env
    ssh.sshd_off('incus-3')
    r = _check(admin, 'incus-3')
    body = r.get_json()
    assert r.status_code == 502 and body['code'] == 'INCUS_NO_SSH', body
    assert 'controls' not in body and 'could not run' in body['error']
    got = mgr.check_node_hardening('incus-3')
    assert got['success'] is False and not set(got) & set(IDS)


def test_a_sudo_that_wants_a_password_is_a_409_and_nothing_failed(env):
    admin, fake, ssh, mgr = env
    ssh.members['incus-2'].sudo = 'password'
    r = _check(admin, 'incus-2')
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_SSH_SUDO' and 'controls' not in body, body
    assert 'sudo -n on incus-2' in body['error']


def test_a_root_login_needs_no_sudo(env, monkeypatch):
    from _incus_ssh_lab import KEY
    admin, fake, ssh, mgr = env
    ssh.authorize(KEY.public, 'root')
    monkeypatch.setattr(mgr.config, 'ssh_user', 'root')
    r = _check(admin, 'incus-1')
    assert r.status_code == 200, r.get_json()
    (run,) = _scripts(ssh, 'incus-1')
    assert not run.sudo and run.command.startswith('timeout -k 5 50 sh -c ')
    # as root the checks that read sshd and nftables answer
    assert r.get_json()['controls']['ssh_root_login'] is False


def test_a_check_cut_short_keeps_what_came_and_the_rest_is_not_checked(env, monkeypatch):
    admin, fake, ssh, mgr = env
    monkeypatch.setattr(incus_hardening, 'HARDENING_TIMEOUT', 4)
    monkeypatch.setattr(incus_hardening, 'SCRIPT_GRACE', 2)
    ssh.members['incus-2'].script_takes = 4.0
    got = mgr.check_node_hardening('incus-2', verbose=True)
    done = [cid for cid, row in got.items() if row['status'] is not None]
    assert 0 < len(done) < len(IDS) and done == IDS[:len(done)], got
    late = got[IDS[-1]]
    assert late['status'] is None and 'did not end within 2s' in late['not_checked']


def test_verbose_gives_the_evidence_the_command_and_the_title(env):
    admin, fake, ssh, mgr = env
    ssh.set_cis_evidence('incus-1', ssh_password_auth='passwordauthentication no\nkbdinteractiveauthentication no')
    ssh.set_cis('incus-1', incus_admin_group=None)
    r = _check(admin, 'incus-1', '?verbose=1')
    assert r.status_code == 200
    c = r.get_json()['controls']
    row = c['ssh_password_auth']
    assert row['status'] is True and row['evidence'].startswith('passwordauthentication no')
    assert row['command'] == incus_hardening._CIS_CHECKS['ssh_password_auth']['check']
    assert row['title'] == 'SSH takes no password logins' and 'not_checked' not in row
    assert c['incus_admin_group']['status'] is None
    assert 'neither OK nor FAIL' in c['incus_admin_group']['not_checked']
    (run,) = _scripts(ssh, 'incus-1')
    assert 'ssh_password_auth:EVIDENCE' in run.sections


def test_a_member_name_that_is_none_reaches_nothing_and_rights_come_first(env, api, seed):
    admin, fake, ssh, mgr = env
    r = _check(admin, 'incus-9')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER'
    assert _check(api.anon(), 'incus-1').status_code == 401
    viewer = api.as_user(seed.user('vic', role='viewer'))
    assert _check(viewer, 'incus-1').status_code == 403
    from pegaprox.utils import rbac
    tina = seed.user('tina', role='user', permissions=['node.maintenance'])
    seed.pool(CID, 'tenant-a', 'tina', ['vm.view'])
    rbac.invalidate_pool_cache(CID)
    r = _check(api.as_user(tina), 'incus-2')
    assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']
    assert _check(admin, 'incus-1', '?profile=nope').status_code == 400
    assert _check(admin, 'incus-1', '?profile=custom:0123456789abcdef').status_code == 400
    assert ssh.dials() == []


def test_apply_and_rollback_stay_refused(env, api):
    admin, fake, ssh, mgr = env
    for path in ('', '/rollback'):
        r = admin.post(f'/api/clusters/{CID}/nodes/incus-1/hardening{path}', json={'controls': ['core_dumps']})
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.get_json()
    # and behind the gate the route refuses it too
    from pegaprox.api import reports
    with api.app.app_context():
        resp, status = reports._hardening_pve_only(mgr, 'applied')
    assert status == 400 and resp.get_json()['code'] == 'PVE_ONLY'
    assert not hasattr(mgr, 'apply_node_hardening') and not hasattr(mgr, 'rollback_node_hardening')
    assert ssh.dials() == []


def test_the_compliance_views_know_the_ids():
    ids = compliance_compensations.known_controls('incus')
    assert ids == IDS == list(incus_hardening.IncusHardeningMixin._CIS_CHECKS)
    for cid in ids:
        assert compliance_mapping.SEVERITY.get(cid) in ('high', 'medium', 'low'), cid
        rem = compliance_mapping.REMEDIATION.get(cid)
        assert rem and rem['summary'] and rem['how_to_fix'], cid
        assert any(cid in table for table in compliance_mapping.FRAMEWORK_MAPPING.values()), cid
    # the other kinds as before
    assert compliance_compensations.known_controls('esxi') == []
    assert 'ssh_perms' in compliance_compensations.known_controls('xcpng')
    assert 'fs_modules' in compliance_compensations.known_controls('proxmox')


def test_every_check_is_one_posix_shell_test_that_prints_only_ok_or_fail():
    for cid, spec in incus_hardening._CIS_CHECKS.items():
        assert {'title', 'check', 'evidence'} <= set(spec) <= {'title', 'check', 'evidence', 'undecided'}, cid
        assert 'apply' not in spec, cid
        for text in (spec['check'], spec['evidence']):
            run = subprocess.run(['sh', '-n', '-c', text], capture_output=True, text=True, timeout=10)
            assert run.returncode == 0, (cid, run.stderr)
        # what it prints is a verdict and nothing else
        assert {w.rstrip(';') for w in re.findall(r'\becho (\S+)', spec['check'])} == {'OK', 'FAIL'}, cid
    script = '\n'.join(f"{{ {s['check']}; }}" for s in incus_hardening._CIS_CHECKS.values())
    assert subprocess.run(['sh', '-n', '-c', script], capture_output=True, timeout=10).returncode == 0
    assert subprocess.run(['sh', '-n', '-c', incus_hardening._SCAN_SCRIPT], capture_output=True,
                          timeout=10).returncode == 0


def _sh(check, tmp_path, tools, files=None):
    """What a check prints on a POSIX shell where `tools` ({name: its output}) stand in for the
    member's commands and /etc/ssh is tmp_path's (files: {path below it: text})."""
    import shlex
    etc = tmp_path / 'ssh'
    (etc / 'sshd_config.d').mkdir(parents=True, exist_ok=True)
    for name, text in (files or {'sshd_config': 'PermitRootLogin no\n'}).items():
        (etc / name).write_text(text)
    stubs = ''.join(f"{name}() {{ printf '%s' {shlex.quote(out)}; }}; " for name, out in tools.items())
    text = stubs + check.replace('/etc/ssh', str(etc))
    run = subprocess.run(['sh', '-c', text], capture_output=True, text=True, timeout=10)
    return run.stdout.strip()


@pytest.mark.parametrize('cid', ['ssh_root_login', 'ssh_password_auth'])
def test_an_ssh_control_with_a_match_block_is_not_decided_from_the_global_settings(cid, tmp_path):
    """sshd -T without -C shows no Match block: a global "no" with a Match that may allow it
    is no OK (not checked, with why); a global "yes" is a FAIL whatever follows."""
    spec = incus_hardening._CIS_CHECKS[cid]
    safe = {'sshd': 'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'}
    unsafe = {'sshd': 'permitrootlogin yes\npasswordauthentication yes\n'}
    plain = {'sshd_config': 'PermitRootLogin no\nPasswordAuthentication no\n'}
    match = {'sshd_config': 'PermitRootLogin no\n', 'sshd_config.d/50-root.conf':
             'Match User root\n    PermitRootLogin yes\n    PasswordAuthentication yes\n'}
    assert _sh(spec['check'], tmp_path / 'a', safe, plain) == 'OK'
    assert _sh(spec['check'], tmp_path / 'b', safe, match) == ''
    assert _sh(spec['check'], tmp_path / 'c', unsafe, match) == 'FAIL'
    assert 'Match' in spec['undecided'] and 'not checked' in spec['undecided']
    assert 'Match User root' in _sh(spec['evidence'], tmp_path / 'd', safe, match)


def test_an_account_whose_primary_group_is_incus_admin_is_in_it(tmp_path):
    spec = incus_hardening._CIS_CHECKS['incus_admin_group']
    group = 'incus-admin:x:996:\n'
    plain = 'root:x:0:0:root:/root:/bin/bash\ndebian:x:1000:1000::/home/debian:/bin/bash\n'
    primary = plain + 'ops:x:1001:996::/home/ops:/bin/sh\n'

    def getent(passwd, rc=0):
        return ("getent() { case \"$1\" in group) printf '%s' " + repr(group).replace('\\n', '\n')
                + ";; passwd) printf '%s' " + repr(passwd).replace('\\n', '\n')
                + f"; return {rc};; esac; }}; ")

    def run(stub, text):
        return subprocess.run(['sh', '-c', stub + text], capture_output=True, text=True, timeout=10).stdout.strip()
    assert run(getent(plain), spec['check']) == 'OK'
    assert run(getent(primary), spec['check']) == 'FAIL'
    assert 'primary group of ops' in run(getent(primary), spec['evidence'])
    # passwd that cannot be read decides nothing
    assert run(getent('', rc=2), spec['check']) == ''


def test_an_undecided_ssh_control_says_why_it_was_not_checked(env):
    admin, fake, ssh, mgr = env
    ssh.set_cis('incus-1', ssh_root_login=None)
    ssh.set_cis_evidence('incus-1', ssh_root_login='permitrootlogin no\n/etc/ssh/sshd_config.d/50.conf:Match User root')
    row = _check(admin, 'incus-1', '?verbose=1').get_json()['controls']['ssh_root_login']
    assert row['status'] is None and 'Match blocks' in row['not_checked'], row


def test_the_evidence_of_the_file_system_modules_names_the_modules_it_checks():
    spec = incus_hardening._CIS_CHECKS['fs_modules']
    names = incus_hardening._FS_MODULES.split()
    assert all(n in spec['evidence'] for n in names)
    assert '(' + '|'.join(names) + ')' in spec['evidence']


def test_a_proxmox_node_answers_as_before(api, seed, monkeypatch):
    fake = api.make_fake_manager('pvecl', check_node_hardening={'fs_modules': True, 'core_dumps': None})
    fake.is_connected = True
    fake._effective_profile = lambda p: 'cis-l1' if (p or 'cis-l1') == 'cis-l2' else (p or 'cis-l1')
    api.set_manager('pvecl', fake)
    admin = _admin(api, seed)
    r = admin.get('/api/clusters/pvecl/nodes/pve1/hardening?profile=cis-l2')
    assert r.status_code == 200, r.get_json()
    assert r.get_json() == {'node': 'pve1', 'controls': {'fs_modules': True, 'core_dumps': None}, 'verbose': False,
                            'profile': 'cis-l1', 'requested_profile': 'cis-l2',
                            'summary': {'total': 2, 'passed': 1, 'failed': 0, 'not_checked': 1, 'checked': 1}}
    fake.check_node_hardening.assert_called_once_with('pve1', verbose=False, profile='cis-l2')
    # the Incus set is no profile of a Proxmox VE node
    r = admin.get('/api/clusters/pvecl/nodes/pve1/hardening?profile=incus-debian-cis')
    assert r.status_code == 400 and r.get_json() == {'error': 'unknown profile: incus-debian-cis'}
    fake.get_node_status.assert_not_called()


@pytest.mark.parametrize('cid', ['ssh_root_login', 'ssh_password_auth'])
def test_an_include_of_a_file_outside_sshd_config_d_decides_no_ssh_control(cid, tmp_path):
    """Only sshd_config and sshd_config.d/*.conf are searched for a Match block: with an Include
    of anything else the control is not checked, the default Include decides as before."""
    spec = incus_hardening._CIS_CHECKS[cid]
    safe = {'sshd': 'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'}
    unsafe = {'sshd': 'permitrootlogin yes\npasswordauthentication yes\n'}

    def config(at, *includes):
        etc = tmp_path / at / 'ssh'
        lines = [line.replace('ETC', str(etc)) for line in includes]
        return {'sshd_config': '\n'.join(lines + ['PermitRootLogin no', 'PasswordAuthentication no', ''])}
    assert _sh(spec['check'], tmp_path / 'a', safe, config('a', 'Include ETC/sshd_config.d/*.conf')) == 'OK'
    assert _sh(spec['check'], tmp_path / 'b', safe, config('b', 'include sshd_config.d/*.conf')) == 'OK'
    assert _sh(spec['check'], tmp_path / 'c', safe, config('c', 'Include ETC/sshd_config.d/*.conf',
                                                         'Include /srv/ssh/*.conf')) == ''
    assert _sh(spec['check'], tmp_path / 'd', safe, {'sshd_config': 'PermitRootLogin no\n',
                                                    'sshd_config.d/10.conf': 'Include=/srv/more.conf\n'}) == ''
    assert _sh(spec['check'], tmp_path / 'e', unsafe, config('e', 'Include /srv/ssh/*.conf')) == 'FAIL'
    assert 'includes a file outside' in spec['undecided']
    assert 'Include /srv/ssh/*.conf' in _sh(spec['evidence'], tmp_path / 'f', safe, config('f', 'Include /srv/ssh/*.conf'))


def test_an_evidence_cut_at_its_bound_leaves_the_next_control_its_verdict(monkeypatch):
    """The evidence is cut at EVIDENCE_MAX bytes, mid-line: the next control's marker starts a
    line of its own and that control keeps its OK. The script runs in a local shell."""
    class Member(incus_hardening.IncusHardeningMixin):
        _CIS_CHECKS = {
            'long': {'title': 'long', 'check': 'echo OK',
                     'evidence': f'yes 0123456789 | tr -d "\\n" | head -c {incus_hardening.EVIDENCE_MAX * 2}'},
            'next': {'title': 'next', 'check': 'echo OK', 'evidence': 'echo short'},
        }

        def _ssh_sudo(self):
            return ''

        def _hd_ssh(self, node, cmd, timeout, what):
            run = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True, timeout=20)
            return run.returncode, run.stdout, run.stderr, None
    got = Member().check_node_hardening('incus-1', verbose=True)
    assert got['long']['status'] is True and len(got['long']['evidence']) == incus_hardening.EVIDENCE_MAX
    assert got['next']['status'] is True and got['next']['evidence'] == 'short', got['next']
