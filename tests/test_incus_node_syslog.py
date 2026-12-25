"""The system log of an Incus member (core/incus_ssh.py get_node_syslog) through its route,
GET /api/clusters/<cid>/nodes/<node>/syslog, on the lab's SSH side: the journal of that
member, newest line first, as many lines as asked and no more; start and limit go into the
command as integers only.

A name that is no member is a 404 and dials nothing. A journal that was not read (sshd off,
a changed host key, a sudo that wants a password) is an error, not an empty log; an empty
journal is an empty list.

MK Dec 2026 - Incus support, phase 3a (#542)
"""
import datetime

import pytest

from _incus_ssh_lab import CID, ran, ssh_lab
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin


@pytest.fixture
def env(api, seed, db, tmp_path, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS',
                        incus_routes.INCUS_ENDPOINTS | {'nodes.get_node_syslog_api'})
    with ssh_lab(db, tmp_path, monkeypatch) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        save_config()
        yield _admin(api, seed), fake, ssh, mgr


def _log(ssh, member, *messages):
    m = ssh.members[member]
    for i, msg in enumerate(messages):
        m.journal.append({'ts': datetime.datetime(2026, 12, 24, 10, 0, i, tzinfo=datetime.timezone.utc),
                          'ident': 'pegaprox-test', 'pid': 4242, 'prio': 6, 'msg': msg, 'boot': m.boot_id})


def _syslog(client, node, query=''):
    return client.get(f'/api/clusters/{CID}/nodes/{node}/syslog{query}')


def test_the_journal_of_the_member_newest_line_first(env):
    admin, fake, ssh, mgr = env
    _log(ssh, 'incus-2', 'first', 'second', 'third')
    r = _syslog(admin, 'incus-2', '?limit=3')
    assert r.status_code == 200, r.data
    lines = r.get_json()
    assert [ln.rsplit(': ', 1)[-1] for ln in lines] == ['third', 'second', 'first'], lines
    assert all(ln.startswith('2026-12-24T10:00:0') and ' incus-2 pegaprox-test[4242]: ' in ln for ln in lines)
    (run,) = ran(ssh, 'incus-2', 'journalctl')
    assert run.sudo and run.sudo_n and run.command.endswith('journalctl --no-pager -q -o short-iso -n 3')
    assert ssh.runs_on('incus-1') == [] and ssh.runs_on('incus-3') == []


def test_start_and_limit_are_integers_and_bounded(env):
    admin, fake, ssh, mgr = env
    _log(ssh, 'incus-1', 'a', 'b', 'c', 'd', 'e')
    # the manager takes integers alone, whatever a caller hands it
    got = mgr.get_node_syslog('incus-1', '0; systemctl reboot', '2 && reboot')
    assert isinstance(got, list) and not ran(ssh, 'incus-1', 'systemctl'), [r.command for r in ssh.runs]
    r = _syslog(admin, 'incus-1', '?start=1&limit=2')
    assert r.status_code == 200 and [ln.rsplit(': ', 1)[-1] for ln in r.get_json()] == ['d', 'c'], r.data
    assert ran(ssh, 'incus-1', 'journalctl')[-1].command.endswith(' -n 3')
    # the route caps the limit at 5000; what is no integer is not passed on
    assert _syslog(admin, 'incus-1', '?limit=999999').status_code == 200
    assert ran(ssh, 'incus-1', 'journalctl')[-1].command.endswith(' -n 5000')
    assert _syslog(admin, 'incus-1', '?start=1;reboot&limit=2').status_code == 200
    assert ran(ssh, 'incus-1', 'journalctl')[-1].command.endswith(' -n 2')
    assert all(r.command.split('journalctl', 1)[1].replace(' --no-pager -q -o short-iso -n ', '').isdigit()
               for r in ran(ssh, 'incus-1', 'journalctl'))


def test_a_name_that_is_no_member_is_a_404_and_dials_nothing(env):
    admin, fake, ssh, mgr = env
    r = _syslog(admin, 'incus-9')
    assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER', r.data
    got = mgr.get_node_syslog('incus-9')
    assert got.unavailable and got.status == 404
    assert ssh.dials() == []


@pytest.mark.parametrize('break_it,status', [
    (lambda ssh: ssh.sshd_off('incus-3'), 502),
    (lambda ssh: ssh.members['incus-3'].__setattr__('sudo', 'password'), 409),
])
def test_a_journal_that_was_not_read_is_an_error_not_an_empty_log(env, break_it, status):
    admin, fake, ssh, mgr = env
    break_it(ssh)
    r = _syslog(admin, 'incus-3')
    assert r.status_code == status, r.data
    body = r.get_json()
    assert isinstance(body, dict) and 'system log of node incus-3' in body['error'], body


def test_a_changed_host_key_is_an_error_and_no_credential_goes_out(env):
    admin, fake, ssh, mgr = env
    assert _syslog(admin, 'incus-3').status_code == 200
    ssh.rotate_host_key('incus-3')
    r = _syslog(admin, 'incus-3')
    assert r.status_code == 502 and 'host key' in r.get_json()['error'], r.data
    assert ssh.dials('incus-3')[-1]['auth'] == []


def test_an_empty_journal_is_an_empty_list(env):
    admin, fake, ssh, mgr = env
    ssh.members['incus-2'].journal.clear()
    r = _syslog(admin, 'incus-2')
    assert r.status_code == 200 and r.get_json() == [], r.data
