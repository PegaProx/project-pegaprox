"""DNS, hosts and time of an Incus member over SSH (core/incus_member_system.py) through its
routes, GET/PUT .../nodes/<node>/dns, GET/POST .../hosts, GET/PUT .../time, against the SSH
fake with the system files of a member (tests/_incus_ssh_fake_system.py): every script runs
in dash in a root of that member's own.

A read tells unread from empty and answers a digest of what it read; a write goes with that
digest, which the member compares in the command that replaces the file. A resolved stub
link and a file another manager owns are never written; a link is never written; the text
goes on stdin. A lost answer is read back: done, not done, or unknown, and nothing is sent
again. Failure texts name neither the login nor the address. Who may: node.view for the
reads, node.network for the writes, never a confined caller (the time read too), each asked
before anything is read.

MK Dec 2026 - Incus support, phase 4c (#542)
"""
import base64
import hashlib
import os
import re
import time
from types import SimpleNamespace

import pytest

from _incus_ssh_fake_system import RESOLV_PLAIN, system_lab, writes
from pegaprox.core import ha, incus_member_system as ms, incus_routes, incus_ssh
from pegaprox.core import incus_storage as st
from pegaprox.core.config import save_config
from pegaprox.core.federation import LeaseRefused
from pegaprox.core.incus_policy import ADMIN, CONFINED, USER, Caller
from test_ha_api import _admin

CID = 'inc0sys4c'
SIX = {'nodes.get_node_dns_api', 'nodes.update_node_dns_api', 'nodes.get_node_hosts_api',
       'nodes.update_node_hosts_api', 'nodes.get_node_time_api', 'nodes.update_node_time_api'}
ROOT = Caller(ADMIN, 'root', CID)
MARK = 'MARK-hosts-content-4c'


@pytest.fixture
def lab(db, tmp_path, monkeypatch):
    with system_lab(db, tmp_path, monkeypatch, cid=CID) as got:
        yield got


@pytest.fixture
def env(api, seed, lab, monkeypatch):
    fake, ssh, mgr = lab
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | SIX)
    api.set_manager(CID, mgr)
    save_config()
    return SimpleNamespace(api=api, seed=seed, fake=fake, ssh=ssh, mgr=mgr, admin=_admin(api, seed))


def _url(node, what):
    return f'/api/clusters/{CID}/nodes/{node}/{what}'


def _sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def _audit(seed, action):
    return [r for r in seed.db.get_audit_log(limit=200) if r.get('action') == action]


def _writes_sent(ssh, member=None):
    return len(writes(ssh, member))


# -- reads: one read tells unread from empty, and names its digest ----------------------------

def test_dns_of_a_plain_file_with_its_digest_and_no_manager(env):
    r = env.admin.get(_url('incus-1', 'dns'))
    assert r.status_code == 200, r.data
    got = r.get_json()
    assert got['search'] == 'lab.example' and got['dns1'] == '192.168.1.1' and 'dns2' not in got
    assert got['digest'] == _sha(RESOLV_PLAIN) and got['manager'] is None and got['writable'] is True
    assert got['exists'] is True and got['link'] is None
    (run,) = env.ssh.runs_on('incus-1')
    # read as the login, a script of constants under the member's own timeout
    assert not run.sudo and run.command.startswith('timeout -k ') and _writes_sent(env.ssh) == 0


@pytest.mark.parametrize('seed_it,manager', [
    (lambda s: s.set_resolv('incus-2', mode='resolved'), 'systemd-resolved'),
    (lambda s: s.set_resolv('incus-2', mode='nm'), 'NetworkManager'),
    (lambda s: s.nm_active('incus-2'), 'NetworkManager'),
    (lambda s: s.netplan('incus-2'), 'netplan'),
    (lambda s: s.resolvconf('incus-2'), 'resolvconf'),
    (lambda s: s.set_cloud_cfg('incus-2', 'cloud.cfg', 'manage_resolv_conf: true\n'), 'cloud-init'),
    (lambda s: s.set_resolv('incus-2', mode='dir'), 'not-a-file'),
    (lambda s: s.set_cloud_cfg('incus-2', '90-x.cfg', 'x: 1\n', readable=False), 'unknown'),
    (lambda s: s.systemctl_broken('incus-2'), 'unknown'),
    (lambda s: s.netplan('incus-2', readable=False), 'unknown'),
])
def test_who_owns_resolv_conf_is_named_and_makes_it_not_writable(env, seed_it, manager):
    seed_it(env.ssh)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert not getattr(got, 'unavailable', False), got.text
    assert got['manager'] == manager and got['writable'] is False and got['manager_text'], got


def test_the_last_cloud_init_file_wins_and_a_false_one_owns_nothing(env):
    env.ssh.set_cloud_cfg('incus-1', 'cloud.cfg', 'manage_resolv_conf: true\n')
    env.ssh.set_cloud_cfg('incus-1', '99-pegaprox.cfg', "manage_resolv_conf: 'false'  # set by hand\n")
    assert env.mgr.get_node_dns('incus-1', caller=ROOT)['manager'] is None


def test_a_resolved_stub_reads_as_the_stub_and_names_its_link(env):
    env.ssh.set_resolv('incus-3', mode='resolved')
    got = env.mgr.get_node_dns('incus-3', caller=ROOT)
    assert got['link'] == '../run/systemd/resolve/stub-resolv.conf' and got['dns1'] == '127.0.0.53'
    assert 'systemd-resolved' in got['manager_text'] and 'stub-resolv.conf' in got['manager_text']


def test_no_resolv_conf_reads_as_none_not_as_unread(env):
    env.ssh.set_resolv('incus-1', mode='absent')
    got = env.mgr.get_node_dns('incus-1', caller=ROOT)
    assert got['exists'] is False and got['search'] == '' and 'dns1' not in got
    assert got['digest'] == ms.EMPTY_DIGEST and got['manager'] is None


@pytest.mark.parametrize('cloud_init,want,source', [
    (None, False, None),
    ('header', True, 'header'),
    ('cfg', True, '/etc/cloud/cloud.cfg'),
])
def test_hosts_with_its_digest_and_whether_cloud_init_puts_it_back(env, cloud_init, want, source):
    env.ssh.set_hosts('incus-2', f'127.0.0.1 localhost\n10.0.0.2 {MARK}\n', cloud_init=cloud_init)
    r = env.admin.get(_url('incus-2', 'hosts'))
    assert r.status_code == 200, r.data
    got = r.get_json()
    on_disk = env.ssh.file('incus-2', '/etc/hosts')
    assert got['data'] == on_disk.decode() and got['digest'] == _sha(on_disk) and got['size'] == len(on_disk)
    assert got['cloud_init'] is want and got['cloud_init_source'] == source and got['writable'] is True


def test_cloud_init_without_its_module_or_unread_is_not_a_yes(env):
    env.ssh.set_cloud_cfg('incus-1', 'cloud.cfg', 'manage_etc_hosts: true\ncloud_init_modules:\n - set_hostname\n')
    assert env.mgr.get_node_hosts('incus-1', caller=ROOT)['cloud_init'] is False
    env.ssh.set_cloud_cfg('incus-1', '50-x.cfg', 'a: b\n', readable=False)
    assert env.mgr.get_node_hosts('incus-1', caller=ROOT)['cloud_init'] is None


@pytest.mark.parametrize('cfg,manager,hosts', [
    ('datasource_list: [NoCloud]\n', None, False),
    ('manage_resolv_conf: true\n', 'cloud-init', False),
    ('manage_etc_hosts: true\ncloud_init_modules:\n - update_etc_hosts\n', None, True),
])
def test_a_cloud_init_config_only_root_reads_is_read_as_root(env, cfg, manager, hosts):
    """An installer leaves some configs of cloud-init 0600: the login does not read them, root does
    (sudo -n, the lines of the keys of resolv.conf and hosts only). What root read decides, so a
    plain resolv.conf such a config does not claim stays writable for a login that is not root."""
    env.ssh.set_cloud_cfg('incus-2', '99-installer.cfg', cfg, root_only=True)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert got['manager'] == manager and got['writable'] is (manager is None), got
    if manager:
        assert '99-installer.cfg' in got['manager_text'], got
    runs = env.ssh.runs_on('incus-2')
    assert [r.sudo for r in runs] == [False, True], [r.command[:60] for r in runs]
    # the root read is the keys of cloud-init, no file of the member's resolving
    assert '/etc/resolv.conf' not in runs[1].command and '/etc/hosts' not in runs[1].command
    assert env.mgr.get_node_hosts('incus-2', caller=ROOT)['cloud_init'] is hosts
    if manager is None:
        r = env.admin.put(_url('incus-2', 'dns'), json={'dns1': '9.9.9.9', 'digest': got['digest']})
        assert r.status_code == 200, r.data
        assert env.ssh.file('incus-2', '/etc/resolv.conf').startswith(b'nameserver 9.9.9.9\n')


def test_a_cloud_init_config_root_does_not_read_either_stays_unread(env):
    env.ssh.set_cloud_cfg('incus-2', '99-installer.cfg', 'manage_resolv_conf: false\n', root_only=True)
    env.ssh.members['incus-2'].sudo = 'password'
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert got['manager'] == 'unknown' and got['writable'] is False and 'cloud-init' in got['manager_text'], got
    assert env.mgr.get_node_hosts('incus-2', caller=ROOT)['cloud_init'] is None


def test_hosts_over_64_kib_are_refused_not_cut(env):
    env.ssh.set_hosts('incus-1', '127.0.0.1 localhost\n' + '# x\n' * 17000)
    r = env.admin.get(_url('incus-1', 'hosts'))
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_FILE_TOO_LARGE', r.data


def test_time_in_the_shape_of_proxmox_ve_with_ntp(env):
    env.ssh.set_time('incus-3', tz='Europe/Vienna', ntp=True, synced=False, can_ntp=True)
    before = int(time.time())
    r = env.admin.get(_url('incus-3', 'time'))
    assert r.status_code == 200, r.data
    got = r.get_json()
    assert got['timezone'] == 'Europe/Vienna' and got['digest'] == _sha('Europe/Vienna')
    assert before - 2 <= got['time'] <= int(time.time()) + 2
    # Vienna is UTC+1 in winter, UTC+2 in summer: the member's wall clock, as Proxmox VE gives it
    assert got['localtime'] - got['time'] in (3600, 7200), got
    assert (got['ntp_active'], got['ntp_synchronized'], got['can_ntp']) == (True, False, True)
    env.ssh.set_time('incus-3', tz='Etc/UTC', ntp=None, synced=None, can_ntp=None)
    got = env.mgr.get_node_time('incus-3', caller=ROOT)
    assert got['localtime'] == got['time'] and got['ntp_active'] is None and got['ntp_synchronized'] is None


@pytest.mark.parametrize('what,keys', [('dns', ('search', 'dns1')), ('hosts', ('data',)), ('time', ('timezone',))])
@pytest.mark.parametrize('break_it,status,code', [
    (lambda s: s.sshd_off('incus-2'), 502, 'INCUS_NO_SSH'),
    (lambda s: s.fail_reads('incus-2', 5), 502, 'INCUS_SYSTEM_UNREAD'),
    (lambda s: s.rotate_host_key('incus-2'), 502, 'INCUS_SSH_HOST_KEY'),
])
def test_a_read_that_failed_is_its_status_and_code_never_empty_or_utc(env, what, keys, break_it, status, code):
    if code == 'INCUS_SSH_HOST_KEY':
        assert env.admin.get(_url('incus-2', what)).status_code == 200     # pins the first key
    break_it(env.ssh)
    r = env.admin.get(_url('incus-2', what))
    body = r.get_json()
    assert r.status_code == status and body['code'] == code, (r.status_code, body)
    assert not set(keys) & set(body) and body['error']


def test_a_time_read_without_timedatectl_is_unread_not_utc(env):
    env.ssh.timedatectl_broken('incus-1')
    got = env.mgr.get_node_time('incus-1', caller=ROOT)
    assert got.unavailable and got.status == 502 and got.code == 'INCUS_SYSTEM_UNREAD' and dict(got) == {}


def test_a_name_that_is_no_member_is_a_404_and_dials_nothing(env):
    for method, what in (('get', 'dns'), ('put', 'dns'), ('get', 'hosts'), ('post', 'hosts'), ('get', 'time'),
                         ('put', 'time')):
        r = getattr(env.admin, method)(_url('incus-9', what), **({'json': {}} if method != 'get' else {}))
        assert r.status_code == 404 and r.get_json()['code'] == 'INCUS_NOT_A_MEMBER', (method, what, r.data)
    assert env.ssh.dials() == []


# -- writes: bound to what was shown, atomic, content on stdin --------------------------------

def test_hosts_are_replaced_atomically_from_stdin_0644_root_and_no_temp_file_stays(env):
    shown = env.admin.get(_url('incus-2', 'hosts')).get_json()
    inode = os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino
    text = shown['data'] + f"10.9.9.9 {MARK} it's \"quoted\" $(reboot) `id`\n"
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': text, 'digest': shown['digest']})
    assert r.status_code == 200, r.data
    got = r.get_json()
    assert env.ssh.file('incus-2', '/etc/hosts') == text.encode()
    assert got['digest'] == _sha(text) and got['read_back'] is False and got['changed'] is True
    assert env.ssh.mode('incus-2', '/etc/hosts') == 0o644 and env.ssh.temp_files('incus-2') == []
    # renamed over, not written into: a reader sees the old file or the new one, never half
    assert os.stat(env.ssh._path('incus-2', '/etc/hosts')).st_ino != inode
    assert len(env.ssh.chowns('incus-2')) == 1 and env.ssh.chowns('incus-2')[0].startswith('0:0 ')
    (sent,) = writes(env.ssh, 'incus-2')
    assert sent == f"{shown['digest']}\n{_sha(text)}\n".encode() + text.encode()
    run = env.ssh.runs_on('incus-2')[-1]
    # the text on stdin only, never in the line; root by sudo -n
    assert MARK not in run.command and 'reboot' not in run.command and run.sudo and run.sudo_n
    rows = _audit(env.seed, 'incus.node.hosts_changed')
    assert len(rows) == 1 and rows[0]['user'] == 'root'
    assert f"{shown['size']} -> {len(text)} bytes" in rows[0]['details']
    assert MARK not in rows[0]['details'] and 'localhost' not in rows[0]['details']


def test_a_stale_digest_is_refused_and_the_newer_file_stays(env):
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    env.ssh.set_hosts('incus-1', '127.0.0.1 localhost\n10.1.1.1 someone-else\n')
    got = env.mgr.update_node_hosts('incus-1', shown['data'] + '10.2.2.2 mine\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_CHANGED' and 'since it was loaded' in got['error']
    assert env.ssh.file('incus-1', '/etc/hosts') == b'127.0.0.1 localhost\n10.1.1.1 someone-else\n'
    # the read before the write saw it: nothing went out
    assert _writes_sent(env.ssh, 'incus-1') == 0
    # one that changes after that read is refused on the member, in the command that writes
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    env.ssh.before('incus-1', lambda m: env.ssh.set_hosts(m, '127.0.0.1 localhost\n10.1.1.2 just-now\n'))
    got = env.mgr.update_node_hosts('incus-1', shown['data'] + '10.2.2.2 mine\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_CHANGED', got
    assert env.ssh.file('incus-1', '/etc/hosts') == b'127.0.0.1 localhost\n10.1.1.2 just-now\n'
    assert _writes_sent(env.ssh, 'incus-1') == 1 and env.ssh.temp_files('incus-1') == []


@pytest.mark.parametrize('what,method,body', [
    ('hosts', 'post', {'data': '127.0.0.1 localhost\n'}),
    ('dns', 'put', {'dns1': '9.9.9.9'}),
    ('time', 'put', {'timezone': 'Europe/Vienna'}),
])
def test_a_write_without_digest_is_refused_before_any_ssh(env, what, method, body):
    r = getattr(env.admin, method)(_url('incus-1', what), json=body)
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_DIGEST_REQUIRED', r.data
    assert r.get_json()['field'] == 'digest'
    r = getattr(env.admin, method)(_url('incus-1', what), json=dict(body, digest='abc'))
    assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_BAD_REQUEST', r.data
    assert env.ssh.dials() == []


def test_a_linked_hosts_file_is_shown_and_never_written(env):
    env.ssh.set_hosts('incus-3', '127.0.0.1 localhost\n', link=True)
    shown = env.mgr.get_node_hosts('incus-3', caller=ROOT)
    assert shown['link'] == 'hosts.real' and shown['writable'] is False and shown['data'] == '127.0.0.1 localhost\n'
    got = env.mgr.update_node_hosts('incus-3', '10.0.0.1 x\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_FILE_LINK', got
    assert env.ssh.is_link('incus-3', '/etc/hosts') and env.ssh.file('incus-3', '/etc/hosts.real') == \
        b'127.0.0.1 localhost\n'
    assert env.ssh.temp_files('incus-3') == []


def test_a_resolved_stub_is_never_overwritten(env):
    env.ssh.set_resolv('incus-2', mode='resolved')
    shown = env.admin.get(_url('incus-2', 'dns')).get_json()
    stub = env.ssh.file('incus-2', '/run/systemd/resolve/stub-resolv.conf')
    r = env.admin.put(_url('incus-2', 'dns'), json=dict(shown, dns1='9.9.9.9'))
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_DNS_MANAGED' and 'systemd-resolved' in body['error'], body
    assert env.ssh.is_link('incus-2', '/etc/resolv.conf')
    assert env.ssh.file('incus-2', '/run/systemd/resolve/stub-resolv.conf') == stub
    assert _writes_sent(env.ssh) == 0 and _audit(env.seed, 'incus.node.dns_changed') == []


def test_the_write_command_refuses_a_link_by_itself(lab):
    """The member's own check: a write that came past the read (or never read) leaves a link."""
    fake, ssh, mgr = lab
    ssh.set_resolv('incus-1', mode='resolved')
    held = {}
    done = mgr._sys_replace('incus-1', '/etc/resolv.conf', ms.DNS_WRITE, ms.DNS_READ, ms.EMPTY_DIGEST,
                            b'nameserver 9.9.9.9\n', held)
    assert done['code'] == 'INCUS_FILE_LINK' and ssh.is_link('incus-1', '/etc/resolv.conf') and held == {}


def test_a_manager_that_starts_after_the_read_is_seen_by_the_write_command(env):
    shown = env.mgr.get_node_dns('incus-1', caller=ROOT)
    env.ssh.before('incus-1', lambda m: env.ssh.nm_active(m))
    got = env.mgr.update_node_dns('incus-1', dict(shown, dns1='9.9.9.9'), caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_DNS_MANAGED' and 'NetworkManager' in got['error']
    assert env.ssh.file('incus-1', '/etc/resolv.conf') == RESOLV_PLAIN.encode()


def test_dns_replaces_its_lines_and_keeps_the_rest(env):
    env.ssh.set_resolv('incus-1', '# my resolvers\ndomain old.example\nnameserver 192.168.1.1\nnameserver 192.168.1.2\n'
                                  'options edns0 timeout:2\n')
    shown = env.admin.get(_url('incus-1', 'dns')).get_json()
    assert shown['search'] == 'old.example' and shown['dns2'] == '192.168.1.2'
    r = env.admin.put(_url('incus-1', 'dns'), json=dict(shown, dns1='9.9.9.9', dns2='2001:db8::53', dns3='',
                                                         search='a.example b.example'))
    assert r.status_code == 200, r.data
    assert env.ssh.file('incus-1', '/etc/resolv.conf') == (
        b'# my resolvers\nsearch a.example b.example\nnameserver 9.9.9.9\nnameserver 2001:db8::53\n'
        b'options edns0 timeout:2\n')
    got = r.get_json()
    assert got['dns1'] == '9.9.9.9' and got['search'] == 'a.example b.example' and got['message'] == 'DNS updated'
    (row,) = _audit(env.seed, 'incus.node.dns_changed')
    assert 'nameservers 192.168.1.1, 192.168.1.2 -> 9.9.9.9, 2001:db8::53' in row['details']
    assert 'search old.example -> a.example b.example' in row['details']
    # the same again changes nothing and sends nothing
    again = env.admin.get(_url('incus-1', 'dns')).get_json()
    r = env.admin.put(_url('incus-1', 'dns'), json=dict(again, dns3=''))
    assert r.status_code == 200 and r.get_json()['changed'] is False and _writes_sent(env.ssh) == 1


@pytest.mark.parametrize('body,field', [
    ({'dns1': 'not-an-ip'}, 'dns1'),
    ({'dns1': '1.2.3.4; reboot'}, 'dns1'),
    ({'dns1': 'fe80::1%eth0'}, 'dns1'),
    ({'dns1': '1.1.1.1', 'dns2': 7}, 'dns2'),
    ({'dns1': ''}, 'dns1'),
    ({'dns1': '1.1.1.1', 'search': 'bad_label.example'}, 'search'),
    ({'dns1': '1.1.1.1', 'search': '-x.example'}, 'search'),
    ({'dns1': '1.1.1.1', 'search': 'a b c d e f g'}, 'search'),
    ({'dns1': '1.1.1.1', 'search': 'a$(reboot)'}, 'search'),
    ({'dns1': '1.1.1.1', 'search': ['a']}, 'search'),
])
def test_dns_fields_are_checked_before_any_ssh(env, body, field):
    got = env.mgr.update_node_dns('incus-1', dict(body, digest=ms.EMPTY_DIGEST), caller=ROOT)
    assert got['http_status'] == 400 and got['code'] == 'INCUS_BAD_REQUEST' and got['field'] == field, got
    assert env.ssh.dials() == []


@pytest.mark.parametrize('text', [
    '127.0.0.1 localhost\x00\n', '127.0.0.1 localhost\r\n', '127.0.0.1 \x1b[31mlocalhost\n', '   \n', '',
    '127.0.0.1 ' + 'a' * 4100 + '\n', '# x\n' * 17000, None, 42, '127.0.0.1 \x85x\n',
])
def test_hosts_text_is_checked_before_any_ssh(env, text):
    got = env.mgr.update_node_hosts('incus-1', text, ms.EMPTY_DIGEST, caller=ROOT)
    assert got['http_status'] == 400 and got['code'] == 'INCUS_BAD_REQUEST' and got['field'] == 'data', got
    assert env.ssh.dials() == []


def test_a_tab_and_utf8_are_fine_and_a_final_newline_is_added(env):
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    got = env.mgr.update_node_hosts('incus-1', '127.0.0.1\tlocalhost\n10.0.0.1\tmünchen-1', shown['digest'],
                                    caller=ROOT)
    assert got['success'], got
    assert env.ssh.file('incus-1', '/etc/hosts') == '127.0.0.1\tlocalhost\n10.0.0.1\tmünchen-1\n'.encode()


def test_what_arrived_torn_is_not_written(env):
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    env.ssh.torn('incus-2', 140)
    got = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.7 torn\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_FAILED'
    assert 'not what PegaProx sent' in got['error']
    assert env.ssh.file('incus-2', '/etc/hosts').decode() == shown['data'] and env.ssh.temp_files('incus-2') == []


@pytest.mark.parametrize('step', ['mv', 'mktemp'])
def test_a_member_that_cannot_write_leaves_the_file_and_no_temp_file(env, step):
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    env.ssh.breaks('incus-2', step)
    got = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.8 y\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_FAILED' and 'Read-only' in got['error'], got
    assert env.ssh.file('incus-2', '/etc/hosts').decode() == shown['data'] and env.ssh.temp_files('incus-2') == []


def test_a_sudo_that_wants_a_password_changes_nothing(env):
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    env.ssh.members['incus-1'].sudo = 'password'
    r = env.admin.post(_url('incus-1', 'hosts'), json={'data': '10.0.0.1 z\n', 'digest': shown['digest']})
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'INCUS_SSH_SUDO' and 'debian' not in body['error'], body
    assert env.ssh.file('incus-1', '/etc/hosts').decode() == shown['data']
    assert _audit(env.seed, 'incus.node.hosts_changed') == []


# -- a lost answer is read back, never sent again --------------------------------------------

def test_a_lost_answer_of_a_done_write_reads_back_as_done(env):
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    env.ssh.lose_answer('incus-2', 'done')
    text = shown['data'] + '10.0.0.3 lost-but-done\n'
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': text, 'digest': shown['digest']})
    assert r.status_code == 200 and r.get_json()['read_back'] is True, r.data
    assert env.ssh.file('incus-2', '/etc/hosts') == text.encode() and _writes_sent(env.ssh) == 1
    (row,) = _audit(env.seed, 'incus.node.hosts_changed')
    assert 'read back' in row['details'] and '? -> ' in row['details']
    # done: nothing holds the next change
    assert env.mgr.update_node_hosts('incus-2', text + '10.0.0.4 next\n', _sha(text), caller=ROOT)['success']


def test_a_lost_answer_of_a_write_that_never_ran_reads_back_as_not_done_and_holds(env, monkeypatch):
    monkeypatch.setattr(ms, 'LOST_HOLD', 30.0)
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    env.ssh.lose_answer('incus-2', 'before')
    got = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.5 never\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_LOST' and 'reads as before' in got['error']
    assert env.ssh.file('incus-2', '/etc/hosts').decode() == shown['data'] and _writes_sent(env.ssh) == 1
    # the claim stays while the lost command could still run on the member
    again = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.6 again\n', shown['digest'], caller=ROOT)
    assert again['http_status'] == 409 and again['code'] == 'INCUS_SYSTEM_BUSY' and _writes_sent(env.ssh) == 1
    assert _audit(env.seed, 'incus.node.hosts_changed') == []


@pytest.mark.parametrize('after', [
    lambda ssh: ssh.sshd_off('incus-2'),
    lambda ssh: ssh.set_hosts('incus-2', '127.0.0.1 localhost\n10.3.3.3 a-third-one\n'),
])
def test_a_lost_answer_whose_read_back_does_not_tell_is_unknown_and_nothing_more_is_done(env, after):
    shown = env.admin.get(_url('incus-2', 'hosts')).get_json()
    env.ssh.lose_answer('incus-2', 'done')
    env.ssh.then('incus-2', lambda m: after(env.ssh))
    r = env.admin.post(_url('incus-2', 'hosts'), json={'data': shown['data'] + '10.0.0.9 q\n',
                                                       'digest': shown['digest']})
    body = r.get_json()
    assert r.status_code == 504 and body['code'] == 'INCUS_WRITE_UNKNOWN' and 'not known' in body['error'], body
    assert _writes_sent(env.ssh) == 1
    assert _audit(env.seed, 'incus.node.hosts_changed') == []
    (row,) = _audit(env.seed, 'incus.node.hosts_change_unknown')
    assert 'not known' in row['details'] and MARK not in row['details']


def test_a_write_that_outlasts_the_members_own_timeout_is_ended_there_and_read_back(env, monkeypatch):
    monkeypatch.setattr(ms, 'MEMBER_LIMIT', 1)
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    env.ssh.slow('incus-1', 'mv', 4)
    got = env.mgr.update_node_hosts('incus-1', shown['data'] + '10.0.0.10 slow\n', shown['digest'], caller=ROOT)
    assert got['code'] == 'INCUS_WRITE_LOST' and 'did not end in time' in got['error'], got
    assert env.ssh.file('incus-1', '/etc/hosts').decode() == shown['data'] and env.ssh.temp_files('incus-1') == []


def test_a_lost_answer_waits_for_the_members_deadline_from_when_the_command_went_out(env, monkeypatch):
    """The connect took long and the channel broke while the command still ran on the member. Its
    own limit runs from when it started there, after the connect, so the read back waits from when
    the command was handed over and finds the write done. Counted from before the connect it read
    the old file while the write was still to land, and said it was not changed. (The write is
    the second SSH command: the file is read first.)"""
    monkeypatch.setattr(ms, 'MEMBER_LIMIT', 5)
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    real_open, real_collect = env.mgr._ssh_open, incus_ssh._collect
    calls = {'open': 0, 'collect': 0}

    def open_slowly(*a, **k):
        calls['open'] += 1
        if calls['open'] == 2:
            time.sleep(4)
        return real_open(*a, **k)

    def broke_off(*a, **k):
        calls['collect'] += 1
        if calls['collect'] == 2:
            time.sleep(0.5)
            raise EOFError('the channel went')
        return real_collect(*a, **k)
    monkeypatch.setattr(env.mgr, '_ssh_open', open_slowly)
    monkeypatch.setattr(incus_ssh, '_collect', broke_off)
    env.ssh.slow('incus-2', 'mv', 3)
    text = shown['data'] + '10.0.0.11 late\n'
    got = env.mgr.update_node_hosts('incus-2', text, shown['digest'], caller=ROOT)
    assert got.get('success') is True and got['read_back'] is True, got
    assert env.ssh.file('incus-2', '/etc/hosts') == text.encode() and _writes_sent(env.ssh) == 1


def _refuse_after_the_write(env, monkeypatch, member, exc):
    """From the moment the next write ran on member, every SSH open of the manager raises exc."""
    def refuse(*a, **k):
        raise exc
    env.ssh.then(member, lambda m: monkeypatch.setattr(env.mgr, '_ssh_open', refuse))


@pytest.mark.parametrize('part', ['hosts', 'time'])
@pytest.mark.parametrize('lease', [lambda: LeaseRefused(CID, 'ssh'), lambda: ha.NoLease('no lease (test)')],
                         ids=['federation', 'ha'])
def test_a_read_back_refused_at_the_exit_is_unknown_audited_and_keeps_the_claim(env, monkeypatch, part, lease):
    """The lease went between the lost answer and its read back: the write went out, so its outcome
    is not known (504 and its audit row, not the lease's own refusal), and the claim of the file
    stays as for any outcome not known."""
    monkeypatch.setattr(ms, 'LOST_HOLD', 30.0)
    shown = env.admin.get(_url('incus-2', part)).get_json()
    real_open = env.mgr._ssh_open
    env.ssh.lose_answer('incus-2', 'done')
    _refuse_after_the_write(env, monkeypatch, 'incus-2', lease())
    if part == 'hosts':
        r = env.admin.post(_url('incus-2', 'hosts'), json={'data': shown['data'] + '10.0.0.12 q\n',
                                                           'digest': shown['digest']})
    else:
        r = env.admin.put(_url('incus-2', 'time'), json={'timezone': 'Europe/Berlin', 'digest': shown['digest']})
    body = r.get_json()
    assert r.status_code == 504 and body['code'] == 'INCUS_WRITE_UNKNOWN' and 'read back failed' in body['error'], body
    kind = 'hosts' if part == 'hosts' else 'timezone'
    assert len(_audit(env.seed, f'incus.node.{kind}_change_unknown')) == 1
    assert _audit(env.seed, f'incus.node.{kind}_changed') == []
    monkeypatch.setattr(env.mgr, '_ssh_open', real_open)
    if part == 'hosts':
        again = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.13 x\n', shown['digest'], caller=ROOT)
    else:
        again = env.mgr.update_node_time('incus-2', 'Europe/Vienna', shown['digest'], caller=ROOT)
    assert again['http_status'] == 409 and again['code'] == 'INCUS_SYSTEM_BUSY', again
    assert _writes_sent(env.ssh) == 1


def test_whatever_ends_a_read_back_the_claim_of_its_lost_write_stays(env, monkeypatch):
    class Ended(BaseException):
        pass
    monkeypatch.setattr(ms, 'LOST_HOLD', 30.0)
    shown = env.mgr.get_node_dns('incus-2', caller=ROOT)
    real_open = env.mgr._ssh_open
    env.ssh.lose_answer('incus-2', 'done')
    _refuse_after_the_write(env, monkeypatch, 'incus-2', Ended())
    with pytest.raises(Ended):
        env.mgr.update_node_dns('incus-2', dict(shown, dns1='9.9.9.9'), caller=ROOT)
    monkeypatch.setattr(env.mgr, '_ssh_open', real_open)
    again = env.mgr.update_node_dns('incus-2', dict(shown, dns1='9.9.9.8'), caller=ROOT)
    assert again['http_status'] == 409 and again['code'] == 'INCUS_SYSTEM_BUSY', again
    assert _writes_sent(env.ssh) == 1


# -- durable, and byte for byte -----------------------------------------------------------

def test_the_temp_file_is_on_disk_before_it_is_renamed_over(env):
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    assert env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.14 synced\n', shown['digest'],
                                     caller=ROOT)['success']
    dns = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert env.mgr.update_node_dns('incus-2', dict(dns, dns1='9.9.9.9'), caller=ROOT)['success']
    steps = env.ssh.steps('incus-2')
    assert len(steps) == 4, steps
    for (sync, mv), f in zip((steps[:2], steps[2:]), ('/etc/hosts', '/etc/resolv.conf')):
        tmp = sync.partition(' -- ')[2]
        assert sync == f'sync -- {tmp}' and re.fullmatch(re.escape(f) + r'\.pegaprox\.[A-Za-z0-9]{10}', tmp), sync
        assert mv == f'mv -f -T -- {tmp} {f}', mv
    # a temp file that cannot be synced is not renamed over: the file stays, the temp file goes
    env.ssh.breaks('incus-2', 'sync')
    before = env.ssh.file('incus-2', '/etc/hosts')
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    got = env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.15 x\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_FAILED' and 'Input/output' in got['error'], got
    assert env.ssh.file('incus-2', '/etc/hosts') == before and env.ssh.temp_files('incus-2') == []


def test_a_dns_change_keeps_the_lines_it_keeps_byte_for_byte(env):
    """A line ends at a newline only, as glibc reads the file: a form feed, a CR and a U+2028 in a
    line that stays are left where they are."""
    kept = '# resolvers\x0cof the lab   kept\noptions edns0\r\n'
    env.ssh.set_resolv('incus-1', 'nameserver 192.168.1.1\n' + kept)
    shown = env.mgr.get_node_dns('incus-1', caller=ROOT)
    assert shown['manager'] is None, shown
    got = env.mgr.update_node_dns('incus-1', {'dns1': '9.9.9.9', 'digest': shown['digest']}, caller=ROOT)
    assert got['success'], got
    assert env.ssh.file('incus-1', '/etc/resolv.conf') == ('nameserver 9.9.9.9\n' + kept).encode()


# -- time --------------------------------------------------------------------------------

def test_the_timezone_is_set_with_timedatectl_from_stdin(env):
    shown = env.admin.get(_url('incus-3', 'time')).get_json()
    r = env.admin.put(_url('incus-3', 'time'), json={'timezone': 'Europe/Vienna', 'digest': shown['digest']})
    assert r.status_code == 200, r.data
    got = r.get_json()
    assert env.ssh.timezone('incus-3') == 'Europe/Vienna' and got['timezone'] == 'Europe/Vienna'
    assert got['digest'] == _sha('Europe/Vienna') and got['message'] == 'Timezone updated'
    (sent,) = writes(env.ssh, 'incus-3')
    assert sent == f"{shown['digest']}\nEurope/Vienna\n".encode()
    assert 'Vienna' not in env.ssh.runs_on('incus-3')[-1].command
    (row,) = _audit(env.seed, 'incus.node.timezone_changed')
    assert 'Etc/UTC -> Europe/Vienna' in row['details'] and row['user'] == 'root'


@pytest.mark.parametrize('tz', ['Europe/../etc/passwd', 'Foo/Bar', '-x', 'Europe/Vienna;reboot', 'Europe',
                                'europe/vienna', 'Europe/Vienna/', '', None, 5, 'Europe/$(id)', 'Etc/' + 'A' * 41])
def test_a_zone_that_is_no_area_city_is_refused_before_any_ssh(env, tz):
    got = env.mgr.update_node_time('incus-1', tz, ms.EMPTY_DIGEST, caller=ROOT)
    assert got['http_status'] == 400 and got['code'] == 'INCUS_BAD_REQUEST' and got['field'] == 'timezone', got
    assert env.ssh.dials() == []


@pytest.mark.parametrize('tz', ['UTC', 'Etc/GMT+5', 'America/Argentina/Buenos_Aires', 'America/Port-au-Prince'])
def test_strict_zones_that_exist_pass_the_pattern(tz):
    assert ms._ZONE_RE.match(tz)


def test_a_zone_the_member_has_not_is_refused_there(env):
    shown = env.mgr.get_node_time('incus-1', caller=ROOT)
    got = env.mgr.update_node_time('incus-1', 'Asia/Tokyo', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_NO_ZONE' and env.ssh.timezone('incus-1') == 'Etc/UTC'


def test_a_zone_changed_after_the_read_is_seen_by_the_set_command(env):
    shown = env.mgr.get_node_time('incus-2', caller=ROOT)
    stale = env.mgr.update_node_time('incus-2', 'Europe/Vienna', _sha('Europe/Berlin'), caller=ROOT)
    assert stale['code'] == 'INCUS_CHANGED' and _writes_sent(env.ssh) == 0
    env.ssh.before('incus-2', lambda m: env.ssh.set_time(m, tz='Europe/Berlin'))
    got = env.mgr.update_node_time('incus-2', 'Europe/Vienna', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_CHANGED', got
    assert env.ssh.timezone('incus-2') == 'Europe/Berlin'


def test_a_refused_set_reads_back_and_says_what_timedatectl_said(env):
    shown = env.mgr.get_node_time('incus-2', caller=ROOT)
    env.ssh.breaks('incus-2', 'timedatectl')
    got = env.mgr.update_node_time('incus-2', 'Europe/Vienna', shown['digest'], caller=ROOT)
    assert got['http_status'] == 502 and got['code'] == 'INCUS_WRITE_FAILED' and 'Access denied' in got['error']


@pytest.mark.parametrize('mode,after,status,code', [
    ('done', None, 200, None),
    ('before', None, 502, 'INCUS_WRITE_LOST'),
    ('done', lambda ssh: ssh.sshd_off('incus-3'), 504, 'INCUS_WRITE_UNKNOWN'),
])
def test_a_lost_answer_of_the_zone_is_read_back(env, mode, after, status, code):
    shown = env.admin.get(_url('incus-3', 'time')).get_json()
    env.ssh.lose_answer('incus-3', mode)
    if after:
        env.ssh.then('incus-3', lambda m: after(env.ssh))
    r = env.admin.put(_url('incus-3', 'time'), json={'timezone': 'Europe/Berlin', 'digest': shown['digest']})
    assert r.status_code == status and r.get_json().get('code') == code, r.data
    assert _writes_sent(env.ssh) == 1
    if status == 200:
        assert r.get_json()['read_back'] is True and env.ssh.timezone('incus-3') == 'Europe/Berlin'
        assert 'read back' in _audit(env.seed, 'incus.node.timezone_changed')[0]['details']
    else:
        assert _audit(env.seed, 'incus.node.timezone_changed') == []
    assert bool(_audit(env.seed, 'incus.node.timezone_change_unknown')) == (code == 'INCUS_WRITE_UNKNOWN')


# -- texts: no login, no address --------------------------------------------------------------

def _no_login_no_address(text, ssh, member):
    port = str(ssh.port_of(member))
    assert 'debian' not in text and '127.0.0.1' not in text and f':{port}' not in text, text


@pytest.mark.parametrize('break_it', [
    lambda ssh: ssh.sshd_off('incus-2'),
    lambda ssh: ssh.rotate_host_key('incus-2'),
    lambda ssh: ssh.members['incus-2'].__setattr__('authorized', {'debian': set()}),
    lambda ssh: ssh.members['incus-2'].__setattr__('sudo', 'none'),
    lambda ssh: ssh.breaks('incus-2', 'mktemp', text='mktemp: debian@127.0.0.1 may not: Read-only file system'),
])
def test_no_failure_text_names_the_login_or_the_address(env, break_it):
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    break_it(env.ssh)
    for r in (env.admin.get(_url('incus-2', 'hosts')),
              env.admin.post(_url('incus-2', 'hosts'), json={'data': '10.0.0.1 a\n', 'digest': shown['digest']}),
              env.admin.put(_url('incus-2', 'time'), json={'timezone': 'UTC', 'digest': shown['digest']}),
              env.admin.put(_url('incus-2', 'dns'), json={'dns1': '1.1.1.1', 'digest': shown['digest']})):
        body = r.get_json()
        if r.status_code != 200:
            assert body.get('code'), body
            _no_login_no_address(body['error'], env.ssh, 'incus-2')


# -- who may ------------------------------------------------------------------------------

ROUTES = [('get', 'dns', None), ('put', 'dns', {'dns1': '1.1.1.1', 'digest': ms.EMPTY_DIGEST}),
          ('get', 'hosts', None), ('post', 'hosts', {'data': '10.0.0.1 a\n', 'digest': ms.EMPTY_DIGEST}),
          ('get', 'time', None), ('put', 'time', {'timezone': 'UTC', 'digest': ms.EMPTY_DIGEST})]


def _hit(client, method, what, body, node='incus-1'):
    return getattr(client, method)(_url(node, what), **({'json': body} if body is not None else {}))


def _confined(env):
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    rows = {r['name']: r['vmid'] for r in env.mgr.get_vm_resources()}
    user = env.seed.user('narrow', role='user', permissions=['node.view', 'node.network'])
    env.seed.vm_acl(CID, rows['web1'], ['narrow'])
    invalidate_vm_acls_cache()
    return env.api.as_user(user)


@pytest.mark.parametrize('method,what,body', ROUTES, ids=[f'{m} {w}' for m, w, _ in ROUTES])
def test_who_may_is_asked_before_anything_is_read(env, method, what, body):
    assert _hit(env.api.anon(), method, what, body).status_code == 401
    if method == 'get':
        nobody = env.api.as_user(env.seed.user('nobody', role='user', permissions=[], denied=['node.view']))
    else:
        nobody = env.api.as_user(env.seed.user('looker', role='viewer'))
    assert _hit(nobody, method, what, body).status_code == 403
    # confined to one guest: the whole member is not theirs, the time read included
    r = _hit(_confined(env), method, what, body)
    # the route's own bar, before the manager (which refuses one once more, INCUS_CONFINED)
    assert r.status_code == 403 and r.get_json() == {'error': 'Access denied: this action affects the whole '
                                                              'cluster'}, r.data
    assert env.ssh.dials() == [] and env.ssh.runs == []
    # an operator with the right (not confined) gets through, as on Proxmox VE
    netop = env.api.as_user(env.seed.user('netop', role='user', permissions=['node.view', 'node.network']))
    r = _hit(netop, method, what, body)
    assert r.status_code < 500 and r.status_code != 403, (r.status_code, r.data)


def test_the_manager_refuses_a_missing_a_foreign_and_a_confined_caller_before_any_ssh(env):
    for caller in (None, 'root', Caller(ADMIN, 'root', 'another'), Caller(CONFINED, 'narrow', CID)):
        for got in (env.mgr.get_node_dns('incus-1', caller=caller), env.mgr.get_node_hosts('incus-1', caller=caller),
                    env.mgr.get_node_time('incus-1', caller=caller)):
            assert got.unavailable and got.status == 403, (caller, got.text)
        for got in (env.mgr.update_node_dns('incus-1', {'dns1': '1.1.1.1', 'digest': ms.EMPTY_DIGEST}, caller=caller),
                    env.mgr.update_node_hosts('incus-1', '10.0.0.1 a\n', ms.EMPTY_DIGEST, caller=caller),
                    env.mgr.update_node_time('incus-1', 'UTC', ms.EMPTY_DIGEST, caller=caller)):
            assert got['http_status'] == 403 and got['code'] in ('INCUS_NO_CALLER', 'INCUS_CONFINED'), (caller, got)
    assert env.ssh.dials() == []
    assert env.mgr.get_node_time('incus-1', caller=Caller(USER, 'netop', CID))['timezone'] == 'Etc/UTC'


def test_a_standby_reads_and_its_writes_are_refused_at_the_exit(env, monkeypatch):
    def guard(action, kind=None, need=None, again=False):
        if not ha.reading_now():
            raise ha.GuardRefused(action, 'this instance does not hold the lease (test)')
    monkeypatch.setattr(ha, 'guard_on', lambda: True)
    monkeypatch.setattr(ha, 'guard', guard)
    shown = env.mgr.get_node_hosts('incus-2', caller=ROOT)
    assert shown['writable']
    with pytest.raises(ha.GuardRefused):
        env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.1 a\n', shown['digest'], caller=ROOT)
    assert _writes_sent(env.ssh) == 0
    # nothing went out, so nothing holds the next one
    monkeypatch.setattr(ha, 'guard_on', lambda: False)
    assert env.mgr.update_node_hosts('incus-2', shown['data'] + '10.0.0.1 a\n', shown['digest'], caller=ROOT)['success']


def test_two_writes_of_one_file_do_not_run_at_once(env):
    assert st.claim(CID, ms.CLAIM_KIND, 'incus-1/hosts')
    shown = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    got = env.mgr.update_node_hosts('incus-1', '10.0.0.1 a\n', shown['digest'], caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_SYSTEM_BUSY' and _writes_sent(env.ssh) == 0
    # another file of that member, or that file of another member, is free
    assert env.mgr.update_node_time('incus-1', 'UTC', env.mgr.get_node_time('incus-1', caller=ROOT)['digest'],
                                    caller=ROOT)['success']
    st.release(CID, ms.CLAIM_KIND, 'incus-1/hosts')


# -- the SSH seam: stdin -------------------------------------------------------------------

def test_stdin_reaches_the_command_whole_and_ends_there(lab):
    fake, ssh, mgr = lab
    blob = bytes(range(256)) * 300 + b'\nlast line without newline'
    cmd = "timeout -k 1 5 sh -c 'IFS= read -r want; printf \"[%s]\" \"$want\"; base64 -w0; : /etc/hosts'"
    rc, out, err = mgr._ssh_exec('incus-1', cmd, timeout=10, stdin=b'first\n' + blob)
    assert rc == 0, err
    assert out.startswith('[first]') and base64.b64decode(out[len('[first]'):]) == blob
    rc, out, _ = mgr._ssh_exec('incus-1', cmd, timeout=10, stdin='text\n')
    assert (rc, out) == (0, '[text]')


def test_a_command_that_broke_off_once_it_went_out_says_so(lab, monkeypatch):
    fake, ssh, mgr = lab
    failure = {}

    def broke(*a, **k):
        raise EOFError('the channel went')
    monkeypatch.setattr(incus_ssh, '_collect', broke)
    rc, _out, _err = mgr._ssh_exec('incus-1', 'hostname', failure=failure)
    assert rc == -1 and failure['kind'] == 'error' and failure['sent'] is True
    # one that never got a client went nowhere
    failure = {}
    assert mgr._ssh_exec('incus-9', 'hostname', failure=failure)[0] == -1
    assert failure['kind'] == 'not_member' and 'sent' not in failure
