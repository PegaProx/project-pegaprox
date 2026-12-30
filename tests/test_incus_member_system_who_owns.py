"""Who owns /etc/resolv.conf of an Incus member, and whether cloud-init puts /etc/hosts back
(core/incus_member_system.py), as the read takes it and as the command that writes takes it
once more, against the SSH fake with the system files of a member
(tests/_incus_ssh_fake_system.py):

- a directory of cloud-init configs the login may not list is unread, as a file it may not read
  is: root reads it once more, and where root cannot either it stays not known;
- a key in quotes as YAML has it is that key; a line of the key that is no `key:` and a value
  that is neither true nor false are not known; a config with more lines of its keys than are
  read says so, read as root too; the command that writes takes all of them as the read does;
- a DHCP client of the member itself (dhclient, dhcpcd, or the header dhcpcd writes) owns the
  file, one in a container of the member or one that ended while it was looked at does not, and
  where its processes cannot be seen that is not known;
- a line ends at a newline only: text after a U+2028 in a comment is no nameserver, and the view
  saved back keeps the servers of the file;
- the managers are checked again right before the compare and the rename, so one that starts
  while the temp file is made is seen.

MK Dec 2026 - Incus support, phase 4c (#542)
"""
import pytest

from _incus_ssh_fake_system import RESOLV_PLAIN
from pegaprox.core import incus_member_system as ms
from test_incus_member_system import ROOT, _url, _writes_sent, env, lab  # noqa: F401

CFG_HOSTS = 'manage_etc_hosts: true\ncloud_init_modules:\n - update_etc_hosts\n'


# -- cloud-init --------------------------------------------------------------------------------

def test_a_cloud_init_directory_the_login_cannot_list_is_read_as_root(env):
    """Its glob stays as it is for the login and names no file: the directory is unread, so root
    reads the keys once more and what root read decides."""
    env.ssh.set_cloud_cfg('incus-2', '90-net.cfg', 'manage_resolv_conf: true\n')
    env.ssh.set_cloud_cfg('incus-1', '90-hosts.cfg', CFG_HOSTS)
    for member in ('incus-1', 'incus-2'):
        env.ssh.set_cloud_dir(member, root_only=True)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert got['manager'] == 'cloud-init' and '90-net.cfg' in got['manager_text'] and got['writable'] is False, got
    assert [r.sudo for r in env.ssh.runs_on('incus-2')] == [False, True]
    hosts = env.mgr.get_node_hosts('incus-1', caller=ROOT)
    assert hosts['cloud_init'] is True and hosts['cloud_init_source'] == '/etc/cloud/cloud.cfg.d/90-hosts.cfg', hosts


def test_a_cloud_init_directory_nobody_lists_is_not_known(env):
    env.ssh.set_cloud_dir('incus-2', readable=False)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert got['manager'] == 'unknown' and 'cloud-init' in got['manager_text'] and got['writable'] is False, got
    assert env.mgr.get_node_hosts('incus-2', caller=ROOT)['cloud_init'] is None


@pytest.mark.parametrize('cfg,manager', [
    ('"manage_resolv_conf": true\n', 'cloud-init'),
    ("'manage_resolv_conf' : yes  # set by the image\n", 'cloud-init'),
    ('manage_resolv_conf: 1\n', 'cloud-init'),
    ('manage_resolv_conf: True\r\n', 'cloud-init'),
    ('manage_resolv_conf = true\n', 'unknown'),
    ('"manage_resolv_conf\': true\n', 'unknown'),
    ('manage_resolv_conf: maybe\n', 'unknown'),
    ('manage_resolv_conf: "false"\nmanage_resolv_conf_extra: true\n', None),
    ('# manage_resolv_conf: true\nsystem_info:\n  manage_resolv_conf: true\n', None),
], ids=['double-quoted', 'single-quoted', 'one', 'crlf', 'equals', 'quotes-apart', 'neither', 'false', 'not-top'])
def test_a_key_of_cloud_init_reads_as_yaml_has_it_and_a_form_not_read_is_not_known(env, cfg, manager):
    env.ssh.set_cloud_cfg('incus-1', '50-net.cfg', cfg)
    got = env.mgr.get_node_dns('incus-1', caller=ROOT)
    assert got['manager'] == manager and got['writable'] is (manager is None), got
    if manager == 'unknown':
        assert 'manage_resolv_conf' in got['manager_text'], got


def test_a_quoted_manage_etc_hosts_is_that_key_and_a_value_not_read_is_not_known(env):
    env.ssh.set_cloud_cfg('incus-3', 'cloud.cfg', '"manage_etc_hosts": "localhost"\n' + CFG_HOSTS.split('\n', 1)[1])
    got = env.mgr.get_node_hosts('incus-3', caller=ROOT)
    assert got['cloud_init'] is True and got['cloud_init_source'] == '/etc/cloud/cloud.cfg', got
    env.ssh.set_cloud_cfg('incus-3', 'cloud.cfg', 'manage_etc_hosts: sometimes\n' + CFG_HOSTS.split('\n', 1)[1])
    assert env.mgr.get_node_hosts('incus-3', caller=ROOT)['cloud_init'] is None


def test_a_config_with_more_lines_of_its_keys_than_are_read_is_not_known(env):
    """The key that decides came after the lines a read takes of one file: the read does not
    drop it and say the file is free, it says it could not tell."""
    env.ssh.set_cloud_cfg('incus-1', '60-long.cfg', 'manage_etc_hosts: false\n' * (ms.CI_LINES + 4)
                          + 'manage_resolv_conf: true\n')
    got = env.mgr.get_node_dns('incus-1', caller=ROOT)
    assert got['manager'] == 'unknown' and f'more than {ms.CI_LINES} lines' in got['manager_text'], got
    assert got['writable'] is False and env.mgr.get_node_hosts('incus-1', caller=ROOT)['cloud_init'] is None
    # as many as a read takes are read whole
    env.ssh.set_cloud_cfg('incus-1', '60-long.cfg', 'manage_etc_hosts: false\n' * (ms.CI_LINES - 1)
                          + 'manage_resolv_conf: true\n')
    assert env.mgr.get_node_dns('incus-1', caller=ROOT)['manager'] == 'cloud-init'


def test_a_config_only_root_reads_with_more_lines_of_its_keys_than_are_read_is_not_known(env):
    """The read as root says a config was cut as the read of the login does, and that is kept."""
    env.ssh.set_cloud_cfg('incus-2', '60-long.cfg', 'manage_etc_hosts: false\n' * (ms.CI_LINES + 4)
                          + 'manage_resolv_conf: true\n', root_only=True)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert [r.sudo for r in env.ssh.runs_on('incus-2')] == [False, True]
    assert got['manager'] == 'unknown' and f'more than {ms.CI_LINES} lines' in got['manager_text'], got
    assert got['writable'] is False and env.mgr.get_node_hosts('incus-2', caller=ROOT)['cloud_init'] is None


# -- a DHCP client -------------------------------------------------------------------------------

@pytest.mark.parametrize('seed_it,manager,client', [
    (lambda s: s.process('incus-2', 812, 'dhclient'), 'dhcp', 'dhclient'),
    (lambda s: s.process('incus-2', 640, 'dhcpcd'), 'dhcp', 'dhcpcd'),
    (lambda s: s.set_resolv('incus-2', '# Generated by dhcpcd from eth0.dhcp\nnameserver 192.168.1.1\n'), 'dhcp',
     'dhcpcd'),
    (lambda s: s.process('incus-2', 4242, 'dhcpcd', nspid=(4242, 37)), None, None),
    (lambda s: s.hide_processes('incus-2'), 'unknown', None),
    (lambda s: s.process('incus-2', 812, 'dhclient', status=False), None, None),
], ids=['dhclient', 'dhcpcd', 'dhcpcd-header', 'in-a-container', 'hidepid', 'ended'])
def test_a_dhcp_client_of_the_member_owns_resolv_conf_and_one_of_a_container_does_not(env, seed_it, manager,
                                                                                      client):
    seed_it(env.ssh)
    got = env.mgr.get_node_dns('incus-2', caller=ROOT)
    assert got['manager'] == manager and got['writable'] is (manager is None), got
    if client:
        assert client in got['manager_text'], got
    if manager == 'unknown':
        assert 'DHCP client' in got['manager_text'], got


# -- the command that writes takes them as the read does ----------------------------------------

@pytest.mark.parametrize('change,status,code', [
    (lambda s, m: s.set_cloud_cfg(m, '70-late.cfg', '"manage_resolv_conf": true\n'), 409, 'INCUS_DNS_MANAGED'),
    (lambda s, m: s.set_cloud_cfg(m, '70-late.cfg', 'manage_resolv_conf: 1\n'), 409, 'INCUS_DNS_MANAGED'),
    (lambda s, m: s.set_cloud_cfg(m, '70-late.cfg', 'manage_resolv_conf = true\n'), 502, 'INCUS_SYSTEM_UNREAD'),
    (lambda s, m: s.set_cloud_cfg(m, '70-late.cfg', 'manage_resolv_conf: perhaps\n'), 502, 'INCUS_SYSTEM_UNREAD'),
    (lambda s, m: s.set_cloud_dir(m, readable=False), 502, 'INCUS_SYSTEM_UNREAD'),
    (lambda s, m: s.process(m, 812, 'dhclient'), 409, 'INCUS_DNS_MANAGED'),
    (lambda s, m: s.hide_processes(m), 502, 'INCUS_SYSTEM_UNREAD'),
], ids=['quoted', 'one', 'equals', 'neither', 'no-listing', 'dhclient', 'hidepid'])
def test_the_write_command_takes_cloud_init_and_a_dhcp_client_as_the_read_does(env, change, status, code):
    shown = env.mgr.get_node_dns('incus-1', caller=ROOT)
    assert shown['writable'], shown
    env.ssh.before('incus-1', lambda m: change(env.ssh, m))
    r = env.admin.put(_url('incus-1', 'dns'), json=dict(shown, dns1='9.9.9.9'))
    body = r.get_json()
    assert r.status_code == status and body['code'] == code, body
    assert env.ssh.file('incus-1', '/etc/resolv.conf') == RESOLV_PLAIN.encode() and env.ssh.temp_files('incus-1') == []
    assert _writes_sent(env.ssh) == 1
    if code == 'INCUS_DNS_MANAGED':
        assert body['manager'] in ('cloud-init', 'dhcp'), body
        if body['manager'] == 'dhcp':
            assert 'dhclient' in body['error'], body


@pytest.mark.parametrize('starts', ['NetworkManager', 'dhclient'])
def test_a_manager_that_starts_while_the_temp_file_is_made_is_seen_before_the_rename(env, starts):
    """The check of the managers is the last thing before the compare and the rename: one that
    starts after the temp file was made (here: while it is synced) refuses the write."""
    shown = env.mgr.get_node_dns('incus-1', caller=ROOT)
    env.ssh.at('incus-1', 'sync', f'start-{starts}')
    got = env.mgr.update_node_dns('incus-1', dict(shown, dns1='9.9.9.9'), caller=ROOT)
    assert got['http_status'] == 409 and got['code'] == 'INCUS_DNS_MANAGED', got
    assert got['manager'] == ('NetworkManager' if starts == 'NetworkManager' else 'dhcp'), got
    assert env.ssh.file('incus-1', '/etc/resolv.conf') == RESOLV_PLAIN.encode() and env.ssh.temp_files('incus-1') == []
    # the temp file was made and synced before the check that refused it, and never renamed
    assert [step.split()[0] for step in env.ssh.steps('incus-1')] == ['sync']


# -- line ends --------------------------------------------------------------------------------

def test_text_after_a_line_separator_in_a_comment_is_no_nameserver(env):
    text = '# the lab  nameserver 9.9.9.9\nnameserver 192.168.1.1\nsearch lab.example\n'
    env.ssh.set_resolv('incus-1', text)
    shown = env.admin.get(_url('incus-1', 'dns')).get_json()
    assert shown['dns1'] == '192.168.1.1' and 'dns2' not in shown and shown['manager'] is None, shown
    # the view saved back with another search domain keeps the servers of the file and its comment
    r = env.admin.put(_url('incus-1', 'dns'), json=dict(shown, search='lab2.example'))
    assert r.status_code == 200, r.data
    on_disk = env.ssh.file('incus-1', '/etc/resolv.conf').decode()
    assert on_disk == '# the lab  nameserver 9.9.9.9\nsearch lab2.example\nnameserver 192.168.1.1\n', on_disk
