"""The system side of the SSH fake (tests/_incus_ssh_fake_system.py) answers as a Debian 13
member does, before anything of PegaProx is tested against it: systemctl is-active with
LSB codes (0 active, 3 not), timedatectl show with its Key=value lines and set-timezone
refusing a zone that is not installed, resolv.conf as the relative stub link of
systemd-resolved, sudo as the member's setting says. A script runs in the member's root
and nowhere else: one with a path outside it is refused. Every other command is the SSH
fake's as before.

MK Dec 2026 - Incus support, phase 4c
"""
import os
import shlex

import pytest

from _incus_ssh_fake import make_ssh_key
from _incus_ssh_fake_system import IncusSshSystemFake

KEY = make_ssh_key('protocol')


@pytest.fixture
def ssh(tmp_path):
    with IncusSshSystemFake(['m1', 'm2'], authorized=[KEY.public], workdir=tmp_path) as fake:
        yield fake


def _run(ssh, script, member='m1', sudo=False, stdin=None):
    c = ssh.client(member, key=KEY)
    try:
        cmd = ('sudo -n ' if sudo else '') + f'timeout -k 1 5 sh -c {shlex.quote(script)}'
        i, o, e = c.exec_command(cmd, timeout=10)
        if stdin is not None:
            i.write(stdin)
            i.channel.shutdown_write()
        out, err = o.read().decode(), e.read().decode()
        return o.channel.recv_exit_status(), out, err
    finally:
        c.close()


def test_systemctl_answers_with_lsb_codes(ssh):
    assert _run(ssh, 'systemctl is-active NetworkManager; echo "rc=$?"; : /etc/hosts')[1] == 'inactive\nrc=3\n'
    ssh.nm_active('m1')
    assert _run(ssh, 'systemctl is-active --quiet NetworkManager; echo $?; : /etc/hosts')[1] == '0\n'
    assert _run(ssh, 'systemctl is-active --quiet NetworkManager; echo $?; : /etc/hosts', member='m2')[1] == '3\n'


def test_timedatectl_shows_and_sets_only_an_installed_zone(ssh):
    rc, out, _ = _run(ssh, 'timedatectl show')
    assert rc == 0 and out.splitlines()[:5] == ['Timezone=Etc/UTC', 'LocalRTC=no', 'CanNTP=yes', 'NTP=yes',
                                                'NTPSynchronized=yes']
    assert _run(ssh, 'timedatectl show -p Timezone --value')[1] == 'Etc/UTC\n'
    rc, _, err = _run(ssh, 'timedatectl set-timezone Asia/Tokyo')
    assert rc == 1 and "Invalid or not installed time zone 'Asia/Tokyo'" in err
    assert _run(ssh, 'timedatectl set-timezone Europe/Vienna')[0] == 0 and ssh.timezone('m1') == 'Europe/Vienna'
    # date tells the time in the member's zone
    assert _run(ssh, "date +%Z; : /etc/hosts")[1].strip() in ('CET', 'CEST')


def test_resolv_conf_as_the_stub_link_of_systemd_resolved(ssh):
    ssh.set_resolv('m1', mode='resolved')
    rc, out, _ = _run(ssh, 'readlink /etc/resolv.conf; cat /etc/resolv.conf')
    assert rc == 0 and out.startswith('../run/systemd/resolve/stub-resolv.conf\n# This is /run/systemd/resolve/')
    assert 'nameserver 127.0.0.53' in out


def test_a_script_runs_in_the_root_of_its_member_and_nowhere_else(ssh, tmp_path):
    assert _run(ssh, 'cat /etc/hosts')[1].startswith('127.0.0.1\tlocalhost\n127.0.1.1\tm1\n')
    assert _run(ssh, 'cat /etc/hosts', member='m2')[1].startswith('127.0.0.1\tlocalhost\n127.0.1.1\tm2\n')
    rc, _, err = _run(ssh, 'cat /etc/hosts /home/someone/.profile')
    assert rc == 126 and 'outside the member root' in err
    # its /proc is the member's own: pid 1 and what a test adds, never this host's
    ssh.process('m1', 812, 'dhclient')
    rc, out, _ = _run(ssh, 'for p in /proc/[0-9]*; do cat "$p/comm"; done; : /etc/hosts')
    assert (rc, out) == (0, 'systemd\ndhclient\n')
    # what it prints carries no path of the root
    assert str(tmp_path) not in _run(ssh, 'ls -d /etc/hosts')[1]


def test_sudo_as_the_member_says_and_stdin_to_its_end(ssh):
    rc, out, _ = _run(ssh, 'IFS= read -r want; cat; : /etc/hosts', sudo=True, stdin=b'first\nrest\x00of it')
    assert (rc, out) == (0, 'rest\x00of it')
    assert ssh.stdins[-1][2] == b'first\nrest\x00of it' and ssh.runs[-1].sudo and ssh.runs[-1].steps[0][1] is True
    ssh.members['m1'].sudo = 'password'
    rc, out, err = _run(ssh, 'IFS= read -r want; cat; : /etc/hosts', sudo=True, stdin=b'x\n')
    assert rc == 1 and out == '' and 'a password is required' in err


def test_the_ssh_fake_answers_the_rest_as_before(ssh):
    c = ssh.client('m1', key=KEY)
    try:
        _i, o, _e = c.exec_command('hostname')
        assert o.read() == b'm1\n' and o.channel.recv_exit_status() == 0
    finally:
        c.close()
    assert os.path.isdir(ssh.root('m1') + '/usr/share/zoneinfo/Europe')


def test_a_config_only_root_reads_is_read_in_a_run_as_root_only(ssh):
    ssh.set_cloud_cfg('m1', '90-installer.cfg', 'a: b\n', root_only=True)
    script = 'f=/etc/cloud/cloud.cfg.d/90-installer.cfg; if [ -r "$f" ]; then cat "$f"; else echo no; fi'
    assert _run(ssh, script)[1] == 'no\n'
    assert _run(ssh, script, sudo=True)[1] == 'a: b\n'
    assert _run(ssh, script)[1] == 'no\n'
    # one nobody reads stays so for root as well
    ssh.set_cloud_cfg('m1', '91-x.cfg', 'c: d\n', readable=False)
    assert _run(ssh, 'if [ -r /etc/cloud/cloud.cfg.d/91-x.cfg ]; then echo yes; else echo no; fi', sudo=True)[1] == 'no\n'


def test_sync_and_mv_are_recorded_in_order(ssh):
    rc, _out, err = _run(ssh, 't=$(mktemp /etc/hosts.x.XXXX) && sync -- "$t" && mv -f -- "$t" /etc/hosts', sudo=True)
    assert rc == 0, err
    sync, mv = ssh.steps('m1')
    assert sync.startswith('sync -- /etc/hosts.x.') and mv == f'mv -f -- {sync[8:]} /etc/hosts'
    ssh.breaks('m1', 'sync')
    rc, _out, err = _run(ssh, 'sync -- /etc/hosts', sudo=True)
    assert rc == 1 and 'Input/output error' in err and len(ssh.steps('m1')) == 2
