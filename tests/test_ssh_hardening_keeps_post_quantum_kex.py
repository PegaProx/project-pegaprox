"""The SSH crypto hardening keeps the post-quantum key exchanges the node's OpenSSH has.

ssh_crypto wrote a fixed KexAlgorithms list of curve25519 and two DH groups. OpenSSH 10, which
Proxmox VE 9 ships, offers mlkem768x25519-sha256 first; on a hardened node it was gone, and
PegaProx's own SSH to that node fell back to curve25519 (seen in the lab: the two hardened nodes
offered exactly that list, the third mlkem768x25519-sha256 first).

  * apply puts the hybrids the node lists in `ssh -Q kex` in front, in the order ML-KEM, then
    sntrup761, and nothing the node does not know (a name sshd does not know stops it)
  * the list it writes passes `sshd -t` of a real OpenSSH where this host has one
  * the check fails a daemon that could offer a hybrid and offers none, and passes one whose
    OpenSSH has none
  * the block goes ahead of the Include of sshd_config.d: sshd keeps the first value it reads,
    so a drop-in or a Match block won over the block appended at the end
  * the XCP-ng apply does the same, and its check asks the running sshd as on Proxmox VE

MK Dec 2026
"""
import os
import shlex
import shutil
import subprocess
import textwrap

import pytest

from pegaprox.core.manager import PegaProxManager
from pegaprox.core.xcpng import XcpngManager

pytestmark = pytest.mark.skipif(not shutil.which('bash'), reason='no bash')

CLASSICAL = 'curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512'
OPENSSH_10 = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
              'curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256',
              'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512']
OPENSSH_9_2 = ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256', 'curve25519-sha256@libssh.org',
               'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512']
OPENSSH_7_4 = ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'diffie-hellman-group16-sha512',
               'diffie-hellman-group18-sha512']


def _stub(d, name, body):
    f = d / name
    f.write_text(textwrap.dedent(body))
    f.chmod(0o755)


def _bin(tmp_path, kex, sshd_t_ok=True, kexalgorithms=None):
    """ssh -Q kex lists `kex`; sshd -t says ok or not; sshd -T prints a hardened daemon whose
    kexalgorithms line is `kexalgorithms`; systemctl does nothing."""
    d = tmp_path / 'bin'
    d.mkdir(exist_ok=True)
    (tmp_path / 'kex.txt').write_text('\n'.join(kex) + '\n')
    _stub(d, 'ssh', f"""\
        #!/bin/bash
        [ "$1" = "-Q" ] && [ "$2" = "kex" ] && exec cat {shlex.quote(str(tmp_path / 'kex.txt'))}
        exit 1
        """)
    line = f'kexalgorithms {kexalgorithms}' if kexalgorithms else ''
    _stub(d, 'sshd', f"""\
        #!/bin/bash
        case "$1" in
          -t) exit {0 if sshd_t_ok else 1} ;;
          -T) cat <<'CFG'
        ciphers aes256-gcm@openssh.com,aes256-ctr
        macs hmac-sha2-512-etm@openssh.com
        {line}
        gssapiauthentication no
        CFG
          ;;
        esac
        """)
    _stub(d, 'systemctl', '#!/bin/bash\nexit 0\n')
    return d


def _apply(tmp_path, script, kex, sshd_t_ok=True, config=None):
    """Run an apply script against a copy of /etc/ssh in tmp_path."""
    etc = tmp_path / 'etc_ssh'
    etc.mkdir(exist_ok=True)
    (etc / 'sshd_config').write_text(config or 'Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n'
                                               'PermitRootLogin prohibit-password\n')
    d = _bin(tmp_path, kex, sshd_t_ok)
    # quoted: a temp dir with a space stays one word (every /etc/ssh/ of the scripts is outside quotes)
    p = subprocess.run(['bash', '-c', script.replace('/etc/ssh/', shlex.quote(f'{etc}/'))], capture_output=True, text=True,
                       timeout=30, env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))
    assert p.returncode == 0 and p.stdout.strip().endswith('DONE'), (p.stdout, p.stderr)
    return (etc / 'sshd_config').read_text()


def _kex_lines(config):
    return [ln.split(None, 1)[1] for ln in config.splitlines() if ln.startswith('KexAlgorithms ')]


APPLIES = {'pve': PegaProxManager.CIS_CHECKS['ssh_crypto']['apply'],
           'xcpng': XcpngManager._CIS_CHECKS['ssh_crypto']['apply']}


@pytest.mark.parametrize('where', APPLIES)
@pytest.mark.parametrize('kex, front', [
    (OPENSSH_10, 'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,'),
    (OPENSSH_9_2, 'sntrup761x25519-sha512@openssh.com,'),
    (OPENSSH_7_4, ''),
    ([], ''),
], ids=['OpenSSH 10', 'OpenSSH 9.2', 'OpenSSH 7.4', 'no ssh answer'])
def test_apply_keeps_the_hybrids_the_node_has_in_front(tmp_path, where, kex, front):
    assert _kex_lines(_apply(tmp_path, APPLIES[where], kex)) == [front + CLASSICAL]


@pytest.mark.parametrize('where', APPLIES)
def test_a_config_sshd_refuses_never_becomes_the_live_one(tmp_path, where):
    config = _apply(tmp_path, APPLIES[where], OPENSSH_10, sshd_t_ok=False)
    assert _kex_lines(config) == ['curve25519-sha256']
    assert not (tmp_path / 'etc_ssh' / 'sshd_config.pegaprox-new').exists()


@pytest.mark.parametrize('where', APPLIES)
def test_a_new_file_that_cannot_be_made_whole_leaves_the_live_one_as_it_was(tmp_path, where):
    # the copy over the live file used to truncate it first: a write cut short left a part of
    # it, which sshd -t takes (an empty file too). Now nothing touches it before the check
    d = tmp_path / 'bin'
    d.mkdir()
    _stub(d, 'chmod', '#!/bin/bash\necho "chmod: No space left on device" >&2\nexit 1\n')
    before = 'Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\nPermitRootLogin prohibit-password\n'
    assert _apply(tmp_path, APPLIES[where], OPENSSH_10) == before
    assert not (tmp_path / 'etc_ssh' / 'sshd_config.pegaprox-new').exists()


@pytest.mark.skipif(not os.path.exists('/usr/sbin/sshd') or not shutil.which('ssh'), reason='no OpenSSH here')
def test_the_line_for_this_hosts_openssh_passes_its_sshd(tmp_path):
    """The real thing: the list apply builds from this host's `ssh -Q kex` is one its sshd takes."""
    names = subprocess.run(['ssh', '-Q', 'kex'], capture_output=True, text=True).stdout.split()
    line = _kex_lines(_apply(tmp_path, APPLIES['pve'], names))[0]
    key = tmp_path / 'hostkey'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    cfg = tmp_path / 'test_sshd_config'
    cfg.write_text(f'HostKey "{key}"\nKexAlgorithms {line}\n')
    p = subprocess.run(['/usr/sbin/sshd', '-t', '-f', str(cfg)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    # and one name it does not know is refused, which is why apply asks first
    cfg.write_text(f'HostKey "{key}"\nKexAlgorithms not-a-kex-pegaprox,{line}\n')
    assert subprocess.run(['/usr/sbin/sshd', '-t', '-f', str(cfg)], capture_output=True).returncode != 0


# a node hardened before: the old block at the end, a drop-in that pins a classical list read
# first through the Include, and a Match block the end of the file would have fallen into
OLD_NODE = """Include "{etc}/sshd_config.d/*.conf"
HostKey "{key}"
PermitRootLogin prohibit-password
Match User backup
    X11Forwarding no

# CIS SSH Cryptographic Hardening (5.1.4-5.1.22) - applied by PegaProx
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
KexAlgorithms {classical}
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
GSSAPIAuthentication no
"""


@pytest.mark.parametrize('where', APPLIES)
@pytest.mark.skipif(not os.path.exists('/usr/sbin/sshd') or not shutil.which('ssh'), reason='no OpenSSH here')
def test_reapplied_the_hybrids_hold_against_a_drop_in_and_the_old_block(tmp_path, where):
    """Through this host's real sshd -T: the list apply writes is the one sshd uses."""
    names = subprocess.run(['ssh', '-Q', 'kex'], capture_output=True, text=True).stdout.split()
    front = [k for k in ('mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com')
             if k in names]
    if not front:
        pytest.skip("this host's OpenSSH has no post-quantum hybrid")
    etc = tmp_path / 'etc_ssh'
    (etc / 'sshd_config.d').mkdir(parents=True)
    (etc / 'sshd_config.d' / '50-admin.conf').write_text('KexAlgorithms curve25519-sha256\n')
    key = tmp_path / 'hostkey'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    config = _apply(tmp_path, APPLIES[where], names, config=OLD_NODE.format(etc=etc, key=key, classical=CLASSICAL))
    assert config.count('# CIS SSH Cryptographic Hardening') == 1
    assert config.index('KexAlgorithms ') < config.index('Include ')
    p = subprocess.run(['/usr/sbin/sshd', '-T', '-f', str(etc / 'sshd_config')], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    effective = [ln.split(None, 1)[1] for ln in p.stdout.splitlines() if ln.startswith('kexalgorithms ')]
    assert effective == [','.join(front) + ',' + CLASSICAL]


CHECK = PegaProxManager.CIS_CHECKS['ssh_crypto']['check']


def _check(tmp_path, kex, kexalgorithms):
    # the check asks /usr/sbin/sshd first: point that at the stub too, or a host whose own
    # sshd -T works would answer for the fixture
    d = _bin(tmp_path, kex, kexalgorithms=kexalgorithms)
    p = subprocess.run(['bash', '-c', CHECK.replace('/usr/sbin/sshd', shlex.quote(str(d / 'sshd')))], capture_output=True,
                       text=True, timeout=30, env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))
    return p.stdout.strip()


def test_xcpng_asks_the_running_sshd_the_same_way():
    # its old check looked for our comment, which reads the same over a classical list
    from pegaprox.utils.pq_kex import SSHD_CRYPTO_CHECK
    assert CHECK is SSHD_CRYPTO_CHECK and XcpngManager._CIS_CHECKS['ssh_crypto']['check'] is SSHD_CRYPTO_CHECK


@pytest.mark.parametrize('kex, offered, verdict', [
    (OPENSSH_10, CLASSICAL, 'FAIL'),
    (OPENSSH_10, 'mlkem768x25519-sha256,' + CLASSICAL, 'OK'),
    (OPENSSH_10, 'sntrup761x25519-sha512@openssh.com,' + CLASSICAL, 'OK'),
    (OPENSSH_9_2, CLASSICAL, 'FAIL'),
    (OPENSSH_7_4, CLASSICAL, 'OK'),
    ([], CLASSICAL, 'OK'),
], ids=['10 classical only', '10 with ML-KEM', '10 with sntrup', '9.2 classical only', '7.4', 'no ssh answer'])
def test_the_check_fails_a_daemon_that_could_offer_a_hybrid_and_does_not(tmp_path, kex, offered, verdict):
    assert _check(tmp_path, kex, offered) == verdict


# MK Dec 2026 - the check answers for the login that runs it: a Match block can turn
# HostbasedAuthentication on for exactly that address while the global section says no

@pytest.mark.skipif(not os.path.exists('/usr/sbin/sshd') or not shutil.which('ssh-keygen'),
                    reason='needs an OpenSSH sshd to read the configuration')
@pytest.mark.parametrize('connection, verdict', [
    ('10.9.8.7 50022 10.0.0.1 22', 'FAIL'),
    ('10.1.1.1 50022 10.0.0.1 22', 'OK'),
    (None, 'OK'),
], ids=['the matched login', 'another login', 'no ssh session'])
def test_the_check_reads_the_daemon_in_the_context_of_its_own_login(tmp_path, connection, verdict):
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(tmp_path / 'hk')], check=True,
                   capture_output=True)
    cfg = tmp_path / 'sshd_config'
    cfg.write_text(f'HostKey {tmp_path}/hk\nHostbasedAuthentication no\n'
                   'Match Address 10.9.8.7\n  HostbasedAuthentication yes\n')
    if subprocess.run(['/usr/sbin/sshd', '-T', '-f', str(cfg)], capture_output=True).returncode:
        pytest.skip('this sshd -T does not run here')
    check = CHECK.replace('/usr/sbin/sshd -T', f'/usr/sbin/sshd -f {shlex.quote(str(cfg))} -T') \
                 .replace('|| sshd -T', f'|| /usr/sbin/sshd -f {shlex.quote(str(cfg))} -T')
    env = {k: v for k, v in os.environ.items() if k != 'SSH_CONNECTION'}
    if connection:
        env['SSH_CONNECTION'] = connection
    p = subprocess.run(['bash', '-c', check], capture_output=True, text=True, timeout=30, env=env)
    assert p.stdout.strip() == verdict, (p.stdout, p.stderr)


# --- an sshd that does not restart (MK Dec 2026) ------------------------------------------------

def _restart_fails_once(d, tmp_path):
    """systemctl: the first restart fails, the ones after it work"""
    mark = tmp_path / 'restarted-once'
    _stub(d, 'systemctl', f"""\
        #!/bin/bash
        echo "$*" >> {shlex.quote(str(tmp_path / 'systemctl.log'))}
        [ -e {shlex.quote(str(mark))} ] && exit 0
        [ "$2" = ssh ] && touch {shlex.quote(str(mark))}
        exit 1
        """)


@pytest.mark.parametrize('control', ['ssh_crypto', 'sshd_hardening'])
def test_an_sshd_that_does_not_restart_gets_its_old_config_back_and_the_apply_fails(tmp_path, control):
    """The file was renamed into place and the restart failed: sshd ran the old config while
    the check, which reads the file, said OK. The old file goes back and the apply fails."""
    etc = tmp_path / 'etc_ssh'
    etc.mkdir()
    before = 'Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\nPermitRootLogin yes\n'
    (etc / 'sshd_config').write_text(before)
    d = _bin(tmp_path, OPENSSH_10)
    _restart_fails_once(d, tmp_path)
    script = PegaProxManager.CIS_CHECKS[control]['apply']
    p = subprocess.run(['bash', '-c', script.replace('/etc/ssh/', shlex.quote(f'{etc}/'))], capture_output=True,
                       text=True, timeout=30, env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))
    assert p.returncode == 1 and 'DONE' not in p.stdout, (p.stdout, p.stderr)
    assert 'the previous config is back and sshd runs with it' in p.stdout
    assert (etc / 'sshd_config').read_text() == before
    raw = p.stdout + '\n---PEGAPROX-APPLY-EXIT:1---\nOK\n---PEGAPROX-END---\n'
    res = PegaProxManager._hardening_apply_result(raw)
    assert res['success'] is False and res['exit_code'] == 1


def test_an_xcpng_sshd_that_does_not_restart_gets_its_old_config_back_and_the_apply_fails(tmp_path):
    """The same on an XCP-ng host: its apply counts DONE as applied, so a restart that failed
    read as a hardened sshd while it ran the old config."""
    etc = tmp_path / 'etc_ssh'
    etc.mkdir()
    before = 'KexAlgorithms curve25519-sha256\nPermitRootLogin yes\n'
    (etc / 'sshd_config').write_text(before)
    d = _bin(tmp_path, OPENSSH_10)
    _restart_fails_once(d, tmp_path)
    script = XcpngManager._CIS_CHECKS['ssh_crypto']['apply']
    p = subprocess.run(['bash', '-c', script.replace('/etc/ssh/', shlex.quote(f'{etc}/'))], capture_output=True,
                       text=True, timeout=30, env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))
    assert p.returncode == 1 and 'DONE' not in p.stdout, (p.stdout, p.stderr)
    assert 'the previous config is back and sshd runs with it' in p.stdout
    assert (etc / 'sshd_config').read_text() == before
