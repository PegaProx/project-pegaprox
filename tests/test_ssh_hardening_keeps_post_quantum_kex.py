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
  * the XCP-ng apply does the same

MK Dec 2026
"""
import os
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
        [ "$1" = "-Q" ] && [ "$2" = "kex" ] && exec cat {tmp_path / 'kex.txt'}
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


def _apply(tmp_path, script, kex, sshd_t_ok=True):
    """Run an apply script against a copy of /etc/ssh in tmp_path."""
    etc = tmp_path / 'etc_ssh'
    etc.mkdir()
    (etc / 'sshd_config').write_text('Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\n'
                                     'PermitRootLogin prohibit-password\n')
    d = _bin(tmp_path, kex, sshd_t_ok)
    p = subprocess.run(['bash', '-c', script.replace('/etc/ssh/', f'{etc}/')], capture_output=True, text=True,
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
def test_a_config_sshd_refuses_is_put_back(tmp_path, where):
    config = _apply(tmp_path, APPLIES[where], OPENSSH_10, sshd_t_ok=False)
    assert _kex_lines(config) == ['curve25519-sha256']


@pytest.mark.skipif(not os.path.exists('/usr/sbin/sshd') or not shutil.which('ssh'), reason='no OpenSSH here')
def test_the_line_for_this_hosts_openssh_passes_its_sshd(tmp_path):
    """The real thing: the list apply builds from this host's `ssh -Q kex` is one its sshd takes."""
    names = subprocess.run(['ssh', '-Q', 'kex'], capture_output=True, text=True).stdout.split()
    line = _kex_lines(_apply(tmp_path, APPLIES['pve'], names))[0]
    key = tmp_path / 'hostkey'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
    cfg = tmp_path / 'test_sshd_config'
    cfg.write_text(f'HostKey {key}\nKexAlgorithms {line}\n')
    p = subprocess.run(['/usr/sbin/sshd', '-t', '-f', str(cfg)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    # and one name it does not know is refused, which is why apply asks first
    cfg.write_text(f'HostKey {key}\nKexAlgorithms not-a-kex-pegaprox,{line}\n')
    assert subprocess.run(['/usr/sbin/sshd', '-t', '-f', str(cfg)], capture_output=True).returncode != 0


CHECK = PegaProxManager.CIS_CHECKS['ssh_crypto']['check']


def _check(tmp_path, kex, kexalgorithms):
    d = _bin(tmp_path, kex, kexalgorithms=kexalgorithms)
    p = subprocess.run(['bash', '-c', CHECK], capture_output=True, text=True, timeout=30,
                       env=dict(os.environ, PATH=f'{d}:{os.environ["PATH"]}'))
    return p.stdout.strip()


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
