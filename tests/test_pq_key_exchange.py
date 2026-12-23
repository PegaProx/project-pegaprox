"""SSH to the nodes offers mlkem768x25519-sha256 first, and HTTPS keeps the groups of the host's
OpenSSL (utils/pq_kex.py).

A recording of today's SSH traffic to the nodes could be read once X25519 falls to a quantum
computer. OpenSSH 10 (Proxmox VE 9) offers the hybrid of RFC 10042 and prefers it; paramiko has
it since 5.1, which requirements.txt asks for.

  * paramiko offers it first, and two paramikos agree on it and log in over it
  * nothing in PegaProx takes it out of a Transport's list
  * the status names a paramiko without it and a cryptography without ML-KEM as the reason
  * HTTPS: OpenSSL 3.5 and newer counts as post-quantum, older ones and LibreSSL do not, nor
    does a Groups line of the OpenSSL configuration without the hybrid, or for the HTTPS
    PegaProx serves an ECDHParameters line; behind a reverse proxy it is up to that one; and
    nothing in PegaProx narrows the TLS groups
  * a Groups, Curves or ECDHParameters line whose list OpenSSL refuses leaves the groups before
    it, the list read the way the OpenSSL that runs reads it
  * the startup line names the HTTPS PegaProx serves, and the outgoing one as such

MK Dec 2026
"""
import os
import pathlib
import re
import socket
import ssl
import threading

import paramiko
import pytest
from paramiko.transport import Transport

from pegaprox.utils import pq_kex

ROOT = pathlib.Path(__file__).resolve().parents[1]
NATIVE = pq_kex.NAME in (getattr(Transport, '_kex_info', None) or {})
needs_hybrid = pytest.mark.skipif(not pq_kex.ssh_offers_pq()[0],
                                  reason='this paramiko or cryptography has no mlkem768x25519-sha256')


@pytest.fixture(scope='module')
def host_key(tmp_path_factory):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = tmp_path_factory.mktemp('hostkey') / 'host_ed25519'
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    return path


class _Server(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ('root', 'pw') else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'


def test_the_paramiko_requirements_txt_asks_for_has_it():
    line = next(ln for ln in (ROOT / 'requirements.txt').read_text().splitlines() if ln.startswith('paramiko'))
    assert line == 'paramiko>=5.1.0'


@needs_hybrid
def test_paramiko_offers_it_first(monkeypatch):
    assert Transport._preferred_kex[0] == pq_kex.NAME
    assert pq_kex.key_exchange_status()['ssh'] == {'post_quantum': True, 'method': pq_kex.NAME, 'reason': '',
                                                   'reason_code': '', 'reason_args': {}}


@needs_hybrid
def test_two_paramikos_agree_on_it_and_log_in_over_it(host_key, monkeypatch):
    kex_cls = Transport._kex_info[pq_kex.NAME]
    ran = []
    plain = kex_cls.start_kex
    monkeypatch.setattr(kex_cls, 'start_kex', lambda self: (ran.append(self.transport.server_mode), plain(self))[1])
    a, b = socket.socketpair()
    server = Transport(b)
    server.add_server_key(paramiko.Ed25519Key.from_private_key_file(str(host_key)))
    threading.Thread(target=lambda: server.start_server(server=_Server()), daemon=True).start()
    client = Transport(a)
    try:
        client.start_client(timeout=10)
        client.auth_password('root', 'pw')
        assert client.is_authenticated() and sorted(ran) == [False, True]
    finally:
        client.close()
        server.close()


def test_nothing_in_pegaprox_takes_it_out_of_a_transport():
    # disabled_algorithms or a kex list of its own would drop it; the one list PegaProx sets
    # (the ESXi legacy additions in utils/ssh.py) keeps the Transport's own list in front
    hits = []
    for p in sorted((ROOT / 'pegaprox').rglob('*.py')):
        for n, line in enumerate(p.read_text(errors='replace').splitlines(), 1):
            m = re.search(r'\.kex\s*=\s*(\S+)', line)
            if re.search(r'disabled_algorithms|_preferred_kex\s*=(?!=)', line) or \
                    (m and not m.group(1).startswith(('merged_kex', 'existing_kex'))):
                hits.append(f'{p.relative_to(ROOT)}:{n}: {line.strip()}')
    assert hits == []
    ssh = (ROOT / 'pegaprox/utils/ssh.py').read_text()
    assert 'merged_kex = existing_kex + tuple(k for k in esxi_kex if k not in existing_kex)' in ssh


def test_a_paramiko_without_it_is_named(monkeypatch):
    monkeypatch.setattr(Transport, '_kex_info', {k: v for k, v in Transport._kex_info.items() if k != pq_kex.NAME})
    monkeypatch.setattr(paramiko, '__version__', '4.0.0')
    assert pq_kex.key_exchange_status()['ssh'] == {
        'post_quantum': False, 'method': None,
        'reason': 'paramiko 4.0.0 has no mlkem768x25519-sha256; it takes paramiko 5.1 or newer',
        'reason_code': 'paramiko_old', 'reason_args': {'version': '4.0.0'}}


def test_a_cryptography_without_ml_kem_is_named(monkeypatch):
    # paramiko 5.1 leaves it out of its list then (Debian 13 has cryptography 43)
    import cryptography
    monkeypatch.setattr(Transport, '_kex_info', dict(Transport._kex_info, **{pq_kex.NAME: object}))
    monkeypatch.setattr(Transport, '_preferred_kex', tuple(k for k in Transport._preferred_kex if k != pq_kex.NAME))
    monkeypatch.setattr(cryptography, '__version__', '43.0.0')
    ssh = pq_kex.key_exchange_status()['ssh']
    assert ssh == {'post_quantum': False, 'method': None, 'reason': 'python cryptography 43.0.0 has no ML-KEM-768',
                   'reason_code': 'no_mlkem', 'reason_args': {'version': '43.0.0'}}


@pytest.mark.parametrize('version, info, pq', [
    ('OpenSSL 3.0.13 30 Jan 2024', (3, 0, 13, 0, 0), False),
    ('OpenSSL 3.4.1 11 Feb 2025', (3, 4, 1, 0, 0), False),
    ('OpenSSL 3.5.0 8 Apr 2025', (3, 5, 0, 0, 0), True),
    ('OpenSSL 4.0.1 9 Jun 2026', (4, 0, 1, 0, 0), True),
    ('LibreSSL 4.1.0', (4, 1, 0, 0, 0), False),
])
def test_https_counts_openssl_3_5_and_newer(monkeypatch, tmp_path, version, info, pq):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', version)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', info)
    status = pq_kex.key_exchange_status()
    https = status['https']
    assert https == status['https_out']
    assert https['post_quantum'] is pq and https['library'] == version
    assert https['group'] == ('X25519MLKEM768' if pq else None)
    assert (https['reason'] == '') is pq
    if not pq:
        assert https['reason'] == f'{version} has no ML-KEM; it takes OpenSSL 3.5 or newer'
        assert (https['reason_code'], https['reason_args']) == ('openssl_old', {'library': version})


@pytest.fixture
def openssl_3_5(monkeypatch):
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', 'OpenSSL 3.5.6 7 Apr 2026')
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', (3, 5, 6, 0, 0))


@pytest.mark.parametrize('groups, pq', [
    ('X25519:secp256r1:secp384r1', False),
    ('?*X25519MLKEM768 / ?*X25519:?secp256r1', True),
    ('DEFAULT:-secp521r1', True),
    ('DEFAULT:-X25519MLKEM768', False),
    ('?*X25519MLKEM768:-X25519MLKEM768', False),
    (None, True),
    # 3.5 goes from left to right, and a later name puts it back (3.5.9 offered it)
    ('-X25519MLKEM768:X25519MLKEM768', True),
    ('DEFAULT:-X25519MLKEM768:?X25519MLKEM768', True),
    # a ?name with a blank or a comma in it is one name 3.5 has not; 3.5.9 was left with no
    # group at all
    ('?X25519MLKEM768 X25519', False),
    ('?X25519MLKEM768,X25519', False),
], ids=['classical list', 'with the hybrid', 'the default list', 'the default without it', 'named then taken out',
        'no groups line', 'taken out then named', 'the default without it then named', 'a ?name with a blank',
        'a ?name with a comma'])
def test_a_groups_line_of_the_openssl_configuration_counts(openssl_3_5, monkeypatch, tmp_path,
                                                            groups, pq):
    # the line sits in a file the main configuration includes, as a distribution would place it
    (tmp_path / 'conf.d').mkdir()
    main = tmp_path / 'openssl.cnf'
    main.write_text(f'openssl_conf = init\n.include {tmp_path / "conf.d"}\n[init]\nssl_conf = ssl_sect\n')
    (tmp_path / 'conf.d' / 'tls.cnf').write_text(
        '[ssl_sect]\nsystem_default = sys\n[sys]\n# Groups = X25519\n' + (f'Groups = {groups}\n' if groups else ''))
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    pq_now, why, (code, args) = pq_kex.tls_offers_pq()
    assert pq_now is pq
    if not pq:
        cnf = str(tmp_path / 'conf.d' / 'tls.cnf')
        assert why == f'{cnf} sets the TLS groups to {groups}, without X25519MLKEM768'
        assert (code, args) == ('groups_config', {'file': cnf, 'groups': groups})


@pytest.mark.parametrize('how', ['OPENSSL_CONF_INCLUDE', 'includedir pragma', 'working directory'])
def test_a_relative_include_is_read_where_openssl_reads_it(openssl_3_5, monkeypatch, tmp_path, how):
    # config(5): OPENSSL_CONF_INCLUDE goes before a relative path, else the includedir pragma,
    # else it is the working directory's; never the directory of the file that includes it
    base, conf = tmp_path / 'base', tmp_path / 'etc'
    for d in (base, conf):
        (d / 'conf.d').mkdir(parents=True)
    (base / 'conf.d' / 'tls.cnf').write_text('[sys]\nGroups = X25519:secp256r1\n')
    (conf / 'conf.d' / 'tls.cnf').write_text('[sys]\nGroups = X25519MLKEM768\n')
    pragma = f'.pragma includedir:{base}\n' if how == 'includedir pragma' else ''
    (conf / 'openssl.cnf').write_text(f'{pragma}{CHAIN}.include conf.d\n')
    monkeypatch.setenv('OPENSSL_CONF', str(conf / 'openssl.cnf'))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    if how == 'OPENSSL_CONF_INCLUDE':
        monkeypatch.setenv('OPENSSL_CONF_INCLUDE', str(base))
    monkeypatch.chdir(base if how == 'working directory' else tmp_path)
    assert pq_kex.tls_offers_pq()[:2] == (False, f'{base / "conf.d" / "tls.cnf"} sets the TLS groups to '
                                                 f'X25519:secp256r1, without X25519MLKEM768')


# the section chain OpenSSL applies to every SSL_CTX: openssl_conf -> ssl_conf -> system_default
CHAIN = 'openssl_conf = init\n[init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys\n'

# name -> (openssl.cnf, other files under the same directory {d}, the line that applies: None
# for none, else (file, value)); classical groups only, so the OpenSSL of any runner takes them
CONFIGS = {
    'groups-in-another-section-only': (CHAIN + '[sys]\nMinProtocol = TLSv1.2\n[app]\nGroups = secp384r1\n', {}, None),
    'groups-in-another-section-first': ('openssl_conf = init\n[app]\nGroups = X25519\n[init]\nssl_conf = ssl_sect\n'
                                        '[ssl_sect]\nsystem_default = sys\n[sys]\nGroups = secp384r1\n', {},
                                        ('openssl.cnf', 'secp384r1')),
    'the-later-key-wins': (CHAIN + '[sys]\nGroups = X25519\nGroups = secp384r1\n', {}, ('openssl.cnf', 'secp384r1')),
    'a-section-opened-again': (CHAIN + '[sys]\nGroups = secp384r1\n[sys]\nGroups = X25519\n', {},
                               ('openssl.cnf', 'X25519')),
    'an-include-where-it-stands': (CHAIN + '[sys]\nGroups = X25519\n.include {d}/late.cnf\n',
                                   {'late.cnf': '[sys]\nGroups = secp384r1\n'}, ('late.cnf', 'secp384r1')),
    'the-section-carried-across-an-include': (CHAIN + '[sys]\nGroups = X25519:secp384r1\n.include {d}/other.cnf\n'
                                              'Groups = secp384r1\n', {'other.cnf': '[other]\nx = y\n'},
                                              ('openssl.cnf', 'X25519:secp384r1')),
    'a-directory-gives-its-cnf-files-only': (CHAIN + '[sys]\nMinProtocol = TLSv1.2\n.include {d}/conf.d\n',
                                             {'conf.d/tls.txt': '[sys]\nGroups = secp384r1\n'}, None),
    'curves-in-any-case': (CHAIN + '[sys]\ncurves = secp384r1\n', {}, ('openssl.cnf', 'secp384r1')),
    'a-key-for-another-section': ('openssl_conf = init\nsys::Groups = secp384r1\n[init]\nssl_conf = ssl_sect\n'
                                  '[ssl_sect]\nsystem_default = sys\n', {}, ('openssl.cnf', 'secp384r1')),
    'a-continued-line': (CHAIN + '[sys]\nGroups = X25519:\\\nsecp384r1 # X25519 alone\n', {},
                         ('openssl.cnf', 'X25519:secp384r1')),
    'no-openssl-conf-line': ('[sys]\nGroups = secp384r1\n', {}, None),
    # conf_def.c takes the value of .include and .pragma after the whole name: more name characters
    # after the word are part of it, and a path glued to the word is the name, with no value
    'an-include-with-more-name': (CHAIN + '[sys]\nGroups = X25519\n.includex = {d}/late.cnf\n',
                                  {'late.cnf': '[sys]\nGroups = secp384r1\n'}, ('late.cnf', 'secp384r1')),
    'an-include-glued-to-its-path': (CHAIN + '[sys]\nGroups = secp384r1\n.include{d}/late.cnf\n',
                                     {'late.cnf': '[sys]\nGroups = X25519\n'}, ('openssl.cnf', 'secp384r1')),
    'a-pragma-with-more-name': (CHAIN + '[sys]\nGroups = X25519\n.pragmax = includedir:{d}\n.include late.cnf\n',
                                {'late.cnf': '[sys]\nGroups = secp384r1\n'}, ('late.cnf', 'secp384r1')),
    # module_find() cuts a module key at its last dot and takes what is left as the start of a
    # module's name
    'a-module-key-cut-at-its-last-dot': ('openssl_conf = init\n[init]\nssl_conf.a.b = ssl_sect\n[ssl_sect]\n'
                                         'system_default = sys\n[sys]\nGroups = secp384r1\n', {}, None),
    'a-module-key-that-starts-the-name': ('openssl_conf = init\n[init]\nssl = ssl_sect\n[ssl_sect]\n'
                                          'system_default = sys\n[sys]\nGroups = secp384r1\n', {},
                                          ('openssl.cnf', 'secp384r1')),
    # a server takes ECDHParameters as a Groups line of one group where it stands; 'automatic'
    # sets nothing, and a list fails the command, so the groups before it stay
    'ecdhparameters-alone': (CHAIN + '[sys]\nECDHParameters = secp384r1\n', {}, ('openssl.cnf', 'secp384r1')),
    'ecdhparameters-after-groups': (CHAIN + '[sys]\nGroups = X25519:secp384r1\nECDHParameters = secp384r1\n', {},
                                    ('openssl.cnf', 'secp384r1')),
    'ecdhparameters-in-any-case': (CHAIN + '[sys]\necdhparameters = secp384r1\n', {}, ('openssl.cnf', 'secp384r1')),
    'groups-after-ecdhparameters': (CHAIN + '[sys]\nECDHParameters = secp384r1\nGroups = X25519\n', {},
                                    ('openssl.cnf', 'X25519')),
    'ecdhparameters-automatic': (CHAIN + '[sys]\nCurves = X25519\nECDHParameters = +automatic\n', {},
                                 ('openssl.cnf', 'X25519')),
    'ecdhparameters-automatic-alone': (CHAIN + '[sys]\nECDHParameters = Automatic\n', {}, None),
    'ecdhparameters-a-list': (CHAIN + '[sys]\nGroups = secp384r1\nECDHParameters = X25519:secp256r1\n', {},
                              ('openssl.cnf', 'secp384r1')),
    # a list OpenSSL refuses fails its command, and the groups before it stay: X25519 among them,
    # so that taking the refused one would read as no X25519
    'ecdhparameters-auto': (CHAIN + '[sys]\nGroups = X25519:secp384r1\nECDHParameters = auto\n', {},
                            ('openssl.cnf', 'X25519:secp384r1')),
    'ecdhparameters-unknown': (CHAIN + '[sys]\nGroups = X25519:secp384r1\nECDHParameters = X25519Kyber768Draft00\n',
                               {}, ('openssl.cnf', 'X25519:secp384r1')),
    'ecdhparameters-empty': (CHAIN + '[sys]\nGroups = X25519:secp384r1\nECDHParameters =\n', {},
                             ('openssl.cnf', 'X25519:secp384r1')),
    'ecdhparameters-two-names': (CHAIN + '[sys]\nGroups = X25519:secp384r1\nECDHParameters = secp384r1 X25519\n', {},
                                 ('openssl.cnf', 'X25519:secp384r1')),
    'ecdhparameters-refused-alone': (CHAIN + '[sys]\nECDHParameters = auto\n', {}, None),
    'groups-auto': (CHAIN + '[sys]\nCurves = X25519:secp384r1\nGroups = auto\n', {},
                    ('openssl.cnf', 'X25519:secp384r1')),
    'groups-unknown': (CHAIN + '[sys]\nCurves = X25519:secp384r1\nGroups = X25519Kyber768Draft00:secp384r1\n', {},
                       ('openssl.cnf', 'X25519:secp384r1')),
    'groups-empty': (CHAIN + '[sys]\nCurves = X25519:secp384r1\nGroups =\n', {}, ('openssl.cnf', 'X25519:secp384r1')),
    'groups-two-names': (CHAIN + '[sys]\nCurves = X25519:secp384r1\nGroups = secp384r1 X25519\n', {},
                         ('openssl.cnf', 'X25519:secp384r1')),
    'curves-refused-after-groups': (CHAIN + '[sys]\nGroups = X25519\nCurves = secp384r1:\n', {},
                                    ('openssl.cnf', 'X25519')),
    # 3.0 refuses a group named twice, under any of its names
    'groups-a-group-named-twice': (CHAIN + '[sys]\nCurves = X25519:secp384r1\nGroups = secp384r1:P-384\n', {},
                                   ('openssl.cnf', 'X25519:secp384r1')),
}

# what a client context takes where it differs from a server: it never runs ECDHParameters
CLIENT = {'ecdhparameters-alone': None, 'ecdhparameters-after-groups': ('openssl.cnf', 'X25519:secp384r1'),
          'ecdhparameters-in-any-case': None}
# where OpenSSL 3.5 and newer differ from 3.0 (measured with 3.5.9): an empty list is taken, and
# leaves no group at all; a group named twice is taken once
NEWER = {('ecdhparameters-empty', 'server'): ('openssl.cnf', ''), ('groups-empty', 'server'): ('openssl.cnf', ''),
         ('groups-empty', 'client'): ('openssl.cnf', ''),
         ('groups-a-group-named-twice', 'server'): ('openssl.cnf', 'secp384r1:P-384'),
         ('groups-a-group-named-twice', 'client'): ('openssl.cnf', 'secp384r1:P-384')}


def _config(tmp_path, name, side='server'):
    main, others, want = CONFIGS[name]
    if side == 'client':
        want = CLIENT.get(name, want)
    if tuple(ssl.OPENSSL_VERSION_INFO[:2]) >= (3, 5):
        want = NEWER.get((name, side), want)
    for rel, text in others.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    (tmp_path / 'openssl.cnf').write_text(main.replace('{d}', str(tmp_path)))
    return str(tmp_path / 'openssl.cnf'), want and (str(tmp_path / want[0]), want[1])


@pytest.mark.parametrize('side', ['server', 'client'])
@pytest.mark.parametrize('name', sorted(CONFIGS))
def test_the_groups_line_is_the_one_openssl_applies(monkeypatch, tmp_path, name, side):
    path, want = _config(tmp_path, name, side)
    monkeypatch.setenv('OPENSSL_CONF', path)
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    assert pq_kex._openssl_config_groups(server=side == 'server') == want


# OpenSSL 3.5 reads a list in its own way (no regard to case, tuples, ?, *, -, DEFAULT, an
# empty list taken); each answer was measured with 3.5.9, the earlier groups secp384r1
@pytest.mark.parametrize('line, taken', [
    ('Groups = SECP256R1', True),
    ('Groups =', True),
    ('Groups = ?X25519Kyber768Draft00', True),
    ('Groups = X25519MLKEM768 / X25519:?secp256r1', True),
    ('Groups = -?X25519Kyber768Draft00:DEFAULT', True),
    ('Groups = DEFAULT:-X25519Kyber768Draft00', False),
    ('Groups = ?*?X25519', False),
    ('Groups = ?DEFAULT', False),
    ('Groups = X25519:', False),
    ('Groups = X25519//secp256r1', False),
    ('Groups = X448MLKEM1024', False),
    ('ECDHParameters = DEFAULT', True),
    ('ECDHParameters = X25519MLKEM768', True),
    ('ECDHParameters = secp256r1 X25519', False),
    # more than 4 key shares fail the list. A group asks for one where it first comes in,
    # under any of its names; '-' takes it back, a ?name OpenSSL has not adds none, and
    # DEFAULT brings two
    ('Groups = *X25519MLKEM768:*X25519:*secp384r1:*secp256r1:*X448', False),
    ('Groups = *X25519MLKEM768:*X25519:*secp384r1:*secp256r1:*X448:-X448', True),
    ('Groups = *P-256:*secp256r1:*prime256v1:*X25519:*X448:*X25519MLKEM768', True),
    ('Groups = X25519:*X25519:*secp256r1:*X448:*secp384r1:*secp521r1', True),
    ('Groups = ?*X25519Kyber768Draft00:*X25519:*secp256r1:*X448:*secp521r1', True),
    ('Groups = DEFAULT:*X448:*secp384r1:*secp521r1', True),
    ('Groups = DEFAULT:*brainpoolP256r1tls13:*brainpoolP384r1tls13:*brainpoolP512r1tls13', False),
    ('ECDHParameters = *X25519MLKEM768/*X25519/*secp384r1/*secp256r1/*X448', False),
])
def test_openssl_3_5_takes_a_list_as_it_reads_it(openssl_3_5, monkeypatch, tmp_path, line, taken):
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + f'[sys]\nCurves = secp384r1\n{line}\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    assert pq_kex._openssl_config_groups() == (str(main), line.partition('=')[2].strip() if taken else 'secp384r1')


@pytest.mark.parametrize('line', ['Groups = *X25519MLKEM768:*X25519:*secp384r1:*secp256r1:*X448',
                                  'ECDHParameters = *X25519MLKEM768/*X25519/*secp384r1/*secp256r1/*X448'])
def test_a_list_with_more_than_four_key_shares_is_not_the_one_reported(openssl_3_5, monkeypatch, tmp_path, line):
    # 3.5 refuses it whole ("To many keyshares requested"), and secp384r1 stays: in a handshake
    # with 3.5.9 the side it narrows took secp384r1 alone, not the hybrid it names
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + f'[sys]\nCurves = secp384r1\n{line}\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    assert pq_kex.tls_offers_pq() == (False, f'{main} sets the TLS groups to secp384r1, without X25519MLKEM768',
                                      ('groups_config', {'file': str(main), 'groups': 'secp384r1'}))


def test_a_group_name_a_loaded_provider_may_have_cannot_be_told(openssl_3_5, monkeypatch, tmp_path):
    # oqsprovider and the like bring groups of their own: a name OpenSSL has not may be one of
    # theirs, and the line be the one that applies
    main = tmp_path / 'openssl.cnf'
    providers = '[prov]\ndefault = dflt\noqsprovider = oqs\n[dflt]\nactivate = 1\n[oqs]\nactivate = 1\n'
    main.write_text('openssl_conf = init\n[init]\nproviders = prov\nssl_conf = ssl_sect\n[ssl_sect]\n'
                    'system_default = sys\n[sys]\nGroups = X25519MLKEM768\nCurves = p384_mlkem1024\n' + providers)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    assert pq_kex.tls_offers_pq()[0] is None
    assert pq_kex.key_exchange_status()['https']['reason_code'] == 'groups_unknown'
    # OpenSSL's own providers alone: it refuses the name, and the line before stays
    main.write_text(main.read_text().replace('oqsprovider = oqs\n', 'legacy = oqs\n'))
    assert pq_kex._openssl_config_groups() == (str(main), 'X25519MLKEM768')
    assert pq_kex.tls_offers_pq()[0] is True
    # one of theirs from a module file, whatever its name
    main.write_text(main.read_text().replace('[oqs]\nactivate = 1\n', '[oqs]\nmodule = /usr/lib/oqs.so\n'))
    assert pq_kex.tls_offers_pq()[0] is None


@pytest.mark.parametrize('version, info', [('OpenSSL 3.6.0 1 Oct 2025', (3, 6, 0, 0, 0)),
                                           ('OpenSSL 4.0.1 9 Jun 2026', (4, 0, 1, 0, 0))])
def test_a_group_name_a_newer_openssl_may_have_cannot_be_told(monkeypatch, tmp_path, version, info):
    # the names are those of 3.5.9: a newer OpenSSL may take a classical line that names one
    # 3.5 has not, and then the hybrid of the line before is gone
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', version)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', info)
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + '[sys]\nGroups = X25519MLKEM768\nGroups = secp384r1:curveSM2\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    line = len((CHAIN + '[sys]\nGroups = X25519MLKEM768\n').splitlines()) + 1
    assert pq_kex.tls_offers_pq() == (
        None, f'whether {main} keeps X25519MLKEM768 cannot be told: line {line} names a group OpenSSL 3.5 '
              f'has not, and {version} may have it', ('groups_unknown', {'file': str(main)}))
    assert pq_kex.key_exchange_status()['https']['post_quantum'] is None
    # 3.5 refuses that line, and the one before applies
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', 'OpenSSL 3.5.9 29 Sep 2026')
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', (3, 5, 9, 0, 0))
    assert pq_kex.tls_offers_pq() == (True, '', ('', {}))
    # a list written the way 3.5 never takes it stays refused on a newer one
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', version)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', info)
    main.write_text(CHAIN + '[sys]\nGroups = X25519MLKEM768\nGroups = secp384r1:\n')
    assert pq_kex.tls_offers_pq() == (True, '', ('', {}))


def test_ecdhparameters_narrows_the_https_pegaprox_serves_not_the_one_it_calls(openssl_3_5, monkeypatch, tmp_path):
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + '[sys]\nGroups = X25519MLKEM768:X25519\nECDHParameters = secp384r1\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    status = pq_kex.key_exchange_status()
    assert status['https']['post_quantum'] is False and status['https']['reason'] == \
        f'{main} sets the TLS groups to secp384r1, without X25519MLKEM768'
    assert status['https_out']['post_quantum'] is True and status['https_out']['reason'] == ''


def test_the_startup_line_names_the_https_pegaprox_serves_and_the_outgoing_one_as_such(openssl_3_5, monkeypatch,
                                                                                        tmp_path):
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + '[sys]\nGroups = X25519MLKEM768:X25519\nECDHParameters = secp384r1\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    lines = pq_kex.startup_lines(pq_kex.key_exchange_status())
    assert [ln for ln in lines if 'HTTPS' in ln] == [
        f'  ⚠ HTTPS key exchange classical only - {main} sets the TLS groups to secp384r1, without X25519MLKEM768',
        '  ✓ Outgoing HTTPS key exchange X25519MLKEM768 (post-quantum hybrid, OpenSSL 3.5.6 7 Apr 2026)']
    # one line where the two are the same
    main.write_text(CHAIN + '[sys]\nGroups = X25519MLKEM768:X25519\n')
    lines = pq_kex.startup_lines(pq_kex.key_exchange_status())
    assert [ln for ln in lines if 'HTTPS' in ln] == [
        '  ✓ HTTPS key exchange X25519MLKEM768 (post-quantum hybrid, OpenSSL 3.5.6 7 Apr 2026)']
    # and these are the lines app.py prints, nothing of its own
    src = (ROOT / 'pegaprox' / 'app.py').read_text()
    assert re.search(r'\n( +)for (\w+) in startup_lines\(_kx\):\n\1    print\(\2\)\n', src)
    assert "_kx['" not in src and 'HTTPS key exchange' not in src


def test_an_include_glued_to_its_path_reads_no_directory(monkeypatch, tmp_path):
    # the name is all of it and the value empty: stat("") finds nothing, so nothing is read,
    # least of all the working directory with its .cnf files
    (tmp_path / 'etc').mkdir()
    (tmp_path / 'late.cnf').write_text('[sys]\nGroups = X25519\n')
    main = tmp_path / 'etc' / 'openssl.cnf'
    main.write_text(CHAIN + f'[sys]\nGroups = secp384r1\n.include{tmp_path}/late.cnf\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    assert pq_kex._openssl_config_groups() == (str(main), 'secp384r1')


def test_a_groups_line_in_another_section_first_is_not_the_one_reported(openssl_3_5, monkeypatch, tmp_path):
    main = tmp_path / 'openssl.cnf'
    main.write_text('openssl_conf = init\n[app]\nGroups = X25519MLKEM768:X25519\n[init]\nssl_conf = ssl_sect\n'
                    '[ssl_sect]\nsystem_default = sys\n[sys]\nGroups = X25519:secp256r1\n')
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    assert pq_kex.tls_offers_pq() == (False, f'{main} sets the TLS groups to X25519:secp256r1, without X25519MLKEM768',
                                      ('groups_config', {'file': str(main), 'groups': 'X25519:secp256r1'}))
    # and one that narrows outside the chain narrows nothing
    main.write_text(CHAIN + '[sys]\nMinProtocol = TLSv1.2\n[app]\nGroups = X25519:secp256r1\n')
    assert pq_kex.tls_offers_pq()[0] is True


@pytest.mark.parametrize('text', [
    CHAIN + '[sys]\nGroups = X25519MLKEM768\nthis line has no equal sign\n',
    CHAIN + '[sys]\nGroups = X25519MLKEM768\n[ca]\ndir = $nothing_set/ca\n',
    CHAIN + '[sys]\nGroups = "X25519:secp256r1"\n',
    CHAIN + '[sys\nGroups = X25519:secp256r1\n',
], ids=['a-line-openssl-refuses', 'a-variable-with-no-value', 'a-quoted-value', 'an-unclosed-section'])
def test_a_configuration_it_cannot_read_as_openssl_does_is_unknown(openssl_3_5, monkeypatch, tmp_path, text):
    main = tmp_path / 'openssl.cnf'
    main.write_text(text)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    pq, why, (code, args) = pq_kex.tls_offers_pq()
    assert pq is None and why.startswith(f'whether {main} keeps X25519MLKEM768 cannot be told: ')
    assert (code, args) == ('groups_unknown', {'file': str(main)})
    https = pq_kex.key_exchange_status()['https']
    assert https['post_quantum'] is None and https['group'] is None and https['reason_code'] == 'groups_unknown'


@pytest.mark.parametrize('text, line', [
    (CHAIN + '[sys]\nGroups = X25519MLKEM768\n[pkcs11]\nPIN 271828-secret\n', 'OpenSSL refuses line'),
    (CHAIN + '[sys]\nGroups = "271828-secret"\n', 'the value on line'),
    (CHAIN + '[sys]\nGroups = X25519MLKEM768\n.pragma 271828-secret\n', 'the pragma on line'),
    (CHAIN + '[sys]\nGroups = X25519MLKEM768\n.include /etc/$271828-secret\n', 'the .include on line'),
    (CHAIN + '[sys]\nGroups = X25519MLKEM768\n[ca]\ndir = ${271828-secret\n', 'opens a variable'),
], ids=['refused-line', 'quoted-value', 'pragma', 'include', 'variable'])
def test_what_cannot_be_read_is_named_by_its_line_and_never_quoted(openssl_3_5, monkeypatch, tmp_path, text, line):
    """MK Dec 2026 - the reason goes into the startup log and the server settings: a line
    OpenSSL refuses can be one with a PIN in it."""
    main = tmp_path / 'openssl.cnf'
    main.write_text(text)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    pq, why, _code = pq_kex.tls_offers_pq()
    assert pq is None and line in why, why
    assert '271828' not in why, why
    status = pq_kex.key_exchange_status()
    assert '271828' not in repr(status) and not any('271828' in ln for ln in pq_kex.startup_lines(status))


@pytest.mark.parametrize('lines, cut', [
    ('MaxProtocol = TLSv1.2\n', 'TLSv1.2'),
    ('MaxProtocol = TLSv1.2\nmaxprotocol = TLSv1.3\n', None),
    ('MaxProtocol = None\n', None),
    ('MinProtocol = TLSv1.2\nMaxProtocol = TLSv1.3\n', None),
    ('Protocol = ALL,-TLSv1.3\n', 'no TLSv1.3'),
    ('Protocol = -ALL,+TLSv1.2,+TLSv1.3\n', None),
    ('Protocol = -TLSv1\n', None),
])
def test_a_configuration_without_tls_1_3_offers_no_hybrid(openssl_3_5, monkeypatch, tmp_path, lines, cut):
    """MK Dec 2026 - X25519MLKEM768 is a TLS 1.3 group: a MaxProtocol below it, or a Protocol
    list that takes it out, leaves it unused whatever the groups say."""
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + '[sys]\n' + lines)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    if cut is None:
        assert pq_kex.tls_offers_pq() == (True, '', ('', {}))
        return
    assert pq_kex.tls_offers_pq() == (
        False, f'{main} limits TLS to {cut}, and X25519MLKEM768 takes TLS 1.3',
        ('tls13_off', {'file': str(main), 'version': cut}))
    assert pq_kex.key_exchange_status()['https_out']['post_quantum'] is False


@pytest.mark.parametrize('line', ['MaxProtocol = TLSv1.4\n', 'Protocol = ALL,-TLSv9\n'])
def test_a_protocol_bound_it_does_not_know_cannot_be_told(openssl_3_5, monkeypatch, tmp_path, line):
    main = tmp_path / 'openssl.cnf'
    main.write_text(CHAIN + '[sys]\n' + line)
    monkeypatch.setenv('OPENSSL_CONF', str(main))
    monkeypatch.delenv('OPENSSL_CONF_INCLUDE', raising=False)
    assert pq_kex.tls_offers_pq()[0] is None


_PROBE = """
import ssl, sys
srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
srv.load_cert_chain(sys.argv[1], sys.argv[2])
cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
cli.check_hostname, cli.verify_mode = False, ssl.CERT_NONE
# the other end offers or takes X25519 alone: the side under test is left to the configuration
(cli if sys.argv[3] == 'server' else srv).set_ecdh_curve('X25519')
bios = [ssl.MemoryBIO() for _ in range(4)]
s = srv.wrap_bio(bios[0], bios[1], server_side=True)
c = cli.wrap_bio(bios[2], bios[3])
done = set()
for _ in range(20):
    for who, end in (('c', c), ('s', s)):
        if who not in done:
            try:
                end.do_handshake()
                done.add(who)
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                print('refused')
                sys.exit(0)
    bios[0].write(bios[3].read())
    bios[2].write(bios[1].read())
print('taken' if done == {'c', 's'} else 'stuck')
"""


@pytest.fixture(scope='module')
def tls_pair(tmp_path_factory):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    d = tmp_path_factory.mktemp('tls')
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'probe')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()) \
        .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)) \
        .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256())
    (d / 'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / 'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    (d / 'probe.py').write_text(_PROBE)
    return d


@pytest.mark.skipif(not ssl.OPENSSL_VERSION.startswith('OpenSSL 3'), reason='the probe reads an OpenSSL 3 configuration')
@pytest.mark.parametrize('side', ['server', 'client'])
@pytest.mark.parametrize('name', sorted(CONFIGS))
def test_openssl_itself_takes_x25519_exactly_where_the_line_read_allows_it(tls_pair, monkeypatch, tmp_path, name,
                                                                          side):
    # the property, not the reader's idea of it: a TLS server under that configuration, with
    # the OpenSSL of this host, takes a client that offers X25519 alone; a client under it gets
    # through to a server that takes X25519 alone
    import subprocess
    import sys
    path, want = _config(tmp_path, name, side)
    env = {k: v for k, v in os.environ.items() if not k.startswith('OPENSSL_')}
    env['OPENSSL_CONF'] = path
    out = subprocess.run([sys.executable, '-I', str(tls_pair / 'probe.py'), str(tls_pair / 'cert.pem'),
                          str(tls_pair / 'key.pem'), side], env=env, capture_output=True, text=True, timeout=60)
    took = out.stdout.strip()
    assert took in ('taken', 'refused'), out
    allowed = want is None or 'x25519' in want[1].lower().split(':')
    assert (took == 'taken') is allowed, (name, side, want, took)


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() == 0,
                    reason='root reads every directory; Windows has no mode 000 that keeps the owner out')
def test_an_include_directory_it_cannot_read_never_stops_it(openssl_3_5, monkeypatch, tmp_path):
    # the status runs at startup: an unreadable directory must not keep PegaProx from starting
    locked = tmp_path / 'locked'
    locked.mkdir()
    (tmp_path / 'openssl.cnf').write_text(f'.include {locked}\n')
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'openssl.cnf'))
    locked.chmod(0)
    try:
        assert pq_kex.tls_offers_pq()[0] is True
        assert pq_kex.key_exchange_status()['https']['post_quantum'] is True
    finally:
        locked.chmod(0o755)


def test_behind_a_reverse_proxy_the_served_https_is_up_to_it(openssl_3_5, monkeypatch, tmp_path):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    status = pq_kex.key_exchange_status(behind_proxy=True)
    assert status['https'] == {'post_quantum': None, 'group': None, 'library': None,
                               'reason': 'a reverse proxy in front serves HTTPS; what browsers get is up to it',
                               'reason_code': 'proxy', 'reason_args': {}}
    assert status['https_out']['post_quantum'] is True
    # both ways app.py takes to plain HTTP behind a proxy
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    assert pq_kex.behind_reverse_proxy({'reverse_proxy_enabled': True})
    assert not pq_kex.behind_reverse_proxy({'reverse_proxy_enabled': False})
    monkeypatch.setenv('PEGAPROX_BEHIND_PROXY', 'true')
    assert pq_kex.behind_reverse_proxy({})


def test_nothing_in_pegaprox_narrows_the_tls_groups():
    # the default groups of OpenSSL 3.5 put X25519MLKEM768 first; one set_ecdh_curve (or a
    # set_groups once Python has it) on any context would take it away there
    narrowing = re.compile(r'\.(set_ecdh_curve|set_groups|set1_groups)\s*\(')
    hits = [f'{p.relative_to(ROOT)}:{n}' for p in sorted((ROOT / 'pegaprox').rglob('*.py'))
            for n, line in enumerate(p.read_text(errors='replace').splitlines(), 1) if narrowing.search(line)]
    hits += [str(p.relative_to(ROOT)) for p in [ROOT / 'pegaprox_multi_cluster.py']
             if p.exists() and narrowing.search(p.read_text(errors='replace'))]
    assert hits == []


@pytest.fixture
def admin(api, db, seed):
    return api.as_user(seed.user('root', role='admin'))


def test_the_server_settings_tell_the_admin(admin, monkeypatch, tmp_path):
    monkeypatch.setenv('OPENSSL_CONF', str(tmp_path / 'none.cnf'))
    monkeypatch.delenv('PEGAPROX_BEHIND_PROXY', raising=False)
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION', 'OpenSSL 3.0.13 30 Jan 2024')
    monkeypatch.setattr(ssl, 'OPENSSL_VERSION_INFO', (3, 0, 13, 0, 0))
    r = admin.get('/api/settings/server')
    assert r.status_code == 200
    kx = r.get_json()['key_exchange']
    assert kx['https'] == {'post_quantum': False, 'group': None, 'library': 'OpenSSL 3.0.13 30 Jan 2024',
                           'reason': 'OpenSSL 3.0.13 30 Jan 2024 has no ML-KEM; it takes OpenSSL 3.5 or newer',
                           'reason_code': 'openssl_old', 'reason_args': {'library': 'OpenSSL 3.0.13 30 Jan 2024'}}
    assert kx['ssh']['post_quantum'] is pq_kex.ssh_offers_pq()[0]
    # behind a reverse proxy the served HTTPS is that one's
    from pegaprox.core.db import get_db
    get_db().save_server_setting('reverse_proxy_enabled', True)
    kx = admin.get('/api/settings/server').get_json()['key_exchange']
    assert kx['https']['post_quantum'] is None and kx['https_out']['post_quantum'] is False
