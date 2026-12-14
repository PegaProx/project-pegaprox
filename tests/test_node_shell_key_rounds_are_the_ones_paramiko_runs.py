"""The cap on the bcrypt rounds of the node shell's key login holds for what paramiko runs.

An encrypted OpenSSH key names its own bcrypt rounds, and _shell_private_key refuses one
with more than _SHELL_KEY_MAX_ROUNDS before paramiko sees it: each key parse holds a
thread of gevent's threadpool (the DNS resolver and the off-hub reads share it) for as
long as the rounds take, about 12 ms each.

The rounds were read from the text between the first BEGIN marker found anywhere and the
first END marker. paramiko finds the key its own way: the first line that starts with the
marker, for Ed25519 everything from the second line on with "Name: value" header lines
skipped, and no END line needed. A decoy line, a header line or a missing END line made
the two read different blocks, and paramiko ran the rounds of a key that was never
checked, once per key class.

The block that is read is now the only text paramiko gets, written out again, and an
OpenSSH key that cannot be read is refused rather than handed on. Keys as ssh-keygen
writes them, also pasted with Windows line ends, still log in.

bcrypt.kdf is wrapped by a recorder: rounds above the cap are recorded and refused at once
instead of being spent, the rest run as before.
"""
import base64
import struct

import bcrypt
import pytest

import pegaprox.api.vms as vms
from test_node_shell_login_and_output import KEY_ERROR, _Page, _run, _login, node  # noqa: F401

ROUNDS = 1_000_000          # about three hours of one thread per key class
BEGIN, END = '-----BEGIN OPENSSH PRIVATE KEY-----', '-----END OPENSSH PRIVATE KEY-----'


def _blob_with_rounds(rounds, passphrase='pw'):
    """The decoded blob of an encrypted OpenSSH ed25519 key whose kdf options name `rounds`."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    text = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
        serialization.BestAvailableEncryption(passphrase.encode())).decode()
    blob = bytearray(base64.b64decode(''.join(text.split(BEGIN)[1].split(END)[0].split())))
    pos = len(b'openssh-key-v1\x00')

    def skip():
        nonlocal pos
        n = struct.unpack('>I', blob[pos:pos + 4])[0]
        pos += 4 + n
        return pos - n
    skip()                                   # cipher
    skip()                                   # kdf name
    opts = skip()                            # kdf options: string salt, uint32 rounds
    salt_len = struct.unpack('>I', blob[opts:opts + 4])[0]
    at = opts + 4 + salt_len
    blob[at:at + 4] = struct.pack('>I', rounds)
    return bytes(blob)


def _body(blob):
    b64 = base64.b64encode(blob).decode()
    return '\n'.join(b64[i:i + 70] for i in range(0, len(b64), 70))


def _key_with_rounds(rounds, passphrase='pw'):
    return f'{BEGIN}\n{_body(_blob_with_rounds(rounds, passphrase))}\n{END}\n'


@pytest.fixture
def kdf_calls(monkeypatch):
    calls = []
    real = bcrypt.kdf

    def recorder(password, salt, desired_key_bytes, rounds, ignore_few_rounds=False):
        calls.append(rounds)
        if rounds > vms._SHELL_KEY_MAX_ROUNDS:
            raise ValueError('recorded, not run')
        return real(password, salt, desired_key_bytes, rounds, ignore_few_rounds=ignore_few_rounds)
    monkeypatch.setattr(bcrypt, 'kdf', recorder)
    return calls


def _over_the_cap(calls):
    return [r for r in calls if r > vms._SHELL_KEY_MAX_ROUNDS]


def test_a_key_with_too_many_rounds_is_refused_before_any_round_runs(api, seed, node, kdf_calls):
    page = _run(api, seed, _Page(_login(username='root', privateKey=_key_with_rounds(ROUNDS),
                                        password='pw')))
    assert kdf_calls == []
    assert node.logins == []
    assert page.errors() == [KEY_ERROR], page.sent


def test_a_decoy_line_does_not_get_the_rounds_past_the_cap(api, seed, node, kdf_calls):
    """The decoy holds both markers on one line that paramiko does not take for the key."""
    decoy = f'x {BEGIN}!{END}\n' + _key_with_rounds(ROUNDS)
    page = _run(api, seed, _Page(_login(username='root', privateKey=decoy, password='pw')))
    assert _over_the_cap(kdf_calls) == [], (
        f'bcrypt was asked for {_over_the_cap(kdf_calls)} rounds (cap {vms._SHELL_KEY_MAX_ROUNDS})')
    assert node.logins == []
    assert page.errors() == [KEY_ERROR], page.sent


def test_a_header_line_paramiko_skips_does_not_hide_the_rounds_it_runs(api, seed, node, kdf_calls):
    """The Ed25519 reader skips a "Name: value" line after BEGIN. As its name, a key with few
    rounds; under it, the key with a million. The checked rounds are the ones that run."""
    low = _blob_with_rounds(16)
    low += b'\x00' * (-len(low) % 3)           # whole base64 groups, so the two decode back to back
    header = base64.b64encode(low).decode() + ': '
    text = f'{BEGIN}\n{header}\n{_body(_blob_with_rounds(ROUNDS))}\n{END}\n'
    _run(api, seed, _Page(_login(username='root', privateKey=text, password='pw')))
    assert _over_the_cap(kdf_calls) == [], (
        f'bcrypt was asked for {_over_the_cap(kdf_calls)} rounds (cap {vms._SHELL_KEY_MAX_ROUNDS})')


def test_a_key_without_its_end_line_is_refused(api, seed, node, kdf_calls):
    """paramiko reads up to the last line when END is missing; the key is not handed on."""
    text = f'{BEGIN}\n{_body(_blob_with_rounds(ROUNDS))}\nend of paste\n'
    page = _run(api, seed, _Page(_login(username='root', privateKey=text, password='pw')))
    assert _over_the_cap(kdf_calls) == [], (
        f'bcrypt was asked for {_over_the_cap(kdf_calls)} rounds (cap {vms._SHELL_KEY_MAX_ROUNDS})')
    assert node.logins == []
    assert page.errors() == [KEY_ERROR], page.sent


@pytest.mark.parametrize('newline', ['\n', '\r\n'], ids=['unix', 'windows'])
def test_an_encrypted_key_as_ssh_keygen_writes_it_still_logs_in(api, seed, node, kdf_calls, newline):
    """Control: a key with the default 16 rounds is unlocked by its passphrase and used."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    private = ed25519.Ed25519PrivateKey.generate()
    text = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                 serialization.BestAvailableEncryption(b'open-sesame')).decode()
    public = private.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH).decode().split()[1]
    page = _run(api, seed, _Page(_login(username='root', privateKey=text.replace('\n', newline),
                                        password='open-sesame')))
    assert [lg['pkey'].get_base64() for lg in node.logins] == [public], page.sent
    assert kdf_calls and _over_the_cap(kdf_calls) == []
