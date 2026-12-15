"""cryptography 50.0.x carries four advisories (an Argon2 derivation with more than one lane
that can hang, an IP address taken as a DNS name by the server verifier, unauthenticated
plaintext left in the buffer of a failed AEAD decrypt_into, a slow load of a crafted DSA key);
51.0.0 is the first release without them. pyopenssl and fido2 cap cryptography from above, so
the floor of each must take the floor of cryptography, or `pip install -r` cannot resolve
on an index that holds only those releases.

MK Dec 2026
"""
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

REPO = Path(__file__).resolve().parent.parent

# what each release says of cryptography in its own metadata (PyPI, December 2026); the
# floor in requirements.txt must be one of these
PYOPENSSL_CRYPTOGRAPHY = {'26.4.0': '>=49.0.0,<51', '26.5.1': '>=49.0.0,<52'}
FIDO2_CRYPTOGRAPHY = {'2.2.1': '>=2.6,!=35,<52'}


def _requirements():
    found = {}
    for line in (REPO / 'requirements.txt').read_text().splitlines():
        line = line.split('#', 1)[0].strip()
        if line:
            req = Requirement(line)
            found[req.name.lower()] = req
    return found


def _floor(req):
    (low,) = [s.version for s in req.specifier if s.operator == '>=']
    return low


def test_no_cryptography_with_the_advisories_of_50():
    spec = _requirements()['cryptography'].specifier
    for bad in ('50.0.0', '50.0.1', '50.0.2'):
        assert not spec.contains(bad), (bad, str(spec))
    assert spec.contains('51.0.0') and spec.contains('51.0.1'), str(spec)


def test_the_lowest_pyopenssl_and_fido2_take_the_lowest_cryptography():
    reqs = _requirements()
    lowest = _floor(reqs['cryptography'])
    for name, table in (('pyopenssl', PYOPENSSL_CRYPTOGRAPHY), ('fido2', FIDO2_CRYPTOGRAPHY)):
        floor = _floor(reqs[name])
        assert floor in table, f'{name} {floor}: what does it say of cryptography? add it to the table'
        caps = Requirement(f'cryptography{table[floor]}').specifier
        assert caps.contains(lowest), f'{name} {floor} takes cryptography {caps}, not {lowest}'


def test_the_upper_bound_stays_inside_what_pyopenssl_and_fido2_take():
    reqs = _requirements()
    spec = reqs['cryptography'].specifier
    (cap,) = [Version(s.version) for s in spec if s.operator == '<']
    for name, table in (('pyopenssl', PYOPENSSL_CRYPTOGRAPHY), ('fido2', FIDO2_CRYPTOGRAPHY)):
        theirs = Requirement(f'cryptography{table[_floor(reqs[name])]}').specifier
        (their_cap,) = [Version(s.version) for s in theirs if s.operator == '<']
        assert cap <= their_cap, (name, str(spec), str(theirs))
