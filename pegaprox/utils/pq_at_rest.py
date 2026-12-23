# -*- coding: utf-8 -*-
"""Post-quantum grade at rest: what the database, its sealed fields and the files of the
versions before the database are encrypted with, and the seal of those files.

MK Dec 2026 - a quantum computer threatens stored data in two ways. Shor's algorithm breaks
public-key schemes; against a symmetric cipher Grover's search only halves the effective key
length. AES-256 keeps about 128 bits of work then, AES-128 about 64 on paper. So AES-256 is
the target here and Fernet (AES-128-CBC + HMAC-SHA256) no longer counts: nothing seals with
it any more, it only reads what it sealed before, and each start seals such a value again
(PegaProxDB.reseal_legacy_values, reseal_legacy_files below). A database without SQLCipher
is plain SQLite: the sealed fields in it are AES-256-GCM, the rest of the file is not
encrypted at all. at_rest_status() names that gap next to key_exchange_status().

Files (clusters.enc, users.enc and its .migrated copy, sessions.enc, audit.log.enc) were
sealed with Fernet under the master key. They are now FILE_MAGIC, a 12-byte nonce and the
AES-256-GCM ciphertext, under a key derived from the master key with HKDF-SHA256 (the
master key itself is SQLCipher's key, so it is not used twice as it is).
"""

import hashlib
import logging
import os
import tempfile

FIELD_CIPHER = 'AES-256-GCM'
FILE_MAGIC = b'pegaprox-aes256gcm-1\n'
_FILE_KEY_INFO = b'pegaprox legacy files aes-256-gcm v1'

# (path, mtime_ns, size, keys) -> 'sealed' | 'fernet' | 'undecryptable', so the status reads a
# file once per change of the file or of the keys that open it
_FILE_STATES = {}


def _master():
    """The master key the key store has, None where it has none; never makes one."""
    try:
        from pegaprox.core import keystore
        return keystore.peek_master_key()
    except Exception as e:
        logging.warning(f"[AT-REST] the master key cannot be read: {e}")
        return None


def _file_key(mk=None):
    mk = mk or _master()
    if mk is None:
        return None
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_FILE_KEY_INFO).derive(mk.key_raw)


def _fernets(extra=()):
    """The Fernet keys a legacy file may be sealed with: the master key, then the ones the
    caller has (db.fernet, the key file beside the database)."""
    out = []
    mk = _master()
    try:
        from cryptography.fernet import Fernet
        if mk is not None:
            out.append(Fernet(mk.key_b64))
    except Exception:
        pass
    return out + [f for f in extra if f is not None]


def key_file_fernet():
    """The Fernet of the key file beside the database (what db.py holds as db.fernet), read
    and never made: for the readers of the legacy files that run without the database. The
    master key may sit in another tier by now, so its Fernet (_fernets) is not this one.
    None when there is no such file or it holds no key."""
    try:
        from cryptography.fernet import Fernet
        from pegaprox.core import db as dbmod
        with open(dbmod.KEY_FILE, 'rb') as fh:
            return Fernet(fh.read())
    except Exception:
        return None


def seal_file_bytes(plain: bytes, key=None) -> bytes:
    """`plain` sealed for a legacy file. Raises RuntimeError without a master key."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = key or _file_key()
    if key is None:
        raise RuntimeError('no master key to seal the file with')
    nonce = os.urandom(12)
    return FILE_MAGIC + nonce + AESGCM(key).encrypt(nonce, plain, FILE_MAGIC)


def open_file_bytes(blob: bytes, fernets=()) -> bytes:
    """The plaintext of a legacy file's content: the AES-256-GCM seal or the old Fernet one
    (read only). Raises ValueError when no key here opens it."""
    if blob.startswith(FILE_MAGIC):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = _file_key()
        if key is None:
            raise ValueError('there is no master key to open it with')
        body = blob[len(FILE_MAGIC):]
        try:
            return AESGCM(key).decrypt(body[:12], body[12:], FILE_MAGIC)
        except Exception:
            raise ValueError('it does not open with this master key') from None
    for f in _fernets(fernets):
        try:
            return f.decrypt(blob)
        except Exception:
            continue
    raise ValueError('no key of this instance opens it')


def open_legacy_file(path, fernets=()) -> bytes:
    """The plaintext of a file the versions before the database sealed. Raises
    FileNotFoundError when it is not there, ValueError when nothing here opens it."""
    with open(path, 'rb') as fh:
        return open_file_bytes(fh.read(), fernets)


def _replace_checked(path, sealed: bytes, plain: bytes) -> None:
    """`sealed` in place of `path`: written beside it, synced, read back and opened, and only
    then renamed over it. The old file stays as it was when any step fails.

    The new file has a name of its own (mkstemp: O_EXCL, 0600). With one fixed name a second
    process at the same start (a restart overlapping the old one) truncated it, and a rename
    could move a half-written file over the old one."""
    from pegaprox.core import dbcrypto
    folder, name = os.path.split(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=f'.{name}.', suffix='.pq-new', dir=folder)
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(sealed)
            fh.flush()
            os.fsync(fh.fileno())
        with open(tmp, 'rb') as fh:
            back = fh.read()
        if back != sealed or open_file_bytes(back) != plain:
            raise ValueError('the new file does not read back as written')
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    # renamed already: a sync that fails leaves the new file in place, both versions open
    try:
        dbcrypto.sync_file(path)
    except OSError as e:
        logging.warning(f"[AT-REST] {path} could not be synced to disk after it was sealed again: {e}")


def reseal_legacy_files(paths, fernets=()) -> dict:
    """Each file of `paths` still sealed with Fernet, sealed again with AES-256-GCM. A file no
    key here opens stays as it is. {'resealed': [...], 'undecryptable': [...], 'left': [...]},
    left for one that opens but could not be written. Idempotent: a sealed file is skipped."""
    out = {'resealed': [], 'undecryptable': [], 'left': []}
    for path in paths:
        try:
            with open(path, 'rb') as fh:
                blob = fh.read()
        except FileNotFoundError:
            continue
        except OSError as e:
            logging.warning(f"[AT-REST] {path} cannot be read ({e}), it stays as it is")
            out['left'].append(path)
            continue
        if blob.startswith(FILE_MAGIC):
            continue
        try:
            plain = open_file_bytes(blob, fernets)
        except ValueError:
            logging.warning(f"[AT-REST] {path} is in the old Fernet format and no key of this "
                            "instance opens it - it stays as it is")
            out['undecryptable'].append(path)
            continue
        try:
            _replace_checked(path, seal_file_bytes(plain), plain)
        except Exception as e:
            logging.error(f"[AT-REST] {path} could not be sealed with AES-256-GCM ({e}), "
                          "it stays in the old format")
            out['left'].append(path)
            continue
        out['resealed'].append(path)
    if out['resealed']:
        logging.info(f"[AT-REST] sealed {len(out['resealed'])} legacy file(s) again with AES-256-GCM")
    return out


class _ByIdentity:
    """A key told by the object itself: equal only to itself, and held by the mark, so its id
    is not given to another object while the entry lives."""
    __slots__ = ('obj',)

    def __init__(self, obj):
        self.obj = obj

    def __hash__(self):
        return id(self.obj)

    def __eq__(self, other):
        return isinstance(other, _ByIdentity) and other.obj is self.obj


def _keys_mark(fernets):
    """The keys a file's state depends on besides the file: the master key and the Fernet keys
    the caller passes, as digests. Another key reads the file again. A key whose bytes cannot
    be read (cryptography 51 keeps them in Rust, a MultiFernet) is told by the object: with
    b'' for each, all of them shared one mark. Another object of the same key reads the file
    again, db.fernet is the same object at each status read. None when the master key has
    no bytes to tell it by: the file is read each time then."""
    def digest(b):
        return hashlib.sha256(b).hexdigest()[:16]
    keys = []
    for f in fernets or ():
        if f is None:
            continue
        sk, ek = getattr(f, '_signing_key', None), getattr(f, '_encryption_key', None)
        if isinstance(sk, (bytes, bytearray)) and isinstance(ek, (bytes, bytearray)):
            keys.append(digest(bytes(sk) + bytes(ek)))
        else:
            keys.append(_ByIdentity(f))
    mk = _master()
    raw = getattr(mk, 'key_raw', None) if mk is not None else None
    if mk is not None and not isinstance(raw, (bytes, bytearray)):
        return None
    return (digest(bytes(raw)) if raw is not None else None, tuple(keys))


def _file_state(path, fernets):
    try:
        st = os.stat(path)
    except OSError:
        return None
    keys = _keys_mark(fernets)
    mark = None if keys is None else (path, st.st_mtime_ns, st.st_size, keys)
    state = _FILE_STATES.get(mark) if mark is not None else None
    if state is None:
        try:
            with open(path, 'rb') as fh:
                blob = fh.read()
        except OSError:
            return 'undecryptable'
        try:
            open_file_bytes(blob, fernets)
            state = 'sealed' if blob.startswith(FILE_MAGIC) else 'fernet'
        except ValueError:
            state = 'undecryptable'
        if mark is not None:
            if len(_FILE_STATES) > 64:
                _FILE_STATES.clear()
            _FILE_STATES[mark] = state
    return state


def legacy_files_status(paths, fernets=()) -> dict:
    """What the legacy files of `paths` are sealed with now, nothing written."""
    states = {os.path.basename(p): s for p in paths for s in [_file_state(p, fernets)] if s}
    left = sorted(n for n, s in states.items() if s == 'fernet')
    bad = sorted(n for n, s in states.items() if s == 'undecryptable')
    if bad:
        code, why = 'undecryptable', (f"{', '.join(bad)} cannot be opened with the keys of this "
                                      "instance and stays as it is")
    elif left:
        code, why = 'legacy_left', f"{', '.join(left)} still in the Fernet format (AES-128), the next start seals it again"
    else:
        code, why = '', ''
    return {
        'cipher': FIELD_CIPHER,
        'legacy_left': len(left),
        'undecryptable': len(bad),
        'files': states,
        'post_quantum': not left and not bad,
        'reason': why,
        'reason_code': code,
        'reason_args': {'files': bad or left},
    }


def fields_status(counts, sealed=True) -> dict:
    """The sealed fields of the database, from PegaProxDB.reseal_legacy_values(write=False).
    sealed is False where there is no field key to seal with."""
    left, bad = int(counts.get('legacy_left') or 0), int(counts.get('undecryptable') or 0)
    clear = int(counts.get('plaintext_left') or 0)
    unread = int(counts.get('unread') or 0)
    where = counts.get('where') or {}
    if not sealed:
        code, why = 'no_field_key', 'there is no AES-256-GCM field key'
    elif unread:
        # MK Dec 2026 - a column that could not be read is not known to hold nothing old
        code = 'unread'
        why = (f"{unread} place(s) of sealed values could not be read ("
               + ', '.join(sorted(k for k, v in where.items() if v.get('unread'))[:5])
               + "), so what they hold is not known; the log of the start says why")
    elif bad:
        code = 'undecryptable'
        why = (f"{bad} value(s) in the old Fernet format do not open with the keys of this instance "
               "and stay as they are; enter them again to seal them with AES-256-GCM")
    elif clear:
        # MK Dec 2026 - stored in the clear by a version before field encryption
        code = 'plaintext_left'
        why = (f"{clear} value(s) stored in the clear by a version before field encryption"
               + ("; they sit in the tables this standby holds for its active and come sealed with "
                  "the next sync" if counts.get('standby') else
                  "; the next start seals them with AES-256-GCM"))
    elif left and counts.get('standby'):
        code = 'legacy_left_standby'
        why = (f"{left} value(s) in the Fernet format (AES-128) sit in the tables this standby holds "
               "for its active; they come sealed with AES-256-GCM with the next sync")
    elif left:
        code, why = 'legacy_left', f"{left} value(s) still in the Fernet format (AES-128), the next start seals them again"
    else:
        code, why = '', ''
    return {
        'cipher': FIELD_CIPHER,
        'legacy_left': left,
        'plaintext_left': clear,
        'undecryptable': bad,
        'unread': unread,
        'post_quantum': bool(sealed) and not left and not bad and not clear and not unread,
        'reason': why,
        'reason_code': code,
        'reason_args': {'legacy_left': left, 'undecryptable': bad, 'plaintext_left': clear,
                        'left_in': sorted(k for k, v in where.items() if v.get('legacy_left')),
                        'plaintext_in': sorted(k for k, v in where.items() if v.get('plaintext_left')),
                        'undecryptable_in': sorted(k for k, v in where.items() if v.get('undecryptable')),
                        'unread': unread,
                        'unread_in': sorted(k for k, v in where.items() if v.get('unread')),
                        'standby': bool(counts.get('standby'))},
    }


def at_rest_status(db=None) -> dict:
    """The post-quantum grade of what this instance stores, beside key_exchange_status():
      database  the SQLite file: SQLCipher 4 (AES-256) or plain SQLite (the gap)
      fields    the sealed values in it, AES-256-GCM, and what is left in the Fernet format
      key       the master key and the field key, both 256-bit symmetric
      files     the sealed files of the versions before the database
    Each part with post_quantum, reason in English, reason_code and reason_args for the UI.
    post_quantum on top is True only when every part is."""
    from pegaprox.core import dbcrypto, keystore
    if db is None:
        from pegaprox.core.db import get_db
        db = get_db()
    database = dbcrypto.at_rest_state(db.db_path)
    # counted at most every 30 s: GET /api/settings/server asks each time
    fields = fields_status(db.legacy_value_counts(), sealed=bool(getattr(db, 'aesgcm', None)))
    key = keystore.at_rest_key_status()
    field_bits = len(db.aes_key) * 8 if getattr(db, 'aes_key', None) else None
    key['field_key_bits'] = field_bits
    if field_bits != 256:
        key.update(post_quantum=False, reason='there is no 256-bit field key',
                   reason_code='no_field_key', reason_args={})
    files = legacy_files_status(db._legacy_sealed_files(), (getattr(db, 'fernet', None),))
    parts = (database, fields, key, files)
    return {
        'post_quantum': all(p.get('post_quantum') is True for p in parts),
        'database': database,
        'fields': fields,
        'key': key,
        'files': files,
    }
