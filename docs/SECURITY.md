# PegaProx - Encryption Architecture (Operator Guide)

> For **vulnerability reporting** see [`SECURITY.md`](../SECURITY.md) in the repo root.
> This document covers the technical design: how keys are loaded, where the DB
> is encrypted, what to do when things go wrong.

PegaProx persists secrets in two places:

1. **Application database** (`config/pegaprox.db`) - users, sessions, audit
   log, cluster credentials, scheduler state.
2. **Configuration files** under `config/` - TLS certificates, cluster JSON,
   plugin state, etc.

Both rely on a single 32-byte **master key**. Where that key lives is the
biggest determinant of how much an attacker who steals a backup actually gets.

---

## 1. Master-key loader (`pegaprox/core/keystore.py`)

The keystore resolves the master key from a priority-ordered list and caches
the first hit for the lifetime of the process.

| Tier | Source | Use case | Notes |
|------|--------|----------|-------|
| 1 | `PEGAPROX_DB_KEY` env var | Docker secrets, k8s, CI | Accepts urlsafe-base64 (44 chars) **or** hex (64 chars) |
| 2 | `${CREDENTIALS_DIRECTORY}/db-key` | systemd `LoadCredentialEncrypted=` | TPM2- or host-key-bound. Strongest at-rest option |
| 3 | `PEGAPROX_KEY_FILE` env var → file | Custom path, e.g. NFS mount | chmod 0600 (or 0640 root:pegaprox) |
| 4 | `/etc/pegaprox/secret.key` | **`deploy.sh` and Debian package default** | chmod **0640** root:pegaprox - group-read required so the systemd unit (running as `pegaprox`) can load it. 0600 root:pegaprox is unreadable for the service. |
| 5 | `~/.config/pegaprox/secret.key` | Single-user / dev install | chmod 0600 (owner = user running PegaProx) |
| 6 | `config/.pegaprox.key` (CONFIG_DIR) | **Legacy** - pre-0.9.9.3 | Triggers deprecation warning on every boot. The same file is the Fernet key the database layer reads old field values with, so PegaProx creates it on every install |

The loader **rejects** any file-based tier whose permissions have group-write,
group-exec, or *any* other-user bits set - an accidentally chmod-755'd key file
never becomes the active key silently. The rejection is logged. Group-read is
**allowed** so the system-service install pattern (`root:pegaprox 0640`) works.

### Why the order matters

The 0.9.9.2 audit flagged the legacy default (Tier 6) for storing the key
*next to* the encrypted data. With backups typically including the whole
`config/` directory, key and DB travel together, defeating at-rest encryption.

Tiers 1–5 break that coupling: the key lives somewhere a `config/` snapshot
won't capture. Tier 2 is the strongest because the key is **only**
available to the running service unit and is wrapped against the host's TPM2
chip or host key - not even root can read it directly without unsealing.

### Inspecting the active tier

Run it as the service user from the directory the service runs in, because
`config/` is relative to it (`/opt/PegaProx` for deploy.sh, `/var/lib/pegaprox` for the
Debian package):

```bash
cd /opt/PegaProx && sudo -u pegaprox ./venv/bin/python pegaprox_multi_cluster.py --keystore-status
```

It only reads: where it finds no key it says so instead of creating one. JSON output:

```json
{
  "keystore": {
    "ok": true,
    "source": "/etc/pegaprox/secret.key",
    "source_path": "/etc/pegaprox/secret.key",
    "config_dir": "/opt/PegaProx/config",
    "is_legacy": false,
    "tier": 4,
    "recommendation": "Key is outside the DB directory which is good. Consider upgrading to systemd LoadCredentialEncrypted...",
    "sqlcipher_error": null
  },
  "db": {
    "backend": "sqlcipher",
    "encrypted_at_rest": true,
    "cipher": "AES-256-CBC + HMAC-SHA512 (SQLCipher 4)",
    "files": {
      "/opt/PegaProx/config/pegaprox.db": "encrypted",
      "/opt/PegaProx/config/syslog.db": "encrypted"
    },
    "note": "Full database encryption is active.",
    "sqlcipher_error": null
  }
}
```

`files` comes from each file's first 16 bytes (a plain SQLite file starts with
`SQLite format 3`), so it shows a database that is still plain even where SQLCipher is
installed; `encrypted_at_rest` is true only when every database found is encrypted.

### The Debian package

The package depends on `python3-sqlcipher3`, so its first start encrypts the database. With
no key in `/etc/pegaprox` that start would make one in `config/`, next to the database.
`packaging/debian/master_key.py` puts it there first: the unit runs it as root before every
start (`ExecStartPre=+`), and the postinst runs it on a host where systemd runs. An image
built with the package (the appliances) has no systemd running at build time, so each copy
makes its own key at its first start. What it does, by what it finds:

| State | What happens |
|---|---|
| `PEGAPROX_DB_KEY`, a `db-key` credential or an existing `PEGAPROX_KEY_FILE` in the unit (drop-ins included) | Nothing, the key is yours |
| `/etc/pegaprox/secret.key` there | Kept as it is. A root-owned key the service cannot read (0600, other group) gets 0640 root:pegaprox. A key others can read or write, or one that does not open an encrypted database, stops the start with the reason in the journal. A symlink (the file or `/etc/pegaprox`) is followed as the key store follows it, but what it points to is not changed: if the service cannot read it there, the start stops |
| No key, no database encrypted yet (fresh install, upgrade on a plain database) | A new key, 0640 root:pegaprox; the next start encrypts the database with it |
| No key, a database encrypted already (a start with sqlcipher3 before the package did this) | The key that opens it, `~/.config/pegaprox/secret.key` of the service user or `config/.pegaprox.key`, is copied to `/etc/pegaprox/secret.key` byte for byte, never a new one |
| Anything else (an encrypted database no known key opens, a database file it cannot read) | No key is written, and the start stops with the reason |

The config directory comes from the unit (`WorkingDirectory`, `PEGAPROX_CONFIG_DIR`), so a
moved one is found. It and the home of the service user are read as the service user, as
PegaProx reads them. After a copy `config/.pegaprox.key` stays where it is, and with it a
backup of `config/` still holds the database key. Deleting it makes PegaProx create a new
one at the next start; field values from before the switch to AES-256-GCM that are still
sealed with the old one can then no longer be read.

---

## 2. SQLCipher full-DB encryption (`pegaprox/core/dbcrypto.py`)

When the `sqlcipher3` Python module is importable, every connection acquired
through `dbcrypto.connect()` runs the SQLCipher v4 PRAGMA handshake before
the first query. The DB header is encrypted, all pages are AES-256-CBC, and
each page carries an HMAC-SHA512 tag.

### Platform matrix

| Platform | Package from requirements.txt | Encryption status |
|----------|-------------------------------|-------------------|
| Linux x86_64 | `sqlcipher3-binary` | **Full DB encryption** |
| Linux aarch64 | `sqlcipher3` (0.6.4 or later, wheels with SQLCipher built in) | **Full DB encryption** |
| macOS | `sqlcipher3` | **Full DB encryption** |
| Windows | `sqlcipher3` | **Full DB encryption** |
| 32-bit ARM (armv7) | none, no wheel; `deploy.sh` builds `sqlcipher3` from source with `packaging/sqlcipher3/install.sh` | **Full DB encryption** once built (below) |
| Docker image, amd64 and arm64 | as above | **Full DB encryption** |
| Docker image, arm/v7 | none; the image build compiles `sqlcipher3` from source | **Full DB encryption** |
| Debian package from apt.pegaprox.com, amd64 and arm64 | `python3-sqlcipher3`, built per architecture from the sqlcipher3 wheels | **Full DB encryption** |
| Debian package from the second mirror in the README (third-party), amd64 | `python3-sqlcipher3` of that repository | **Full DB encryption** |
| Debian package from the second mirror in the README (third-party), arm64 | that `python3-sqlcipher3` holds the x86_64 module only, the import fails | Plain SQLite + field-level AES-256-GCM |
| Appliance images (VM, LXC), amd64 and arm64 | `python3-sqlcipher3` of apt.pegaprox.com for the image's architecture, installed with `pegaprox`; an image whose PegaProx does not report SQLCipher is not published | **Full DB encryption** |

The two packages install the same `sqlcipher3` module and must never be installed side by
side; the markers in requirements.txt give every platform one of them at most.

A SQLCipher package that is installed but does not load (the arm64 row above, a build for
another Python, or an empty `sqlcipher3` directory) is not taken for a missing one. Every
start writes a warning with the reason and the machine and Python version to the service
log, `--keystore-status` has the reason in `sqlcipher_error` and says it in the `note` of
`db` and in the `recommendation` or `message` of `keystore`, and the Compliance tab of the
settings lists it under Recommendations. The key step of the Debian package, `--migrate-db`
and `--set-port` name it too. PegaProx then runs on plain SQLite as in the rows above, until
a package built for that machine and that Python version is installed and PegaProx
restarted. A database encrypted before (a config directory moved to another machine, a pip
install replaced by the Debian package) does not open on plain SQLite: the start stops with
`[FATAL] [DBCRYPTO]`, the reason and `... is encrypted and does not open until ...`.

The appliance images install from apt.pegaprox.com only, with the key of the release's
checkout (its fingerprint checked when the image is built), and take `python3-sqlcipher3` from
there with `pegaprox`. SQLCipher and OpenSSL are built into that module, so on an appliance
they are updated by a new `python3-sqlcipher3` from apt.pegaprox.com, not by Debian. Images of
1.5.0 to 1.6.0 kept the third-party repository for `pegaprox`, brought a `python3-sqlcipher3`
built for the image and pinned the one of that repository away
(`/etc/apt/preferences.d/pegaprox-sqlcipher3`). Appliance images of 1.4.1 and before come
without `python3-sqlcipher3` and run on plain SQLite; once a PegaProx that depends on it is
installed in them from the third-party repository, the rows of that repository above apply.
`--keystore-status` shows which backend an appliance runs.

The fallback is *not* unencrypted - sensitive fields (cluster passwords,
2FA secrets, OIDC client secrets, API tokens) are still individually
encrypted with AES-256-GCM, under their own key file `config/.pegaprox_aes256.key`. The fallback gives up on
metadata-at-rest (table names, audit-log timestamps, session IDs).

You can force-disable SQLCipher by uninstalling the SQLCipher package (`sqlcipher3-binary` or `sqlcipher3`) and
restarting - the connection layer detects the missing module and falls
back transparently. **Note**: any DB already encrypted will become
unreadable until the module is reinstalled, and the start stops with
`[FATAL] [DBCRYPTO] ... is encrypted and sqlcipher3 is not installed` - there is no automatic
decrypt-back-to-plain step.

### Database encryption per platform

SQLCipher 4 (AES-256) is post-quantum grade, a plain SQLite file is not (section 6, Data at
rest). What each install gets, and what to do on one whose database is plain SQLite. The
settings (Server, SSL/TLS) show the state and the fix for the machine; after the fix a restart
encrypts the database (section 3) unless `PEGAPROX_DISABLE_AUTO_ENCRYPT` is set.

| Platform | SQLCipher from | Database | When it is plain SQLite |
|----------|----------------|----------|-------------------------|
| pip or `deploy.sh`, Linux x86_64 | `sqlcipher3-binary` (requirements.txt) | SQLCipher 4, AES-256 | `venv/bin/pip install -r requirements.txt` in the install directory, restart |
| pip or `deploy.sh`, Linux aarch64, macOS, Windows | `sqlcipher3` wheel (requirements.txt) | SQLCipher 4, AES-256 | the same |
| pip or `deploy.sh`, 32-bit ARM (armv7l, armv6l) and any other Linux machine without a wheel | `deploy.sh` runs `packaging/sqlcipher3/install.sh`, and `update.sh` does too where the build tools are there: it builds the pinned `sqlcipher3` source, hash-checked, with gcc, libc6-dev, libssl-dev and python3-dev from apt (32-bit x86 gets the wheel) | SQLCipher 4, AES-256 | `apt-get install gcc libc6-dev libssl-dev python3-dev` as root, then as the service user `sudo -u pegaprox bash /opt/PegaProx/packaging/sqlcipher3/install.sh /opt/PegaProx/venv/bin/python`, restart (or run `deploy.sh` again, which does both) |
| Docker, linux/amd64 and linux/arm64 | the wheels, in the image | SQLCipher 4, AES-256; the image build stops when it does not load | the image has it: a plain database there is kept so by `PEGAPROX_DISABLE_AUTO_ENCRYPT`, or a conversion failed ([Disk space, and a conversion that fails](#disk-space-and-a-conversion-that-fails)) |
| Docker, linux/arm/v7 | the image build compiles the pinned source | SQLCipher 4, AES-256 | an image from before: pull a newer one, its first start encrypts the database |
| Debian package (apt.pegaprox.com), amd64 and arm64 | `python3-sqlcipher3`, one per architecture | SQLCipher 4, AES-256 | `apt-get install python3-sqlcipher3` from apt.pegaprox.com, restart |
| Appliance images (VM, LXC), amd64 and arm64 | `python3-sqlcipher3` built for the image | SQLCipher 4, AES-256 | an image of 1.4.1 or before: a newer image |
| Debian package from the repository in the README, arm64 | its `python3-sqlcipher3` holds the x86_64 module only | plain SQLite | the `python3-sqlcipher3` of apt.pegaprox.com |
| Debian package, armhf or another architecture | none: the repositories carry amd64 and arm64, and `pegaprox` depends on `python3-sqlcipher3` | - | `deploy.sh` or the Docker image on such a machine |

The source build is not in requirements.txt: pip builds that source with conan, which knows
no `armv7l`, and a line pip cannot build stops the whole `pip install -r` (update.sh, the
updater in the settings). Built without conan it compiles the SQLCipher it carries and links
the system OpenSSL, so OpenSSL updates come with apt and SQLCipher with a newer pin of the
script. A later `pip install -r` leaves that package alone. The script never installs next
to a `sqlcipher3` or `sqlcipher3-binary` that is there already, and it takes out again what
does not open a keyed database. `bash packaging/sqlcipher3/install.sh --check <python>` says
whether a Python loads SQLCipher.

Sensitive fields are AES-256-GCM on every platform, with or without SQLCipher.

### Cipher parameters

```
PRAGMA cipher_compatibility = 4
PRAGMA key = x'<64-hex-chars>'
```

We pass the key as a 32-byte hex literal so SQLCipher skips its
PBKDF2 key-derivation - the master key already has full entropy and
running 256k PBKDF2 rounds on every connection acquire is pointless
overhead. This matches the documented `cipher_default_kdf_iter = 0`
posture for high-entropy raw keys.

---

## 3. Migrating an existing install (plain → encrypted)

PegaProx 0.9.9.3+ **auto-encrypts on first boot** when:

- `sqlcipher3` is importable (see the platform matrix above), **and**
- the master key resolves to a usable tier, **and**
- the existing DB is in the `plain` state.

The same four-step process runs in-process during startup, gated by an
on-disk lock file (`<db>.migration.lock`, `flock(2)`, on Windows a lock on
its first byte with `msvcrt.locking`) so a systemd restart-storm cannot
double-migrate. Boot output:

```
✓ pegaprox.db auto-encrypted (8121 rows, 8.7s)
  backup: config/pegaprox.db.plain.bak.1778613855
```

The plain backup is kept for a short rollback window only. The copy is
dated by the conversion, and the first start after the window shreds
(overwrites, then deletes) it; the window is one hour by default. Set
`PEGAPROX_PLAIN_BACKUP_RETENTION_S` to change it (`0` shreds the copy at the
next start). A PegaProx that keeps running keeps the copy until its next
start, so take your own copy of it if you want a longer way back, and
treat that copy like the database itself.

### Disk space, and a conversion that fails

The conversion writes a plain copy and an encrypted copy of each database
next to it. Plan for free space of about twice the size of `pegaprox.db`
and `syslog.db` together.

If the conversion fails on its way (a full disk, any OS or SQLite error),
nothing is changed: the database is still the plain file it was, the
failed attempt removes its encrypted copy (`<db>.encrypted.new`) and its
plain copy, and PegaProx starts on the plain database as with the opt-out
below. The log has one error, `[DBCRYPTO] could not encrypt <db> (...)`,
with the cause; for a full disk it says how much space the conversion
needs and how much is free. The next start tries again. A master key the
key store refuses (a key file with loose permissions, one that cannot be
read) is not such a failure: the start stops, and the message names the
file and what is wrong with it (for loose permissions, the mode it needs).

The conversion needs the database to itself. If another process has it
open at the start (a sqlite3 shell, a backup job), or its `-wal` and
`-shm` files cannot be written by the service user, the conversion fails
the same way, with that as the cause, before anything is copied. A
database file the service user cannot read at all, or a plain one that
cannot be opened because the disk is full, stops the start with that
reason; neither is reported as a wrong key or a damaged file.

### Opt-out

Set `PEGAPROX_DISABLE_AUTO_ENCRYPT=1` in the service environment to skip
the auto-encrypt step on boot. A plain database then stays plain SQLite
and PegaProx opens it without the key, at every start. A database that is
already encrypted keeps opening with its key (one that does not open it
still stops the start), and a database that does not exist yet is created
encrypted as usual. Useful for: taking your own backup first, running
custom pre-flight checks, or staying on plain SQLite for a debugging
window. With opt-out enabled, the field-level AES-256-GCM encryption still
applies and you can run the manual CLI tool whenever you're ready, with
PegaProx stopped. A plain copy left by an earlier conversion is still
shredded by the first start after its window.

### Manual / explicit path

The `--migrate-db` CLI remains as the explicit / manual control. It works
on a stopped PegaProx only: it refuses (exit code 7, nothing changed)
while a PegaProx holds the lock of the config directory, and while any
other process has the database open.

### Pre-flight

1. Stop the service: `sudo systemctl stop pegaprox`
2. Verify the keystore resolves a key:
   `sudo -u pegaprox python3 pegaprox_multi_cluster.py --keystore-status`
3. Verify `sqlcipher3` is importable:
   `python3 -c 'import sqlcipher3; print(sqlcipher3.dbapi2.version)'`

### Dry-run

```bash
sudo -u pegaprox python3 pegaprox_multi_cluster.py --migrate-db --dry-run
```

Reports which DB will be encrypted, the current size, and the per-table
row counts that will be verified post-migration. No files are touched.

### Execute

```bash
sudo -u pegaprox python3 pegaprox_multi_cluster.py --migrate-db --yes
```

The four-step process:

1. **Backup** - `config/pegaprox.db` → `config/pegaprox.db.plain.bak.<timestamp>`,
   mode 0600 and dated now
2. **Encrypt** - new file `config/pegaprox.db.encrypted.new`, opened with the
   key, the plain DB attached with an empty key and copied over with
   `SELECT sqlcipher_export('main', 'plaintext');`
3. **Verify** - every table's row count is compared between the plain
   backup and the encrypted target. Any mismatch aborts the migration
   *before* the swap.
4. **Atomic swap** - `os.replace(pegaprox.db.encrypted.new, pegaprox.db)`. POSIX
   `rename(2)` is atomic on the same filesystem.

The `.plain.bak.<timestamp>` file holds every stored credential in the
clear, so it is not kept: the first start of PegaProx after the retention
window (default one hour from the migration, `PEGAPROX_PLAIN_BACKUP_RETENTION_S`)
shreds it. If you want it as a way back until you have checked the
encrypted DB, copy it somewhere safe right after the migration and delete
that copy yourself.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Migration successful, encrypted DB is now active |
| 2 | `sqlcipher3` not installed, or installed and does not load here (the reason is printed) - install the SQLCipher package of requirements.txt, built for this machine and this Python version, first |
| 3 | Existing DB already encrypted with a **different** key (refuses to clobber) |
| 4 | Source DB is corrupt - repair before retrying |
| 5 | Row-count verification failed - encrypted DB *not* swapped in |
| 6 | The DB is encrypted and the master key cannot be used (a key file with loose permissions, one that cannot be read) - the message names the file and what it needs |
| 7 | Nothing was changed: PegaProx is running on the config directory, another process has the database open or wrote to it during the run, or the database cannot be opened here (no permission, a full disk) - the message says which |

---

## 4. Recovery / disaster scenarios

> **The master key is non-recoverable.** PegaProx does not implement key
> escrow or shamir-shared rebuilds. If the key is lost and the DB is
> encrypted, the DB is permanently unreadable.

### Backup discipline

If you take backups of `config/`, **also** back up the master key - but
*to a different location and with different access controls*. Examples:

- DB → encrypted nightly snapshot to S3 (versioned, KMS-encrypted bucket).
- Master key → printed once, sealed in a tamper-evident envelope, kept in
  the on-call lead's safe. Plus: stored in your password manager's shared
  vault under "Infra / PegaProx / master-key".

If both live in the same backup tarball, encrypting the DB bought you
nothing against backup theft.

### Lost master key, encrypted DB

There is no path back to the encrypted DB. A `.plain.bak.*` copy from the
migration is a way back only while it exists: the first start after its
retention window (one hour from the migration by default) shreds it, so
this works within that window, or with a copy of it you took right after
the migration. Otherwise restore a pre-migration full backup.

### Corrupted SQLCipher DB

`pegaprox_multi_cluster.py --keystore-status` will report
`"db": {"backend": "sqlcipher", "encrypted_at_rest": true}` even on a
corrupt DB - corruption manifests as `OperationalError: file is not a
database` at first query. Use `--migrate-db --dry-run` to detect the
`corrupt` state.

If you can still get an old backup readable: stop PegaProx, swap the
corrupt DB out, restore the backup, re-run `--migrate-db`.

---

## 5. systemd LoadCredentialEncrypted (Tier 2) - strongest at-rest

This is the recommended posture for production Linux deployments.

### Prerequisites

- `systemd >= 250` (Debian 12+, Ubuntu 22.04+, RHEL 9+).
- Either a TPM2 chip (`systemd-cryptenroll --tpm2-device=list` succeeds)
  or the default host-key (any systemd ≥ 250 has it).

### Setup

The credential has to hold the key the database is encrypted with now. An install that has
started with SQLCipher (`deploy.sh`, the Debian package, the appliances) has an encrypted
database already, and a new key in the credential locks it out: PegaProx then stops at the
start with `[FATAL] [DBCRYPTO] ... does not unlock it`. So wrap the key it uses. The commands
run as the service user in the directory the service runs in (`/var/lib/pegaprox` for the
Debian package, `/opt/PegaProx` for `deploy.sh`, see
[Inspecting the active tier](#inspecting-the-active-tier)).

1. See which key that is and which databases it encrypts:

   ```bash
   # Debian package, appliances:
   sudo -u pegaprox sh -c 'cd /var/lib/pegaprox && /usr/bin/pegaprox/pegaprox-wrapper --keystore-status'
   # deploy.sh:
   cd /opt/PegaProx && sudo -u pegaprox ./venv/bin/python pegaprox_multi_cluster.py --keystore-status
   ```

   `keystore.source_path` is the key file, `db.files` the state of each database.

2. Wrap that key with systemd-creds. `--print-key` prints it, so no plaintext copy is
   written on the way:

   ```bash
   # Host-key bound (works everywhere):
   sudo -u pegaprox sh -c 'cd /var/lib/pegaprox && /usr/bin/pegaprox/pegaprox-wrapper --print-key' \
     | sudo systemd-creds encrypt --name=db-key - /etc/pegaprox/secret.key.cred

   # TPM2-bound (stronger, requires TPM2 chip):
   sudo -u pegaprox sh -c 'cd /var/lib/pegaprox && /usr/bin/pegaprox/pegaprox-wrapper --print-key' \
     | sudo systemd-creds encrypt --name=db-key --with-key=tpm2 - /etc/pegaprox/secret.key.cred
   ```

   With `deploy.sh`, the first line is
   `cd /opt/PegaProx && sudo -u pegaprox ./venv/bin/python pegaprox_multi_cluster.py --print-key`.

3. **Keep an offline copy** of the key file from step 1 (password vault, see
   [Backup discipline](#backup-discipline)). After step 7 it is the only way back when the
   credential cannot be unsealed any more.

4. Edit `/etc/systemd/system/pegaprox.service` and add to `[Service]`:

   ```ini
   LoadCredentialEncrypted=db-key:/etc/pegaprox/secret.key.cred
   ```

   With the Debian package, put it in a drop-in (`sudo systemctl edit pegaprox`): the unit
   file is the package's. Its key step leaves the key alone while the unit loads `db-key`.

5. Reload + restart:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart pegaprox
   ```

6. Verify that PegaProx started with it. The `[KEYSTORE]` line alone does not show that: it is
   written before the database is opened.

   ```bash
   journalctl -u pegaprox --since -5min | grep -E '\[KEYSTORE\]|\[FATAL\]'
   # → [KEYSTORE] master key source: systemd-credential (/run/credentials/pegaprox.service/db-key)
   #   and no [FATAL] line
   systemctl is-active pegaprox
   # → active, and still a minute later
   ```

   Then log in to the web UI. `[FATAL] [DBCRYPTO] ... does not unlock it` means the credential
   holds another key: take the `LoadCredentialEncrypted=` line out again, restart, and go back
   to step 1.

7. Only when step 6 passed and the copy of step 3 is in place, remove the key file the
   credential replaces, if it is `/etc/pegaprox/secret.key`:

   ```bash
   sudo shred -u /etc/pegaprox/secret.key
   ```

   Never delete `config/.pegaprox.key`, even where it was the key in step 1: it is also the
   Fernet key the database layer reads old field values with (see
   [The Debian package](#the-debian-package)). Where it was the database key, a backup of
   `config/` still holds that key, so keep such backups as secret as the key.

### Recovering from a TPM2 reset

A motherboard swap, BIOS reset, or `tpm2_clear` will permanently
invalidate a TPM2-bound credential. Keep an offline copy of the
plaintext key (Tier 1-style backup) in your password vault for
exactly this case.

---

## 6. Key exchange on the wire (post-quantum)

Whoever records encrypted traffic today can read it later if a quantum computer ever breaks
the classical key exchanges (X25519, ECDH). Both of PegaProx's wire protocols offer a hybrid
of ML-KEM-768 and X25519 where the host can do it: a session is only readable if both halves
are broken, so the hybrid is never weaker than X25519 alone.

| Path | Method | Needs | Falls back to |
|------|--------|-------|---------------|
| SSH to the nodes (paramiko) | `mlkem768x25519-sha256` (RFC 10042), offered first | paramiko 5.1 or newer and python `cryptography` with ML-KEM: the pip install of `requirements.txt` has both | `curve25519-sha256` on a node whose OpenSSH does not offer it (before 9.9) |
| HTTPS served by PegaProx, and HTTPS from it to Proxmox VE, PBS and the other PegaProx instances | TLS group `X25519MLKEM768` | the OpenSSL behind Python's `ssl` module, 3.5 or newer | X25519 |

Settings → Server → SSL/TLS shows both for the running host, and the startup log says it
in two lines (`SSH key exchange ...`, `HTTPS key exchange ...`, the latter for the HTTPS this
host's OpenSSL serves). A third line, `Outgoing HTTPS key exchange ...`, follows where
PegaProx's own HTTPS to Proxmox VE, PBS and the other instances gets other groups than the
HTTPS it serves, which only an `ECDHParameters` line does (below). Behind a reverse proxy
(`reverse_proxy_enabled` or `PEGAPROX_BEHIND_PROXY`) the
proxy serves HTTPS to the browsers, so the settings say it is up to that one and add a line
for PegaProx's own HTTPS to Proxmox VE, PBS and the other instances.
Both say what this host offers first, read from its libraries and their configuration;
neither is a handshake. A browser or node without the hybrid gets X25519 or curve25519.

- **Proxmox VE 9** ships OpenSSH 10 and offers `mlkem768x25519-sha256` first. The key
  exchange is paramiko's own since 5.1; PegaProx asks for that version and leaves the list
  of key exchanges as paramiko orders it. In the lab a client of the same RFC 10042 hybrid
  agreed on it with a Proxmox VE 9 node (OpenSSH 10.0p2) and ran an encrypted login round
  trip over it.
- **HTTPS** needs no setting. PegaProx never narrows the TLS groups, so OpenSSL 3.5's default
  applies, which puts `X25519MLKEM768` first. On Debian 13 (Python 3.13, OpenSSL 3.5) a TLS
  context built like PegaProx's agreed on `X25519MLKEM768` with `openssl s_client`. Chromium
  147 agreed on `X25519MLKEM768` with a Proxmox VE 9 node's port 8006 and on X25519 with a
  PegaProx running on OpenSSL 3.0; whether a browser offers it is up to the browser.
- **Where it stays classical:**
  - HTTPS on a host with an older OpenSSL: Ubuntu 22.04 and 24.04 and Debian 12 (OpenSSL 3.0).
    Run PegaProx on Debian 13 or from the Docker image (Debian 13 based), or put a reverse
    proxy with OpenSSL 3.5 or newer in front.
  - SSH with the Debian package: it takes Debian 13's `python3-paramiko` (3.5) and
    `python3-cryptography` (43.0); neither has the hybrid. The git and Docker installs take
    both from pip and have it.
  - A `Groups` (or `Curves`) line in the host's OpenSSL configuration replaces the default
    list. PegaProx reads `OPENSSL_CONF`, else the `openssl.cnf` of the ssl module, and the
    files they `.include` (a relative one as OpenSSL does), and reports HTTPS as classical
    where such a line leaves `X25519MLKEM768` out or takes it out of `DEFAULT` without
    naming it again later in the list. An `ECDHParameters` line sets one group the same way,
    but only for the HTTPS PegaProx serves: OpenSSL runs it for a server alone, so the
    outgoing HTTPS keeps the groups before it. A line OpenSSL refuses changes nothing, and the
    groups before it stay: a group name it does not have, a list written in a way it does not
    take, more than four key shares (`*`) on OpenSSL 3.5, or a `:` list behind
    `ECDHParameters`. PegaProx skips such a line as OpenSSL does.
- **Cannot be told:** where PegaProx cannot read the configuration the way OpenSSL reads it,
  the settings and the startup line say so (`HTTPS key exchange cannot be told - ...`, with
  the file) instead of guessing. That is a line that makes OpenSSL drop the whole file, a
  value with quotes, escapes or a `$variable`, and a group name OpenSSL 3.5 does not have
  where a provider beyond OpenSSL's own is loaded (the oqsprovider, say) or the OpenSSL is
  newer than 3.5: either may have that group and take the line.
- **Node hardening** (Compliance, control `ssh_crypto`) writes
  `KexAlgorithms` with the hybrids the node's OpenSSH lists in `ssh -Q kex` in front:
  `mlkem768x25519-sha256` from OpenSSH 9.9, `sntrup761x25519-sha512@openssh.com` from 8.5.
  Its block goes to the top of `sshd_config`, ahead of the `Include` of `sshd_config.d`:
  sshd keeps the first value it reads, so a drop-in that sets one of these no longer wins.
  Until now it appended a fixed classical list that took the hybrids away. The new file is
  made next to the live one, checked with `sshd -t` and only then renamed over it. The check
  reads the effective configuration (`sshd -T`; sshd uses it after its next reload) and fails
  a node that could offer a hybrid and offers none,
  so applying the control again puts them back. On XCP-ng the same check runs, but Apply is
  off for XCP-ng pools: put the hybrids `ssh -Q kex` lists in front of `KexAlgorithms` by
  hand, near the top of `sshd_config` ahead of its `Include` (the control's hint has the line).
- **Signatures** (host keys, certificates, the Ed25519 keys of HA and federation) stay
  classical. They only matter once a quantum computer exists, not for traffic recorded
  today.

### Data at rest

What PegaProx stores is sealed with symmetric ciphers only. Shor's algorithm, which breaks
the public-key schemes, does not apply to them; Grover's search halves the effective key
length of a symmetric cipher. AES-256 keeps about 128 bits of work then, AES-128 about 64 on
paper. Key search on AES-256 is what NIST's highest post-quantum security category (5) is
measured against, and it is the grade PegaProx keeps everything at rest at. Fernet
(AES-128-CBC + HMAC-SHA256) is retired for that reason.

| What | Cipher | Key | Post-quantum grade |
|------|--------|-----|--------------------|
| The database file, with SQLCipher | AES-256-CBC + HMAC-SHA512 (SQLCipher 4) | the master key, 256 bits (section 1) | yes |
| The database file, without SQLCipher | none, plain SQLite | - | **no, the gap** |
| Sealed fields: the passwords of clusters, PBS, ESXi, BMCs, single nodes and QNetd hosts, SSH keys, API token secrets, 2FA secrets, auto-install answer files, the secrets in the server settings, the VAPID key, the federation identity | AES-256-GCM (`aes256:`) | the field key `config/.pegaprox_aes256.key`, 256 bits | yes |
| Fields an earlier version sealed with Fernet | AES-128-CBC + HMAC-SHA256 | `config/.pegaprox.key` | no, sealed again at the next start |
| The files of the versions before the database: `clusters.enc`, `users.enc` (and `users.enc.migrated`), `sessions.enc`, `audit.log.enc` | AES-256-GCM, Fernet until a start seals them again | a key derived from the master key with HKDF-SHA256 | yes, once sealed again |

A federation mirror's credentials (`fedk1:`) are wrapped with AES-256-GCM under the owning
member's 256-bit federation field key and stay as they are.

- **Nothing seals with Fernet any more.** A sensitive value is sealed with AES-256-GCM or
  not stored: without the field key the write fails, there is no fallback to Fernet or to
  plaintext. Fernet only reads what it sealed before.
- **Each start seals what is left again** with AES-256-GCM: every `*_encrypted` column of the
  live schema (a table or column added later is found by its name), `clusters.ha_settings`,
  and the sealed strings in `server_settings` and `pegaprox_kv`. One value at a time: it is
  sealed and opened again, written only where the row still holds the old value, read back,
  then committed. A legacy file is written next to the old one, synced, read back and
  opened, and only then renamed over it. A value or a file that no key of the instance opens
  stays exactly as it is and is counted; enter such a secret again to seal it anew. A start
  with nothing left only looks. The key files are never deleted: `config/.pegaprox.key` is the
  master key's legacy tier as well (section 1) and opens what is still in the old format.
  Where the master key was moved away from there instead of copied, and the start has made a
  new key file since, an old value is tried with the master key as well.
- **Key rotation** (`POST /api/security/key-rotate`) seals the remaining Fernet values with AES-256-GCM
  first and then takes them to the new key with the rest. A rotation used to leave them on
  Fernet.
- **HA:** a standby keeps the shared tables of its active. It counts the Fernet values and
  the values in the clear in them but does not write them: the first sync after the active
  sealed them replaces them, and the active seals a Fernet value again on its way into the
  snapshot. Its own values and files are sealed again at its start, and so are the settings
  of its own host (`acme_*` and the others the sync keeps per host): no sync replaces those.
  A federation member works the same way with values still in the old format: they are read
  as before.
- **Without SQLCipher** (32-bit ARM without a package, a SQLCipher package that does not load
  here) PegaProx starts all the same, on plain SQLite. The start logs it once, after logging
  is set up: `[SECURITY] ... is plain SQLite, not encrypted as a whole: ...`. The sealed fields
  stay AES-256-GCM; hosts, users, the audit log and the sessions can be read from a copy of
  the file. A database encrypted before never goes back to plain: without SQLCipher it does
  not open and the start stops (section 2). `PEGAPROX_DISABLE_AUTO_ENCRYPT` keeps a plain
  database plain on purpose; the status says so.
- **Going back to an older image on 32-bit ARM:** the arm/v7 images before SQLCipher came to
  every platform have none. Once a newer one has encrypted the database, an older one does not
  open it, and setting `PEGAPROX_DISABLE_AUTO_ENCRYPT` afterwards changes nothing. The way back
  is the plain backup of the conversion (above), which holds nothing written since. To keep
  the older image as a way back, set `PEGAPROX_DISABLE_AUTO_ENCRYPT` before the first start of
  the newer one.
- **An earlier version** reads the fields (AES-256-GCM since January 2026), but not the legacy
  files once they are sealed again. Those only serve the one-time import of an install from
  before the database: after a rollback that version finds them unreadable and does not
  import them again, the database already holds what was in them. If you might go back to a
  database from before their import, keep a copy of the config directory from before the
  update: the files are sealed again in place. They are sealed under a
  key derived from the master key, so a new master key (section 1) leaves them unreadable as
  well, as it did with Fernet before.
- **Values stored in the clear** by a version before field encryption (cluster passwords and
  SSH keys, 2FA secrets) are sealed with AES-256-GCM at the next start in the same checked
  way; the status counts any left as `plaintext_left`.

The status is in `GET /api/settings/server` as `at_rest` (admin only), next to
`key_exchange`, and the settings show it beside the key exchange:

| Part | Fields | `reason_code` where it is not post-quantum grade |
|------|--------|-----------------------------------------------------|
| `database` | `engine` (`sqlcipher` or `sqlite`), `cipher`, `post_quantum`, `files` (state of `pegaprox.db` and `syslog.db`) | `sqlcipher_missing`, `sqlcipher_does_not_load`, `opt_out`, `conversion_failed`, `not_converted`, `unreadable` |
| `fields` | `cipher` (`AES-256-GCM`), `legacy_left`, `plaintext_left`, `undecryptable`, `post_quantum` | `legacy_left`, `legacy_left_standby`, `plaintext_left`, `undecryptable`, `no_field_key` |
| `key` | `tier`, `source`, `bits` (256), `field_key_bits` (256), `post_quantum` | `key_error`, `no_field_key` (`symmetric_256` and `no_master_key` when it is) |
| `files` | `cipher`, `legacy_left`, `undecryptable`, `files`, `post_quantum` | `legacy_left`, `undecryptable` |

Each part has `reason` in English and `reason_args`; `post_quantum` on top is true only when
all four are.

---

## 7. Known limitations

1. **No automatic key rotation.** Auto-migration encrypts a plain DB once;
   rotating an existing encryption key still means: stop service, re-encrypt
   with new key via `--migrate-db --rotate-from=<old-key-file>`, restart.
   The `--rotate-from` flag is on the roadmap; for now it's manual ATTACH +
   `sqlcipher_export`.
2. **The field key is not rotated with the master key.** Sensitive fields
   are sealed with their own key file, `config/.pegaprox_aes256.key`, and
   master key rotation does not re-wrap them. A backup of `config/` holds
   that key file, so treat it as secret.
3. **No second-factor at the DB layer.** A compromised host running
   PegaProx can read the DB. Compartmentalization (running clusters in
   separate VMs with separate keys) is the only mitigation.
4. **Plugin compatibility.** First-party plugins use `dbcrypto.connect()`
   and work transparently. Third-party community plugins that call
   `sqlite3.connect()` directly will **not** be able to read an encrypted
   DB - they need to be updated.

---

## 8. The capabilities of the virtual IP

The virtual IP of an HA group ([ha-virtual-ip.md](ha-virtual-ip.md)) needs two
capabilities on every member that may lead: `CAP_NET_ADMIN` to put the address on an
interface of its host and take it off again, and `CAP_NET_RAW` for the ARP and neighbour
discovery frames that ask who holds it and announce it. A process with `CAP_NET_RAW` can
send any frame on the host's links (ARP spoofing of other hosts on that LAN included),
one with `CAP_NET_ADMIN` can change the host's addresses and routes. Neither unit nor
image grants them for that reason; an admin adds them on the hosts that should hold the
address:

- apt and git (deploy.sh): the drop-in
  `/etc/systemd/system/pegaprox.service.d/60-virtual-ip.conf` with
  `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`. Taking it away: delete the file,
  `systemctl daemon-reload`, restart PegaProx.
- Docker: `docker-compose.vip.yml` (host network, the container starts as root and
  `setpriv` drops to the `pegaprox` user with exactly `NET_ADMIN`, `NET_RAW` and
  `NET_BIND_SERVICE`, no new privileges). Taking it away: start without that file. The
  container's user is root under it, so Docker runs the health check and every
  `docker exec` as root with the two capabilities added: the override's own health
  check drops to `pegaprox` with no capability and no new privileges before it asks
  `/api/health` (the image's would run code from `/app`, which `pegaprox` owns, as root).
  A shell in the container is `docker exec -u pegaprox`.
- RPM: runs as root and has both already.

Under the drop-in and the compose override both arrive as ambient capabilities, which
every program a process starts would inherit. PegaProx takes the two out of its ambient
set at its start, before its first thread: the process keeps them, and the programs it
starts (ssh, sshpass, scp, ipmitool, qemu-img on an import, pip during an update) get
neither of them, only `CAP_NET_BIND_SERVICE` as before. Its own restart in place (an
`execv`) hands them on right before the exec. Under RPM PegaProx runs as root, and so do
the programs it starts, as before the virtual IP: holding the two back changes nothing
there.

PegaProx checks them by trying (an address change on interface 0, which no host has, and
opening an `AF_PACKET` socket), never by reading capability bits, so a container's own
namespace counts as it should. It only ever changes the one address of the group, and
only the one it added itself (`config/ha_vip.json`). A future hardening of the unit with
`RestrictAddressFamilies=` has to keep `AF_NETLINK AF_PACKET`, and a
`CapabilityBoundingSet=` the two capabilities, or the virtual IP stops with
`no_privileges`.

---

## 9. Incus clusters: the client key and the pin

An Incus cluster ([incus.md](incus.md), Tech Preview) has no password: PegaProx logs in
with a TLS client certificate of its own, trusted on the cluster with a trust token or by
an admin, and the cluster is known by its server certificate.

**The key.** PegaProx makes the key itself (EC P-384) when the cluster is added or
enrolled anew; it never leaves the host it was made on except sealed.

- It is stored in `incus_identities.client_key_encrypted`, sealed with the field key like
  the other cluster credentials (AES-256-GCM, `config/.pegaprox_aes256.key`, see the
  limitations above). A rotation of that key re-seals it, and the HA sync carries it as it
  carries the other sealed columns. The certificates and fingerprints next to it are
  public.
- Python's `ssl` cannot load a key from memory. To load it, PegaProx writes key and
  certificate into a file in a fresh `0700` directory, on `/dev/shm` (a tmpfs) where it can,
  hands the file to OpenSSL and removes file and directory at once; the SSL context holds
  the key from then on.
- The config export carries PegaProx's certificate and fingerprints, never the key. No API
  answer and no log line holds it: error texts of the Incus client are scrubbed of private
  keys, of the trust token and of the `secret` of an operation.

**The trust token** goes only to the host the admin typed, and only after the certificate
that host presents matched the fingerprint in the token. It is neither stored nor logged
nor answered. The other addresses in the token are probed and kept as fallback hosts only
where they present the same certificate. The addresses of the members the cluster
lists become fallback hosts as well, by the same rule of what PegaProx dials; every
connection to them holds the same pin. Hosts follow the rule of the PBS and ESXi hosts:
no link-local address, no metadata service, loopback for an admin only.

**The pin.** The certificate of the cluster (its members share one) is the only trust
anchor of every connection to it: host names are not checked, since an Incus certificate
names whatever the host was called at install time, and urllib3 compares its SHA-256 as
well. Where OpenSSL refuses a self-signed certificate as an anchor, PegaProx falls back to
the fingerprint alone, and only after a probe showed the server still presents exactly the
pinned certificate. There is no setting that turns verification off.

- A certificate that changed (ACME, `incus cluster update-certificate`, another server at
  the address) takes the cluster offline with `INCUS_CERT_CHANGED`. PegaProx never takes it
  on its own; re-configuring the cluster with a new trust token pins the certificate that
  token names.
- No proxy, no plain HTTP, no redirect is followed. Every answer is read up to a cap,
  16 MB and 128 MB for the lists of every instance (`PEGAPROX_INCUS_BODY_MB`,
  `PEGAPROX_INCUS_LIST_MB`). Names and projects go into a path checked and quoted.
- Of an Incus operation only its description, state, error and progress texts reach the
  task list. The secrets of console and exec websockets in its metadata stay in PegaProx,
  and the operations of trust and join tokens are not listed at all.
- Delete removes PegaProx's certificate from the trust store of the cluster where Incus
  still answers; a re-enrolment removes the old one once the new one is stored. A restricted
  certificate cannot remove itself or the one before it (Incus 7.0 answers 403): the delete
  names the one left, the re-enrolment answers `old_certificate_removed: false`, for the
  admin to remove on the cluster.

---

*Maintainers: NS / MK. Last revised on the 0.9.9.3 SQLCipher rollout.*
