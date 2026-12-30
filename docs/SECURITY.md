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
  public. The new key of a certificate rotation under way waits in
  `incus_identities.pending_key_encrypted`, sealed, re-sealed and synced the same way, until
  it is the key in use or dropped.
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

**The image catalogue.** PegaProx fetches the simplestreams catalogue of the image remotes
an admin configured (Settings > Server), never a URL a caller names. The list is written by
`PUT /api/incus/image-remotes` only, which takes an admin whom no tenant or cluster list
limits. The bulk save of the server settings and a config restore never write it, so a form
that saves back an older read does not bring a removed remote back, and a restore does not
set a remote past that check.

- https only, checked against the system CA store with the host name; no proxy of the
  environment, no plain HTTP, no redirect to another host (one on the same host is followed,
  at most 3). Connect 5 s, each read 15 s, the index 20 s, a products file 90 s and the
  whole read of a remote 120 s. The index is read up to 1 MiB, a products file up to
  64 MiB, both as they stream in. One read per remote at a time; whoever asks meanwhile
  gets the rows kept, marked stale, and only a remote never read makes them wait.
- The host is resolved before the connection and refused when any address is loopback,
  private, shared (100.64/10), reserved or not public in another way, unless the remote is
  marked `allow_private`; link-local, metadata, multicast and unspecified addresses stay
  refused then too, also inside IPv6 transition addresses. The address the socket connected
  to is checked again before TLS starts, so a DNS answer that changed in between gets
  nowhere.
- No signature check. The Incus client (lxc/incus `shared/simplestreams`) checks none on
  the index and products files: it relies on TLS, and the Incus server checks the sha256 of
  every image file the products list names when it downloads it. PegaProx does the same.
  What PegaProx reads only decides what the list shows; the server URL of a pull is always
  the configured one, and Incus resolves the alias against it on its own.
- Only aliases, OS, release, variant, architecture, version and size are kept, each checked
  and bounded (an alias as `^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$` without `..`).
- A pull, from the catalogue or by the template download, takes an alias and a configured
  remote only: a body that names `server`, `protocol`, `secret`, `certificate` or `source`
  is refused. It is sent only with a caller (`incus_policy.caller_of`): none or a portal
  account is refused with `403` before anything goes out, and so is a caller confined to
  part of the cluster unless the project is one of its create grants with images of its own
  (below). One pull per alias, type and project runs at a time.
- Air-gap mode holds for pulls as well: the Incus members are sent to no remote on the
  internet (`409 INCUS_AIR_GAP`), only to one marked `allow_private`. The address checks
  above cover PegaProx's own catalogue read only; the Incus server resolves the remote it is
  told at pull time itself. The remotes are admin-only.

**Projects and grants.** A project of an Incus cluster is a pool key of `pool_permissions`
(users and directory groups, no schema change); a grant on one confines its holder
(`caller_is_scoped`). Which project a guest belongs to comes from the guest list, by the
guest's vmid, never from its name (two projects may hold the same one), and the pool cache is
dropped whenever a read of the list shows a guest that came, went or changed its project. Until
the guest rows are made of that read, a guest whose project changed is refused (`409`): the
grant checked and the project acted on come from the same read. A
project that was not read is no empty one: its grant reaches nothing, and a cache built over
it is kept for 25 s only. The project of a create or a pull is checked against the caller's
grants (`vm.create` or `pool.admin`) and the certificate before any request goes to Incus,
never taken from the request as it came; a confined caller's pull into a project without
images of its own is refused, since it would land in the image store the whole cluster
shares. A pull into a project the create could not use is refused before the download. The
limits of a project are set by an admin only (below); a guest write Incus refuses for one is a
`403 INCUS_PROJECT_LIMIT`.

**Who a write is made for.** Every route that writes to an Incus cluster hands the manager
the caller it authorized (`incus_policy.caller_of`: admin, user or confined; an API token at
its own role). Without one, for a portal account or for one of another cluster, the manager
reads and sends nothing (`403 INCUS_NO_CALLER`). A caller confined to some guests makes no
clone, no pool, no network and no upload (`403`), and a new guest or a pull only in a project
of a grant that carries `vm.create` or `pool.admin` (above): the routes refuse the rest, and
the manager again.

Three writes go out without a route, each as an admin: a snapshot task and a backup task of
Settings (made by an admin only; the backup goes out as `Caller(ADMIN, 'scheduler', <cluster>)`
and expires after 3 days), and after Force leader the switch of `boot.autostart` off on the
VMs an admin named for the members cut out. A power action takes no caller: it changes no config, device
or profile, so the policy has nothing to ask, and the power route checks the right of the
action on the guest (`vm.start`, `vm.stop`, `vm.restart`) before anything goes out.

**The policy of guest writes.** Every write to an Incus guest goes through one policy
(`core/incus_policy.py`), whichever dialog it comes from, and it checks what the write
changes, not the whole guest: removing a key or a device needs the same right as setting it.
The tables are in [incus.md](incus.md#what-needs-an-admin).

- `volatile.*` and `raw.*` are never written through PegaProx, not even by an admin. They
  hold Incus' own state, and they reach LXC, QEMU, AppArmor or seccomp unchanged.
- cloud-init runs code in the guest. After the create only an admin changes it, in either
  spelling: Incus still reads `user.user-data`, `user.vendor-data`, `user.network-config`
  and `user.meta-data` as cloud-init data when the `cloud-init.*` key is missing, so these
  four are no free `user.*` keys.
- A non-admin attaches only custom volumes that no other instance uses. A confined caller
  attaches only volumes PegaProx made for that guest (`user.pegaprox.owner` is the guest's
  uuid), and read-only ISOs. A missing volume and a foreign one get the same answer
  (`403 INCUS_FOREIGN_VOLUME`), so a volume name cannot be probed.
- NICs of non-admins join managed networks only, never with `nictype`, `parent`,
  `security.*` or a VLAN, and never a physical network, which would hand the host's
  interface to the guest.
- Changing the profile list, hiding a profile's device and removing the root disk are left
  to an admin. A non-admin creates and clones only with the profile `default`, in a project
  checked as above. No caller names an image server, a secret or a certificate in a create;
  a create goes past the policy before anything is read and again with the devices it
  sends, and its `architecture` is checked as a name.
- Each write is one PUT with the ETag PegaProx read (If-Match), so a change made by someone
  else in the meantime is never overwritten. It is never sent as a PATCH, because Incus
  keeps the keys a PATCH leaves out and refuses a device removed by one. If the guest under
  that name was deleted and made again, the uuid check sees it and nothing is written.
- The name of a new guest is claimed before its create is sent, and a create is sent once,
  never retried. The VM ID of a deleted guest is retired, so no grant, scheduled action or
  favorite of it can reach another guest; its ACL row is dropped as well, and a part of that
  cleanup that fails is audited as `vm.acl_cleanup_failed`.
- Values of `user.*`, cloud-init, `environment.*`, `systemd.credential.*`,
  `systemd.credential-binary.*`, `smbios11.*` and of a key that names a password, secret, token,
  credential, passphrase or private key are masked when a config is read, in the dry run of a
  create and in the audit line of a change (one rule for all three). The log names the keys of a
  change, never these values.
- A rollback of an account that is no admin is checked by the policy against the guest as it
  is now (the config, devices and profiles the snapshot puts back), so an old snapshot is no
  way around the foreign-volume and admin-only checks.

**`vm.exec`** opens a root shell inside an Incus guest without the guest's password
(`incus exec`). Whoever holds it on a guest owns that guest, whatever else their role allows
there.

- Admins have it. It is not in the user or viewer role, nor in any role template; a VM
  permission row that inherits the role never carries it (it is not in
  `ACL_INHERITED_VM_PERMISSIONS`), and a pool grant cannot carry it.
- It reaches anyone else only through the VM permission row of the guest that grants the
  account the guest (by its name, by one of its directory groups, or `*`), does not inherit
  the role and lists `vm.exec` itself. A row naming a group or `*` hands the shell to every
  account it grants the guest. A custom role may carry the right, but the shell is
  not handed out by a role: a role made with every box ticked would give a root shell in
  every guest it reaches. Only someone who holds it hands it out on a row, a denial and the
  role of an API token cap it, and the permission editor shows a warning next to it.
- The shell also needs `vm.console` on the guest. Both rights are checked again every 30 s
  while it is open; a shell whose right went is hung up, and Incus kills the shell in the
  guest (programs it started in the background keep running).
- The console window offers Shell only where the guest permissions of the account name
  `vm.exec` (`GET /api/clusters/<id>/guest-permissions`), decided by the same per-VM check.
  The UI is no gate: an answer that does not come is no Shell, and the terminal socket asks
  the server again whatever the page shows.

**Console, shell and events.**

- Order of the checks: a standby that serves no users refuses consoles first, before any
  call to the cluster. Then the sign-in, the console check of the guest and the shell
  right, then the console budgets (per session, per account, per instance) and
  `PEGAPROX_INCUS_RELAYS_MAX` (64 Incus terminals at once). Only after all of them does
  PegaProx talk to the cluster, and the guest is checked by its uuid, so a guest made again
  under the same name is not reached. A shell is sent only as `interactive` with
  `wait-for-websocket`, and both sockets have to connect within 10 s.
- Taking a console over (`force`) is for admins only, and it is audited.
- The terminal socket of the page carries a short-lived token, the mode and the terminal
  size only: no ticket, host or port.
- The secrets of a console or exec operation are used only to connect its sockets. They
  are never sent to the page, logged, put in the audit or a task row, or put in an error;
  where Incus puts one into an error text, PegaProx removes it. The audit records the mode
  and the guest only ("Console opened: lxc/101", "Shell opened: lxc/101").
- Of each event PegaProx keeps only the type, action and project, and the id, class and
  status of an operation. The rest (the socket secrets a server may put there, the command's
  environment) is dropped when the event is read, and no event is logged. An event message
  is at most 1 MiB, each frame must come whole within 30 s, and there is one stream per
  cluster.

**The SPICE console.**

- Rights: `vm.console` on the VM (`_console_authz`: cluster reach and the VM's ACL or pool
  grant) when the session is made, on every channel socket, and again every 30 seconds on
  the main channel; a failed check ends the whole console. The account is read from its own
  row each time; a disabled account, a portal-only account and an account that cannot be
  read twice in a row are refused. `force` is an administrator's.
- The session id: 32 random bytes, bound to the account, the session or API token it was
  made with (its end ends the console), the cluster and the VM; 60 seconds to the first
  channel, one main channel per id, and the id is gone with the console. It is the only
  thing in the browser's socket address (spice-html5 prints that address on errors, and the
  page glue removes it from the console and the message area as well).
- Incus' secrets: the operation's two secrets (data and control) stay in the PegaProx
  process. They never reach the browser, a log line, the audit log, a task row or an error
  text; error texts of Incus pass the client's scrub. The data secret is dropped when the
  console closes.
- Order of the checks on every channel: a standby that serves no users refuses first; then
  the session id, the account, the rights, the cluster; Incus is asked nothing before the
  main channel came and passed all of them.
- Budgets: one console hold per console (the console budgets of the instance, account and
  session), `PEGAPROX_INCUS_SPICE_CHANNELS` (12) of `PEGAPROX_INCUS_RELAYS_MAX` (64) taken at
  once when the main channel comes, at most 12 channels, 1 MiB per message either way, 8
  sessions per account, an idle limit of 30 minutes. A control socket left open would hold
  the console lock of the VM (the text console's as well): it closes on every way the
  console ends, the shutdown of PegaProx included.
- The socket answers the subprotocol `binary` on the SPICE route only; every other socket
  answers as before.
- Audit: `vm.console` "SPICE console opened: qemu/<vmid>", with "(taken over)" for a forced
  one.

**HA and federation.** On the Incus API only `POST /1.0/instances/<name>/console` and
`POST /1.0/instances/<name>/exec` count as console calls, which pass in every role. Every
other Incus call that writes needs the lease, deleting a console log included, and so do
the Proxmox VE console words used as instance names: an instance called `vncproxy` is
written to, renamed and deleted like any other. The ISO upload uses a socket of its own:
it asks the HA guard and the federation lease before it connects, and again once the
connection is up, before a byte is sent. Another site of the federation may run the Incus
routes of pools, networks and the catalogue as one of its accounts, checked at the site that
leads the cluster as for a local one; the connection check, which reads the client
certificate and the pin, is not relayed. The console, the shell and the graphical console of
an Incus guest do not open through another site in this release. The POST that makes a SPICE
session counts as a console call (`ha.CONSOLE_WRITES`): a standby that serves users opens it
itself, and its channels come to the same instance.

**Storage, ISO uploads and networks.**

- No paths. A storage pool is created from a driver and, per member, a disk of the member's
  own disk list (picked by its `/dev/disk/by-id` name) or the size of a loop file. PegaProx
  sends no `source` path of its own and no other config key. A bridge takes the guided keys
  only (addresses, NAT, DHCP, DNS domain, MTU); `parent`, `bridge.external_interfaces` and
  `raw.*` are refused. PegaProx never sets `source.wipe`.
- A disk is listed as free when it has no partitions and no Incus pool uses it. That is all
  `/1.0/resources` tells of a disk, so one that an LVM PV, a ZFS or RAID member or a file
  system uses whole looks free too. Incus formats the disks picked, and a create with a disk
  needs `"wipe": true` in its body (`400 INCUS_POOL_WIPE_UNCONFIRMED` without it).
- Deleting a volume goes through the policy of the guest writes: a non-admin deletes no ISO
  and no volume another guest uses, and a volume that is missing answers the same as one
  that is not the caller's.
- What a confined user sees: the volumes of a pool carry the VM ID of their guest (its own
  disk, a volume made for it, a volume attached to it), and the route drops the rows of
  other guests. The overview of networks and pools is cut to the caller's guests. A volume
  list gives the number of users of a volume, never their names. A custom volume of nobody
  (no owner tag, or a guest of another tenant) is not listed to a confined account.
- ISO uploads: the size cap (`PEGAPROX_INCUS_ISO_MAX_GB`, 8 GiB by default, at most 100)
  and the one upload per cluster are checked against the length the request states before
  its body is parsed, so a refused upload is never spooled to disk; a body without a length
  is refused (`411`). The cluster slot is claimed before the body is spooled, and a body the
  temp dir of the host cannot hold is refused (`507 INCUS_NO_TEMP_SPACE`). The file goes to Incus streamed with its length in pieces of 1 MiB,
  never buffered and never sent twice. A stream that ends short is cut, so Incus never takes
  a part for the whole.
- Take-backs: a pool or network create is refused while a member is offline. A pending row
  counts as made before its request goes out, so a lost answer is taken back as well. A
  take-back deletes only a pool or network that is Pending or Errored, never a Created one.
- The connection check reads only. Each address is probed with a client of its own on the
  pinned certificate; the report holds fingerprints (16 hex characters), names, versions and
  timings, never a key, a certificate or a token.
- Budgets: one create per pool or network name, one ISO upload and one connection check per
  cluster at a time, claimed in one locked step. The network and pool overview is read in
  two calls and kept for 30 seconds.

**Moves and maintenance.**

- A move needs a caller (`403 INCUS_NO_CALLER` without one) and `vm.migrate` on the guest; a
  confined caller moves only to a member one of their guests runs on, read fresh. A bulk run
  asks again before each guest whether its starter may still move it, and moves for them.
  Every route that names a member checks it against the members Incus listed before the
  manager acts: a name that is no member reaches nothing, and members that were not read are
  an error, not "no member".
- The answer reports the member PegaProx read back from Incus. A lost answer is resolved by
  reading the guest and the operation list back, never by sending again; the same holds for
  an evacuation, a restore and a backup.
- Maintenance and node updates take no caller, as on Proxmox VE: `node.maintenance` or
  `node.update` (plus `node.reboot` for a reboot) and `require_unconfined` decide in the route
  (`tests/test_incus_maintenance_takes_no_caller.py` pins every call). The evacuation mode
  comes from an allowlist (no `refresh-migrate`), and the last online member is not evacuated.
  A maintenance task names guests only in `failed_vms`, `pending_vms` and `current_vm`, which a
  confined caller does not get; its `error` and `note` give counts only.
- `/api/cross-cluster-migrate*` and `/api/federation/migrate` lie outside the route gate (no
  `/api/clusters/<id>` path). The first two refuse an Incus source or target with `400
  NOT_ON_INCUS` after their access checks; the federation move refuses a guest of an Incus
  cluster of this site the same way, after the checks of the source and before the target site
  is asked for a token, and an Incus cluster of this site takes no guest from another site
  (`400`, as any cluster that is not Proxmox VE). The answer names Hypervisor Migration (below),
  which moves a guest between the clusters of one PegaProx; `/api/xhm/*` is outside the gate as
  well and checks the cluster types itself.

**Healing.** `cluster.healing_threshold` is an admin's: the route asks the admin role, `ha.config`
and that the caller is not confined, and the manager refuses any caller that is no admin of this
cluster (`403`, fail closed). The write is a PATCH of that one key with `If-Match` (the ETag of the
read right before it): a key another admin set meanwhile is never overwritten, and the member keys
of the server (its addresses) are never written back. A lost answer is read back, never sent
twice. Without a remote pool a threshold above 0 is refused unless the admin accepts it
(`accept_local`). The status gives a confined caller only whether healing is on, the members their
guests are on, and their own guests; the thresholds and pools are the cluster's. A status that was
not read is an error, never `{}` ("off").

**The balancer.** It moves guests on its own, so it acts only where it may:

- never on a standby (`ha.is_active()` at the top of every check and of the round of the loop),
  never without the federation lease on an enrolled cluster, and `ha.confirm_step` right before
  every move;
- it moves as `Caller(ADMIN, 'balancer')` through the same move as an admin's (phase 3a), live and
  without restart, so every check of that move holds (backups, devices, target in maintenance);
- `dry_run` stays on for an Incus cluster until an admin turns it off, and a `dry_run` that is no
  boolean counts as on;
- what it cannot read (the members' load, the excluded guests, a stale project, the cluster
  settings) stops it, never reads as "nothing in the way";
- one move per check, at most 6 candidates read and 30 s of reads per check, and no check while a
  move of the balancer still runs;
- *Balance now* is refused for a confined caller, as on Proxmox VE.

**SSH to the members.**

- Only to the address Incus names for that member (`member_node_ip`: no loopback unless the
  cluster itself was added at one, no link-local or metadata address) and its port
  (`node_ssh_port`); a URL node name that is no member dials nothing. `ssh_disabled` and a
  paused cluster stop it before any socket opens.
- Only the stored key logs in: no password, no agent, no key files of the host. The key is an
  encrypted column (`clusters.ssh_key_encrypted`, covered by the key rotation), editable but
  never in an answer, an export, the audit log, the server log or an error text
  (`tests/test_incus_ssh_exec.py`, `tests/test_incus_ssh_key_setting.py`).
- Host keys: trust on first use into `config/.ssh_known_hosts` with reject-on-change, strict by
  env or on a standby, checked before authentication. Every command asks the HA guard and the
  federation lease (`ha_transport.guard_client`); a refusal is raised as such.
- Commands are constants with integers only (journal line counts, time limits); nothing of a
  request goes into a command line. What a change of a member's DNS, hosts file or timezone
  carries (the text, the zone, the digest it is bound to) goes on the command's stdin
  (`_ssh_exec(stdin=)`); the zone is checked by a strict pattern before and by the shell once more
  on the member. Root commands go through `sudo -n`. `incus.socket` and `incus.service`
  are never stopped: that would stop the member's guests.
- A reboot is proven by a changed boot id plus Incus answering for the member. The boot id of
  before is kept in memory only: after a restart of PegaProx in the middle of a reboot, the
  rolling update falls back to the uptime check of the other cluster kinds.
- The member shell is the node shell as it is: consoles on a standby first, then `node.shell`,
  not for a confined caller, at the member's address only, with the login the operator types.
- **DNS, hosts and time of a member** (`core/incus_member_system.py`): `node.view` and
  `node.network` as on Proxmox VE, `require_unconfined` on all six routes (the time read too), and
  the Caller refused again in the manager (missing, of another cluster, portal, confined), each
  before anything is read. A write is bound to the digest of what was shown: PegaProx reads the file
  first and refuses a changed one before anything is sent, and the member compares it again in the
  command that replaces the file. That command also refuses a link and a file that is not regular,
  writes a temp file of a random name (`mktemp`) in the same directory, checks it against the digest
  of what was sent (a stdin cut short writes nothing), sets 0644 root:root, syncs it and renames it
  onto the path (`mv -T`: a directory in its place makes the rename fail); every exit before the
  rename removes that temp file and nothing else (a command the member's `timeout` has to kill
  leaves it behind: nothing reads it, and no later write removes it). The compare and the rename are
  milliseconds apart in that one command: a change another program makes to the file inside that
  window is replaced, as no lock of PegaProx binds other programs.
  `/etc/resolv.conf` is written only where no manager owns it (a DHCP client of the member
  included), checked at the read and again in the write command right before the compare, and a
  manager PegaProx cannot rule out counts as one. A hosts file that is no UTF-8 is shown, never
  written. A network configuration is never written, the clock never set. A change is sent once its
  exec request may have reached the member; a lost answer is read back after the member's own time
  limit, counted from when the command was handed to the member, never sent again; an outcome not
  known (a read back that failed or was refused at the exit included) is said so and keeps the
  claim of the file for a minute. The keys of cloud-init in a config (or `cloud.cfg.d`) the login
  may not read are read as root (`sudo -n`), those lines only.
  Reads pass the HA guard as reads (`ha.reading()`), a write asks for the lease. Error texts name
  neither the SSH login nor an address of the member (text the member printed is scrubbed of both).
  Audit rows of the hosts file carry sizes and digests, never its text
  (`tests/test_incus_member_system.py`).

**Backups.**

- List, create and delete need the rights of Proxmox VE (`backup.view`, `backup.create` or
  `backup.delete`, or `vm.backup` through a grant on the guest) and go out with the caller the
  route checked; the manager refuses a write without one (`403`, fail closed).
- **Export.** A backup is the whole guest, its disks and its secrets: an admin's only (the role
  and the Caller), and only where consoles open (`ha.consoles_here`). The tarball is streamed
  with an idle and a total deadline and never read into memory, never past the length Incus
  says (without one at most the bytes an import takes, `PEGAPROX_INCUS_BACKUP_MAX_GB`), the answer says
  `Cache-Control: no-store`, and every export is audited (`backup.exported`). One per user and
  `PEGAPROX_INCUS_EXPORTS_MAX` at once bound what a signed-in admin can hold open.
- **Import.** An admin's only. The size cap, the one import per cluster and the checks of name,
  member and space hold before the body is read; `application/octet-stream` is taken by this
  route alone. The body goes to the member as it arrives, the page may stall it for 60 s at
  most, and a short body is cut so Incus never takes it for a whole one. The guest Incus made
  is checked by the write policy as a create (`volatile.*` aside, which every backup carries)
  and for a uuid another guest has: a refused one is deleted before it is started, protection
  against delete taken off first, and audited (`backup.import_refused`). The check runs when the
  operation of the import ends: a PegaProx that stops or restarts before that leaves the guest
  unchecked. It stays stopped, gets its VM ID at the next refresh like a guest made outside
  PegaProx, and its task says PegaProx stopped following it; check it by hand.

**The UI follows the gate.** The UI offers an Incus feature only while every route it needs
is one the gate of the server lets through (`web/src/constants.js` `INCUS_FEATURES`,
`incusCan()`; the gate is `pegaprox/core/incus_routes.py`), and
`tests/test_incus_ui_flags_match_the_gate.py` holds the two together. The checks that matter
stay on the server: the policy, the project rule of the create and the pull, the unconfined
rule of the pool, the network and the upload, and the permission of each route. The UI hides
what a caller may not do and shows the refusal the server gives. A list or check that was not
read (the move check, backups, a journal, the capacity preview, the projects, the limits, the
healing status, the DNS, hosts file and time of a member) is shown as an error with its reason,
never as "none", "no limits", "off", "nothing blocks", an empty file or UTC; no move goes out that a block of the check refuses, and no cold move of a
running guest without the operator's restart tick. The backup file of an import is sent as the
raw body, so the server reads its length and enforces the cap before the body.

**Moves, maintenance and the update rows.** A move with restart needs `vm.stop` on the guest as
well as `vm.migrate` (route, bulk run, bulk request), as the shutdown it makes is what `vm.stop`
gates on the power route. `enable` of the maintenance route is a boolean; a string is refused
before anything is sent. The rows of an update task reach a caller confined to the guests of a
member (the node progress and status), so they name neither the SSH login nor the member's
address ("SSH connection established", "<member> refused the login with the stored SSH key");
the detail is in the server log. The apt routes, which are unconfined only, keep it.

**Moves to and from other clusters (Hypervisor Migration).** A move with an Incus side copies the
whole guest, its disks and its secrets, so it is an admin's only:

- `/api/xhm/plan`, `/api/xhm/migrate` and `/api/xhm/migrations/<id>/cancel` ask `acts_as_admin`
  before anything of either cluster is read. Each Incus side gets a Caller of its own
  (`incus_caller`), which must be an admin's, else `403 INCUS_NO_CALLER` (fail closed); the plan and
  the run of each leg ask for it again themselves. The task keeps both Callers next to the user and
  the address of the request; neither reaches the record of the task, its log or its live updates.
  Every other gate of Hypervisor Migration holds as before: `vm.migrate` on the source, `vm.delete`
  with `remove_source`, access to both clusters, not confined on the target, the federation lease
  on both, the tenant quota. One move of a guest at a time, decided where the task is registered
  (under the lock of the registry).
- The record of such a move and its SSE frames reach admins only. `xhm.migration.started`,
  `.completed` and `.failed` name the user who started the move and the address of the request, for
  every direction (the terminal rows said `system` before); `xhm.migration.cancel_requested` names
  who asked.
- **The source goes last**, after two identity checks: the new guest is read back and is the one
  the move made (the uuid of the import or the one PegaProx gave the copy on Incus, the name, the
  mark of the move in its description and the copied volume on Proxmox VE), and the source is still
  the guest that was copied, and stopped (its uuid on Incus; `smbios1`, `vmgenid`, meta and its
  disks, or the config of a container, on Proxmox VE). Between two Incus clusters the backups of a
  source that goes are named by the start (`drop_backups`) and read by the start route before it
  answers, which refuses one it does not name (`409`, with every name); they are read again right
  before the source goes: one the move did not let go keeps it. Toward Proxmox VE an Incus source
  that goes must have no backups besides the move's own, whatever `drop_backups` names: the move
  fails before anything is made (delete them first, or keep the source), and they are read again
  before the delete. The NICs of an Incus source are mapped by device name, so a NIC added after the
  plan gets no other NIC's network: a `network_map` that names one NIC by its device name must name
  each one so, and only one that names none goes by the network, then the place. A lost answer is
  read back from both sides, never sent again. Once the delete of the source may have gone out,
  nothing that is not known (an answer lost, a read-back that broke) lets a move take the copy back:
  it stays, and the move says the state of the source is not known.
- **What a failed move takes back** is only what it made: on Proxmox VE a VM or a container whose
  description carries the mark of the move (the VM ID was free when the move began, nothing holds
  it during the copy, and a guest made meanwhile under it is left alone), on Incus the guest of the
  move's uuid. One that cannot be read is named as left, never taken for gone.
- **Tarballs, both ways.** PegaProx checks every tarball of a move before it sends or uses a byte of
  its data: a name that is absolute, holds `..` or lies behind a symlink, a hard link to what the
  tree does not hold before it, a symlink whose own target climbs out of the tree (an absolute one
  points into the guest's own root and is kept; a chain of links is resolved by the guest, in its own
  root, and nothing is written behind a link), a block device, a character device other than those
  a container is given anyway (`null`, `zero`, `full`, `random`, `urandom`, `tty`, `console`,
  `ptmx`, `tun`, `fuse`, and the whiteout `0:0` of an overlay), more than 4,194,304 files and links
  by name (the hard link check keeps a hash of each; directories and a name that comes again count
  toward the size cap of the move only, as every byte of the tar does), a global pax header and a header record past 64 KiB are refused, in a vzdump read from a Proxmox VE node and in a backup read from Incus, before anything
  of the guest is made. The `index.yaml` of an export is read up to 1 MiB (as Incus reads it), and
  only its top-level fields are parsed. What vzdump writes in front of the root (`pct.conf`,
  `pct.fw`) is never passed on as the guest's, and an entry before the root is refused. The index
  PegaProx writes holds no `volatile.*` key and is checked against the layout Incus 7.0.2 imported
  before the upload starts, since Incus refuses a bad tarball only after the whole upload is spooled
  on its member.
- **Owners.** No id past 65535 is passed on toward either side: an unprivileged container of
  Proxmox VE maps 65536 ids, and a tree with host ids passed as it is would give the guest's files to
  nobody or to a range of host ids.
- **Node commands** are constants with validated values, each quoted as one word (`pvesm path`,
  `lvchange -ay`, `blockdev --getsize64`, `stat -L -c %s`, `dd if=`, `dd of=`, `pvesm alloc`, `pvesm
  free`, `vzdump <int>`, `test -e`, `rm -f --` of a path `pvesm path` named and that is checked:
  absolute, plain characters, no `..`, ending in the move's own file name). A volume id from a guest
  config and a path pvesm printed never reach a shell as code. Guests on Proxmox VE are made,
  started and destroyed over its API. A bridge of the network map is checked against the node's
  bridges before it goes into a property string, where a `,` would add options. The free space of
  the Incus members is read with one constant command (`df -P -B1 /var/lib/incus/backups`).
- **Temporary objects.** The temporary backup of a move out of Incus is deleted on every exit and
  expires after 6 hours otherwise; one whose create got no answer is looked for until it would
  expire and deleted once Incus made it, never while its create may run. The scratch directory is
  new for each move (`mkdir` `0700`, owned by PegaProx, never followed through a link, for a VM as
  for a container) and removed on every exit; a lock file in it marks it in use, and the next move
  removes those whose lock no process holds (a PegaProx that was killed), never one without the mark
  or of another user; the spool files in it are made with `O_EXCL | O_NOFOLLOW`, mode `0600`, and
  the host keeps 1 GiB free. A disk streams in pieces of 4 MiB and is never held whole. The registry
  of moves is held in memory: what a move made when PegaProx stopped under it stays until the 6-hour
  expiry or an admin removes it ([incus.md](incus.md#through-the-pegaprox-host)).
- **Between two Incus clusters** PegaProx makes two REST calls and the target dials the source. The
  migration secrets are in the answer of the source request only; PegaProx hands them, the URL of the
  source operation and the pinned certificate of the source to the target in one request body and
  keeps them nowhere else. Every text of a move (its answer, log lines, the task record and its live
  updates, the audit rows) passes a scrubber that holds the secrets, the operation id and its URL,
  also when Incus echoes them in a failure text. The wire log of the HTTP library at DEBUG level
  (urllib3) names the path of every request, the operation's too, but no secret.

**Storage moves inside the cluster.**

- **Move Disk** of an Incus guest: `vm.config`, not confined, and `vm.stop` with `restart` (route);
  the manager refuses a missing, portal or confined caller as well. Backups of the guest are never
  deleted unasked: Incus deletes them with a pool move, so the move needs `drop_backups` with the
  name of each, as the dialog showed them (a backup made after that read is not among them and
  refuses the move; `true` names none and is refused), and they are read again right before the
  move goes out, on both paths (one not let go stops it), with the
  operation list (a backup of the guest that runs stops it, and so does a list that cannot be
  read). No backup is made through PegaProx while the disk moves (`409 INCUS_DISK_MOVING`); a
  backup through PegaProx and that last read hold the same lock of the guest from their check to
  their POST, so one cannot slip between the other's check and its POST. A backup made directly
  against Incus after that last read still goes with the move. `drop_backups` is a backup delete
  and asks what the backup delete asks (`backup.delete` of the role or a grant carrying `vm.backup`,
  and `vm.backup` on the guest). No move while the guest is the source of a running Hypervisor
  Migration (its temporary backup would go with it), and no such migration while its disk moves.
  One Move Disk of a guest at a time. After a lost answer the outcome is settled by a read only: a
  disk read on the target pool has moved (with restart the guest is started there), a move the
  operation list names is followed; while neither tells, the guest stays held and no start is sent.
  A guest counts as gone only once the operation list was read and names no move of it that runs
  (inside Incus' move window its name answers 404).
- **The volume move:** `storage.config`, not confined; a caller who is no admin needs `vm.config` on
  each guest the volume is attached to, and moves none a profile uses. Every user of the volume is
  checked: one with more than 1000 users is refused, not checked in part. A guest that runs is named
  only to a caller who passed those checks. While the move runs PegaProx attaches the volume to no
  guest (`409 INCUS_VOLUME_MOVING`). Audit `incus.volume_moved`.
  Another site of the federation does not relay it (`FED_RELAY_RULE`, `move`).

**The admin bar of the 4b writes.** A profile, a project and its limits change what every tenant
on the cluster sees, and the client certificate is the cluster's credential. Their writes, and the
editor's read of a project, check in this order before anything of Incus or of the cluster config
is read: the admin role (`acts_as_admin` on the active instance), `refuse_confined` (a tenant admin
or a custom role limited to a tenant or to clusters gets `403`), the cluster access, the body, then
the Caller; the manager refuses again without an admin's Caller (`INCUS_NO_CALLER`,
`INCUS_ADMIN_ONLY`). A refusal asks nothing of Incus and writes no audit row, and another site of
the federation relays none of these routes.

**Profiles, projects and limits.** `raw.*` and `volatile.*` keys are refused for every caller; a
profile's config and devices go through the policy of a guest's (`incus_policy.check_profile`, by
the diff). Every change is bound to what the admin saw: a diff against a fresh read, sent as a `PUT`
with `If-Match` of the ETag the editor loaded (Incus checks no write without one, so none goes out
without it, and a project write is a `PUT` of the whole project because 7.0.2's `PATCH` drops what
it is not sent). The project a profile write lands in is read first and named in the call, and a
write into another project than asked, or to a profile guests use, needs a confirm. A certificate
restricted to some projects makes or writes no profile of another project (refused before anything
is sent, a create that would land in `default` included).
A lost answer is read back, never sent again; an unknown outcome keeps the claim on that profile or
project for up to 300 s and is audited as `<object>.<verb>_unknown`, never as a change. A grant is
keyed by the project's name: a create, a rename (both names) and a delete are refused while a grant
names the project, and the grant route takes the same claim and checks with Incus, under it, that
no rename runs and then that the project exists (a rename that ends between the two leaves no grant
on the old name); every way out but the grant, an error included, lets go of the claim. A delete
never carries `?force`. Reads are masked for every caller, and a
confined caller reads only the projects it holds a grant on and sees no guest of another tenant
among a profile's users. Audit rows name keys and devices, never a value; `limits_changed` holds
old and new values.

**The client certificate.** The rotation needs the cluster's name as its confirm and runs once per
cluster at a time; a re-configure without a token takes the same claim, so it never installs a
manager with a certificate a rotation is retiring. The new pair is stored as pending, sealed and
synced to disk, before anything is written to Incus (a sync that fails ends the rotation there); it becomes the identity only once it signed in, at once or, after a stop of
PegaProx in between, at the next connect, which tries it only when a host that presented the pinned
certificate refused the stored one (each host's pin is checked on each try); while it signs in and
is not stored yet, no rotation stages another (`409 INCUS_ROTATION_NOT_STORED`), nor while a
pending pair left beside the stored one could not be settled first (unrestricted it is listed below
unless Incus shows it gone, restricted it is dropped once the stored pair is seen to sign in). The
new certificate is stored before the old one leaves the trust store; a lost add is taken back by its
own fingerprint, never sent again, and a removal that cannot be read back keeps the claim up to
300 s and says the old certificate may still be trusted. An old certificate not seen removed stays
on a list the cluster list shows (`incus_old_certificates`) until a read after a start shows it gone,
PegaProx removes it, or an admin limited to no tenant or clusters takes it off; each writes its audit
row (`incus.identity.old_gone`, `old_removed`, `old_cleared`). One listed under the server pinned
before a re-configure with a token pinned another is never settled by what the new server shows:
only an admin takes it off, and the cluster list names its server
(`incus_old_certificates_elsewhere`); one a rotation of the manager before lists after that
re-configure is listed under the server that rotation spoke to, and it drops only the pending pair
it staged itself. That re-configure lists a pending pair it replaces itself, under the server pinned
before, and a rotation stages its pair under the same lock as its store, so none of a manager that
was replaced is staged. A new certificate Incus took in a rotation
that failed and is not seen to have dropped again goes on that list too (`incus.identity.new_listed`).
None leaves the list unseen: with 16 on it a rotation is refused before anything is written to
Incus (`409 INCUS_OLD_CERTIFICATES_FULL`). A rotation stores its pair only while its manager is still the
installed one, under the lock a re-configure swaps managers under, so it never writes over a
re-enrolment with a token (`409 CLUSTER_CHANGED`); that re-enrolment stays free of the rotation's
claim, it is the way back. Its failure path reads the identity to restore under that lock and
writes it back only where its own rollback did not take the new one, so it never writes a pair a
rotation retired over the rotation's commit, nor clears a pending pair. A standby tries a pending
pair to sign in and writes nothing. A rotation goes only while Incus shows the entry restricted or
unrestricted as PegaProx stored it (`409 INCUS_RESTRICTION_CHANGED` before anything is written, a
pending pair it would settle included): the kind of rotation Incus does and the one PegaProx tracks
and takes back on a restart are the same. A delete of the cluster waits for a rotation, removes the old
certificates still listed and a pending one where it can, and names the ones that may stay
trusted in its answer and its audit row; where it could not read their list it says so instead,
and `incus config trust list` shows what is left. A
hand-over in the middle of a restricted swap leaves the pair the
swap put in Incus trusted for its projects until an Incus admin removes it: the new active instance
never received it, and its re-configure with a token removes only the certificate it knows
([incus.md](incus.md#with-pegaprox-ha)).
`incus.identity.rotated` names the request user and the first 12 characters of both fingerprints,
never a key or a PEM; a rotation that failed writes no row while the old certificate still signs
in; where that cannot be told, `incus.identity.rotate_unknown` names the request user and the first
12 characters of the old fingerprint.

**Re-pin, hardware, warnings.** The SSH re-pin takes its hosts from `member_node_ip` (no link-local,
metadata or loopback address) and its ports from `node_ssh_port`, never from the request, drops
only the pin of each (host, port) a member is dialled at (`ssh_security.remove_host_key_pairs`: a pin
of that host on another port stays, and a line naming other hosts beside it keeps them), nothing
while the members are not read, and keeps the pin of a
host another cluster dials unless the caller could re-pin that cluster too: it reaches it and no pool
or VM grant confines it there (`caller_is_scoped`; IPv6 compared without its brackets). One rule
(`_hosts_others_dial`) serves the re-pin of either cluster type and the delete of a cluster: the host,
the node endpoints and the resolved node addresses of each other cluster, the members of an Incus
cluster from one read, and an Incus cluster whose members were not read counts as dialling every
host, so its pins stay unless the caller could re-pin it. The node addresses of a Proxmox VE cluster
are the ones PegaProx resolved since its start: after a restart a node not dialled yet is not counted.
A host PegaProx dials as a backup server, an ESXi server or a QNetd host always keeps its pin
(`_other_ssh_hosts`; those not read is a 500, nothing dropped). A pin file that could not be read or
rewritten (a directory without search permission is no missing file) is an error, never a removal:
the re-pin of either type answers 500, the delete of a cluster logs it and counts nothing removed.
Both drop only the matched names of a line that names other hosts beside them. A member's hardware needs `node.view` and `require_unconfined`;
a name that is no member reaches nothing, and the answer is capped at 4 MiB with the system, board
and chassis identifiers left out. The warnings need the server-wide right `can_edit`: a restricted
certificate's `403` is read as not read, and PegaProx writes nothing to them. Their alerts follow
the alert scope (a confined user sees those of its own guests, none of a member or the cluster),
with the text scrubbed and cut to 500 characters.

**Drift, the hardening check and the CVE scan.** Reads, previews, audit lines and drift mask by one
rule (`incus_guests.masked_key`), for config keys and the fields of a device alike: drift baselines
and events never hold the value of a `cloud-init.*`, `user.*`, `environment.*`,
`systemd.credential.*`, `systemd.credential-binary.*` or `smbios11.*` key (masked on read as well),
of a key that names a credential (password, secret, token, key, passphrase, private, credential), or
a host path or proxy address of a device: a digest stands in (`<redacted:` + 16 hex of sha256 + `>`). The digest
is not keyed, as on Proxmox VE: whoever may read the drift can test a guessed value against it, so it
hides a long or random value, not a short one that can be guessed. The drift
routes keep their rights and refuse a caller limited to some guests; a manual scan, a baseline
reset, an acknowledgement and a Promote write an audit row with the request user and address. The hardening check and the
CVE scan are SSH commands built from constants only, write nothing on the member and pass the HA
guard as reads (`ha.reading()`, `tests/test_ha_exits.py`); apply, rollback, the debsecan install and
the compensations stay refused by the gate. The two SSH controls leave undecided what an `Include`
outside `sshd_config.d/*.conf` may change. One CVE scan per cluster runs at a time, of the cluster or
of a member, so an older one never resolves what a newer one found, and each writes an audit row with
the request user and address (`node.cve_scanned`, `cluster.cve_scanned`). Costs, the migration history
and the topology are scoped for a confined caller as on Proxmox VE (`scope_vm_rows`,
`user_can_access_vm`, `caller_guest_nodes`); the topology of an Incus cluster shows such a caller a
network only once one of its guests is on it, where the Proxmox VE graph shows every bridge of its
nodes.

---

*Maintainers: NS / MK. Last revised on the 0.9.9.3 SQLCipher rollout.*
