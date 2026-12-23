#!/usr/bin/env bash
# SQLCipher for PegaProx where requirements.txt has no package of it: 32-bit ARM (the
# Docker arm/v7 image, a Raspberry Pi with deploy.sh) and any other Linux machine without
# a wheel.
#
#   install.sh [--from-source] <python>   SQLCipher into the Python PegaProx runs with
#                                         (--from-source: the build, on any Linux machine)
#   install.sh --check <python>           only say whether that one loads SQLCipher
#
# <python> is the interpreter of the install (venv/bin/python, or the image's python3).
# Nothing happens where it loads SQLCipher already, where requirements.txt brings a package
# (Linux x86_64 and aarch64, macOS, Windows), or where a sqlcipher3 or sqlcipher3-binary is
# installed that does not load: the two share one module directory and must never land
# side by side, and an installed one is the admin's. Otherwise it takes a sqlcipher3 wheel
# for this machine where PyPI has one (32-bit x86), and builds the pinned sqlcipher3 source
# where not (--from-source goes straight there).
#
# The source is not in requirements.txt because pip builds it with conan, which does not
# know armv7l, and one line pip cannot build stops the whole `pip install -r`. Built here
# without conan it compiles the SQLCipher it carries and links the system OpenSSL (Debian:
# gcc python3-dev libssl-dev), so OpenSSL updates come with apt. The build tools go into a
# throwaway venv, not into PegaProx's. What it installs must open a keyed database that is
# not plain SQLite on disk, or it comes out again.
#
# Exit 0: <python> loads SQLCipher. 1: it does not, PegaProx keeps plain SQLite with its
# secrets AES-256-GCM encrypted and the next run of this tries again. 2: wrong usage.
# A database PegaProx finds plain is encrypted at its next start (docs/SECURITY.md).
set -euo pipefail

SDIST=sqlcipher3==0.6.4
SDIST_SHA256=b02a3edfc554c9197d63ab4c38a30f7682eec65b10e5be2c9285a0d6ffb7a29a
# the floor of requirements.txt: the first sqlcipher3 with SQLCipher built into its wheels
WHEEL='sqlcipher3>=0.6.4'

say() { printf 'sqlcipher3: %s\n' "$*"; }

mode=install
case ${1:-} in
  --check) mode=check; shift ;;
  --from-source) mode=source; shift ;;
esac
if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: install.sh [--check | --from-source] <python>" >&2
  exit 2
fi
# absolute, but not resolved: a venv's python is a link, and through it the venv counts
case $1 in
  /*) py=$1 ;;
  */*) py=$PWD/$1 ;;
  *) py=$(command -v "$1" || true) ;;
esac
if [ -z "$py" ] || ! "$py" -I -c 'import sys' 2>/dev/null; then
  echo "install.sh: $1 is no Python" >&2
  exit 2
fi

# the SQLCipher version, and a keyed database written and read back that does not start
# with the magic of plain SQLite. Run where nothing of the caller's directory can shadow it
loads() {
  (cd / && "$py" -I - <<'EOF'
import os, sys, tempfile
try:
    import sqlcipher3
    if not hasattr(sqlcipher3, 'connect'):
        raise ImportError('the sqlcipher3 found has no driver in it')
    version = sqlcipher3.connect(':memory:').execute('PRAGMA cipher_version').fetchone()
    if not version or not version[0]:
        raise ImportError('the sqlcipher3 found is SQLite without SQLCipher')
    d = tempfile.mkdtemp()
    db = os.path.join(d, 'check.db')
    try:
        for step in ('write', 'read'):
            con = sqlcipher3.connect(db)
            con.execute("PRAGMA key = \"x'" + '5a' * 32 + "'\"")
            con.execute('PRAGMA cipher_compatibility = 4')
            if step == 'write':
                con.execute('CREATE TABLE t (v TEXT)')
                con.execute("INSERT INTO t VALUES ('pegaprox')")
                con.commit()
            elif con.execute('SELECT v FROM t').fetchone() != ('pegaprox',):
                raise ImportError('a keyed database does not read back')
            con.close()
        with open(db, 'rb') as fh:
            if fh.read(16) == b'SQLite format 3\x00':
                raise ImportError('a keyed database is plain SQLite on disk')
    finally:
        for name in os.listdir(d):
            os.unlink(os.path.join(d, name))
        os.rmdir(d)
except Exception as e:
    print(f'{type(e).__name__}: {e}', file=sys.stderr)
    sys.exit(1)
print(version[0])
EOF
  )
}

if ver=$(loads 2>/dev/null); then
  say "loads SQLCipher $ver"
  exit 0
fi
if [ "$mode" = check ]; then
  say "$py does not load SQLCipher"
  exit 1
fi

# requirements.txt has a package for every machine but these (tests/test_sqlcipher_on_every_platform.py);
# --from-source is the admin asking for the build on any Linux machine
if [ "$mode" = source ]; then
  if ! "$py" -I -c 'import sys; sys.exit(0 if sys.platform == "linux" else 1)'; then
    say "the source build is for Linux; requirements.txt brings SQLCipher for this platform"
    exit 1
  fi
elif ! "$py" -I -c 'import platform, sys; sys.exit(0 if sys.platform == "linux" and platform.machine() not in ("x86_64", "aarch64") else 1)'; then
  say "requirements.txt brings SQLCipher for this machine: run pip install -r requirements.txt with $py"
  exit 1
fi
installed=$("$py" -I -c '
import importlib.metadata as md
for name in ("sqlcipher3", "sqlcipher3-binary"):
    try:
        print(f"{name} {md.version(name)}")
    except md.PackageNotFoundError:
        pass
')
if [ -n "$installed" ]; then
  say "${installed//$'\n'/, } is installed but does not load SQLCipher; left as it is:"
  loads >/dev/null || true
  say "remove it with: $py -m pip uninstall sqlcipher3 sqlcipher3-binary, then run this again"
  exit 1
fi

machine=$("$py" -I -c 'import platform; print(platform.machine())')
pip=("$py" -m pip --disable-pip-version-check)

if [ "$mode" = install ] && "${pip[@]}" install -q --no-cache-dir --only-binary=:all: --no-deps "$WHEEL" 2>/dev/null; then
  if ver=$(loads); then
    say "wheel for $machine installed, SQLCipher $ver"
    exit 0
  fi
  say "the wheel for $machine does not load SQLCipher here, building the source instead"
  "${pip[@]}" uninstall -q -y sqlcipher3 || true
fi

# what the build includes, tried with the compiler first: a missing one is named by its
# Debian package instead of a page of compiler output
missing=()
cc=$(command -v cc || command -v gcc || true)
if [ -z "$cc" ]; then
  missing+=(gcc)
else
  # the other headers include the C library's, so they are only told apart with it there
  includes() { printf '#include <%s>\n' "$1" | "$cc" -fsyntax-only -x c - 2>/dev/null; }
  if ! includes stdlib.h; then
    missing+=(libc6-dev)
  else
    includes openssl/evp.h || missing+=(libssl-dev)
    "$py" -I -c 'import os, sys, sysconfig; sys.exit(not os.path.isfile(os.path.join(sysconfig.get_paths()["include"], "Python.h")))' \
      || missing+=(python3-dev)
  fi
fi
if [ ${#missing[@]} -gt 0 ]; then
  say "cannot build $SDIST for $machine without ${missing[*]} (Debian: apt-get install ${missing[*]})"
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
say "building $SDIST for $machine (SQLCipher inside, the system OpenSSL; this takes a few minutes)"
printf '%s --hash=sha256:%s\n' "$SDIST" "$SDIST_SHA256" > "$work/source.txt"
# not --isolated: a pip.conf with the admin's mirror or proxy still applies, the hash holds
if ! "$py" -I -m venv "$work/build" \
   || ! "$work/build/bin/python" -m pip install -q --disable-pip-version-check --no-cache-dir "setuptools>=69" wheel \
   || ! "$work/build/bin/python" -m pip wheel -q --disable-pip-version-check --no-cache-dir \
          --no-deps --no-build-isolation --no-binary=sqlcipher3 --require-hashes \
          -r "$work/source.txt" -w "$work/wheel"; then
  say "the build failed (above); the OpenSSL headers are libssl-dev on Debian"
  exit 1
fi
built=("$work"/wheel/sqlcipher3-*.whl)
if [ ${#built[@]} -ne 1 ] || [ ! -f "${built[0]}" ]; then
  say "the build left no wheel"
  exit 1
fi
if ! "${pip[@]}" install -q --no-cache-dir --no-deps --no-index "${built[0]}"; then
  say "the built wheel did not install (above)"
  exit 1
fi
if ver=$(loads); then
  say "built and installed, SQLCipher $ver"
  exit 0
fi
say "the build does not load SQLCipher here, taken out again"
"${pip[@]}" uninstall -q -y sqlcipher3 || true
exit 1
