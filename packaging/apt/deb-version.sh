#!/usr/bin/env bash
# Prints the Debian version of the pegaprox package for an upstream version
# (the "version" of version.json when none is given).
#
#   packaging/apt/deb-version.sh            -> 1.6.0+pegaprox1
#   packaging/apt/deb-version.sh 1.7.0-rc1  -> 1.7.0~rc1+pegaprox1
#
# NS Oct 2026 - the third-party repo publishes the same release as "<version>-1" (and -2
# on a rebuild). Which of the two a host with both repos takes is decided by SUFFIX below
# and nowhere else:
#
#   SUFFIX=""           1.4.0           < 1.4.0-1     ours yields (until 1.6.0)
#   SUFFIX="+pegaprox1" 1.4.0+pegaprox1 > 1.4.0-N     ours wins
#
# NS Dec 2026 - ours wins now: the appliance images install from apt.pegaprox.com, and
# 1.6.0+pegaprox1 also sorts above our own 1.6.0, so hosts on our repo move along.
# A newer release of ours beats an older one of theirs either way (1.4.1 > 1.4.0-1).
# debian/source/format is "3.0 (native)", and a native package has no Debian revision,
# so the result never carries a '-'. A pre-release in version.json ("1.7.0-rc1") turns
# into "1.7.0~rc1+pegaprox1", which sorts below the 1.7.0+pegaprox1 it leads up to.
set -euo pipefail

SUFFIX="+pegaprox1"

here=$(cd "$(dirname "$0")" && pwd)
upstream=${1:-$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$here/../../version.json")}

if ! [[ $upstream =~ ^[0-9]+(\.[0-9]+)*(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
  echo "deb-version: '$upstream' is not a version we cut (1.4.0, 1.4.0.1, 1.5.0-rc1)" >&2
  exit 1
fi
if ! [[ $SUFFIX =~ ^(\+[0-9A-Za-z.]+)?$ ]]; then
  echo "deb-version: SUFFIX must be empty or start with '+' (got '$SUFFIX')" >&2
  exit 1
fi

echo "${upstream/-/\~}${SUFFIX}"
