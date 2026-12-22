#!/usr/bin/env bash
# Checks that a keyring file holds exactly one OpenPGP key and that it is the one with the
# given fingerprint. release-images.yml runs it on packaging/apt/pegaprox-archive-keyring.asc
# before an appliance image trusts that file for apt.pegaprox.com.
#
#   check-archive-key.sh <keyring.asc> <fingerprint>
#
# NS Dec 2026 - the images take the key from the checkout, not from the site, and this is
# what stops a changed file from going into them unnoticed. A rotation (README.md here)
# changes the file, the README and the fingerprint in release-images.yml together.
set -euo pipefail

file=${1:?expected a keyring file}
want=${2:?expected a fingerprint}
want=${want// /}
if ! [[ $want =~ ^[0-9A-F]{40}$ ]]; then
  echo "check-archive-key: '$2' is not a full fingerprint" >&2
  exit 1
fi

# a home of its own, so the check reads nothing from and leaves nothing in the runner's
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

if ! listing=$(gpg --batch --show-keys --with-colons "$file" 2>/dev/null); then
  echo "check-archive-key: $file holds no OpenPGP key" >&2
  exit 1
fi
# the fingerprint of every primary key in the file; a second key fails as a wrong one
have=$(awk -F: '$1 == "fpr" && prev == "pub" { print $10 } { prev = $1 }' <<<"$listing")
if [ "$have" != "$want" ]; then
  echo "check-archive-key: $file holds '${have//$'\n'/ }', expected $want" >&2
  exit 1
fi
echo "$file: $have"
