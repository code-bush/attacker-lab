#!/usr/bin/env bash
# Verify that commits and fix tags carry a good signature made by one pinned key.
#
#   .github/scripts/verify-signatures.sh [--require-tags] KEY_FILE FINGERPRINT [REV...]
#
# KEY_FILE is the public key (security/signing-key.asc) and FINGERPRINT the 40-hex
# fingerprint of its primary key. The script checks:
# - every commit reachable from the REVs (default HEAD), with `git verify-commit`;
# - every refs/tags/fix-* tag, which must be an annotated tag, with `git verify-tag` (what
#   `git tag -v` runs; it is called directly for its --raw status lines), and then the
#   commit the tag points at.
#
# The key is imported into a throwaway GNUPGHOME, so no other key in any keyring counts.
# A signature passes only when gpg reports exactly one GOODSIG and exactly one VALIDSIG
# whose primary key fingerprint is FINGERPRINT, and nothing bad (BADSIG, ERRSIG, an
# expired or revoked key). git's exit status alone is not enough: it is 0 for a good
# signature from any key gpg holds, trusted or not.
#
# It fails closed: if git cannot list the commits (a bad revision) or the tags, it exits 2
# without judging anything, and it exits 1 if it found no commit to check, or, with
# --require-tags, no fix tag.
#
# This is the signature check the lab relies on. scripts/check_fix_tags.py only checks
# that a signature is present; it starts no process, so it cannot run gpg.
#
# Exit 0 when everything passes, 1 when anything fails or nothing was found to check, 2 on
# bad arguments, a key file that does not hold the pinned key, or a git command that fails.
set -euo pipefail

usage() {
  echo "usage: $0 [--require-tags] KEY_FILE FINGERPRINT [REV...]" >&2
  exit 2
}

require_tags=false
if [ "${1:-}" = --require-tags ]; then
  require_tags=true
  shift
fi
[ "$#" -ge 2 ] || usage
key_file=$1
fingerprint=${2^^}
shift 2
if [[ ! $fingerprint =~ ^[0-9A-F]{40}$ ]]; then
  echo "not a 40-hex-digit fingerprint: $fingerprint" >&2
  exit 2
fi
if [ ! -f "$key_file" ]; then
  echo "no such key file: $key_file" >&2
  exit 2
fi
revs=("$@")
[ "${#revs[@]}" -gt 0 ] || revs=(HEAD)

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
cleanup() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "$GNUPGHOME"
}
trap cleanup EXIT

if ! gpg --batch --quiet --import "$key_file" 2>/dev/null; then
  echo "could not import $key_file" >&2
  exit 2
fi
# The key file must hold the pinned key, as a primary key.
if ! gpg --batch --with-colons --list-keys 2>/dev/null |
  awk -F: -v want="$fingerprint" 'prev == "pub" && $1 == "fpr" && $10 == want { found = 1 } { prev = $1 } END { exit !found }'; then
  echo "$key_file does not hold the primary key $fingerprint" >&2
  exit 2
fi

# Whether gpg's status lines (on stdin) say: one good signature, by the pinned key.
good_by_pinned_key() {
  awk -v want="$fingerprint" '
    $1 != "[GNUPG:]" { next }
    $2 == "GOODSIG" { good++ }
    $2 == "VALIDSIG" { valid++; if (NF < 12 || $12 != want) other++ }
    $2 ~ /^(BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY)$/ { bad++ }
    END { exit !(good == 1 && valid == 1 && !other && !bad) }
  '
}

failed=0
checked=0

# $1: "commit" or "tag"; $2: the object to verify; $3: what to call it in the output.
verify() {
  local kind=$1 object=$2 name=$3 status
  checked=$((checked + 1))
  # --raw sends gpg's status lines to stderr; stdout carries nothing we need.
  if status=$(git "verify-$kind" --raw "$object" 2>&1 >/dev/null) &&
    good_by_pinned_key <<<"$status"; then
    echo "ok   $kind $name"
  else
    echo "FAIL $kind $name: no good signature by $fingerprint"
    failed=$((failed + 1))
  fi
}

# Both lists are read in full before anything is judged, so a git failure stops the
# script here instead of leaving a short list behind.
if ! commits=$(git rev-list "${revs[@]}" --); then
  echo "git rev-list failed for: ${revs[*]}" >&2
  exit 2
fi
if ! tags=$(git for-each-ref --format='%(refname) %(objecttype)' 'refs/tags/fix-*'); then
  echo "git for-each-ref failed" >&2
  exit 2
fi
if [ -z "$commits" ]; then
  echo "FAIL no commit to check in: ${revs[*]}"
  exit 1
fi
if [ -z "$tags" ] && [ "$require_tags" = true ]; then
  echo "FAIL no fix-* tag to check"
  exit 1
fi

while read -r sha; do
  verify commit "$sha" "$sha"
done <<<"$commits"

while read -r ref type; do
  [ -n "$ref" ] || continue
  name=${ref#refs/tags/}
  if [ "$type" != tag ]; then
    checked=$((checked + 1))
    echo "FAIL tag $name: a lightweight tag, so it carries no signature"
    failed=$((failed + 1))
    continue
  fi
  verify tag "$ref" "$name"
  target=$(git rev-parse --verify --quiet "$ref^{commit}") || {
    checked=$((checked + 1))
    echo "FAIL tag $name: does not point at a commit"
    failed=$((failed + 1))
    continue
  }
  verify commit "$target" "$target ($name)"
done <<<"$tags"

echo "$((checked - failed)) of $checked signatures are good and made by $fingerprint"
[ "$failed" -eq 0 ]
