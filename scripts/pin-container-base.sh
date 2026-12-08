#!/usr/bin/env bash
# Makes sure the container base is pinned by digest.
#
# Usage: scripts/pin-container-base.sh [--refresh]
#   - If base/container-base.lock already has a digest and --refresh is not given, it is reused.
#   - Otherwise it asks the registry for the current digest of BASE_REPO:BASE_TAG and writes it
#     into the lock file (the workflow then commits that change).
# Output lines (for $GITHUB_OUTPUT): base_image=..., base_digest=..., changed=true|false
set -euo pipefail

LOCK="base/container-base.lock"
REFRESH="${1:-}"

# shellcheck disable=SC1090
source "$LOCK"

# resolve_digest: returns the digest of the multi-arch index behind BASE_REPO:BASE_TAG.
resolve_digest() {
  docker buildx imagetools inspect "${BASE_REPO}:${BASE_TAG}" --format '{{.Manifest.Digest}}'
}

# set_lock_value: replaces KEY=... in the lock file.
set_lock_value() {
  sed -i "s|^$1=.*|$1=$2|" "$LOCK"
}

changed=false
if [[ "$REFRESH" == "--refresh" || -z "${BASE_DIGEST:-}" ]]; then
  latest="$(resolve_digest)"
  [[ "$latest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "could not resolve a digest for ${BASE_REPO}:${BASE_TAG} (got '$latest')" >&2; exit 1; }
  if [[ "$latest" != "${BASE_DIGEST:-}" ]]; then
    echo "Base changed: ${BASE_DIGEST:-<none>} -> $latest" >&2
    set_lock_value BASE_DIGEST "$latest"
    BASE_DIGEST="$latest"
    changed=true
  else
    echo "Base unchanged: $BASE_DIGEST" >&2
  fi
fi

[[ "$BASE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "BASE_DIGEST in $LOCK is not a sha256 digest" >&2; exit 1; }

echo "base_image=${BASE_REPO}@${BASE_DIGEST}"
echo "base_repo=${BASE_REPO}"
echo "base_digest=${BASE_DIGEST}"
echo "changed=${changed}"
