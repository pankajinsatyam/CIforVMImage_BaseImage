#!/usr/bin/env bash
# Verifies that an image (or VM image record) was signed by this factory and carries every
# required attestation. Used by promotion, and by VM consumers before launching an AMI.
#
# Usage: scripts/verify-image.sh REGISTRY/NAME@sha256:...  [OUT_DIR]
# Env:
#   FACTORY_REPO          owner/repo of the factory (defaults to GITHUB_REPOSITORY)
#   COSIGN_PUBLIC_KEY_REF verify with a key (path to cosign.pub, or awskms://...) instead of keyless
#   MAX_SCAN_AGE_DAYS     fail if the attached vulnerability scan is older than this (default 7)
# Exit code 0 = trusted. Anything else = do not use this image.
set -euo pipefail

REF="$1"
OUT="${2:-$(mktemp -d)}"
FACTORY_REPO="${FACTORY_REPO:-${GITHUB_REPOSITORY:?set FACTORY_REPO=owner/repo}}"
MAX_SCAN_AGE_DAYS="${MAX_SCAN_AGE_DAYS:-7}"
TEST_RESULTS_TYPE="https://github.com/${FACTORY_REPO}/attestations/test-results/v1"
mkdir -p "$OUT"

[[ "$REF" == *@sha256:* ]] || { echo "verify by digest, not by tag: $REF" >&2; exit 1; }

# identity_args: who we trust. Keyless = only workflows in the factory repo on main.
identity_args() {
  if [[ -n "${COSIGN_PUBLIC_KEY_REF:-}" ]]; then
    echo "--key ${COSIGN_PUBLIC_KEY_REF}"
  else
    echo "--certificate-identity-regexp ^https://github\.com/${FACTORY_REPO}/\.github/workflows/.+@refs/heads/main$ --certificate-oidc-issuer https://token.actions.githubusercontent.com"
  fi
}

# predicate_of: decodes the newest attestation of a type and prints just its predicate JSON.
predicate_of() {
  local type="$1" name="$2"
  # shellcheck disable=SC2046
  cosign verify-attestation $(identity_args) --type "$type" "$REF" > "$OUT/$name.att.jsonl" 2> "$OUT/$name.log" \
    || { echo "FAIL: missing or untrusted '$name' attestation" >&2; cat "$OUT/$name.log" >&2; exit 1; }
  tail -n 1 "$OUT/$name.att.jsonl" | jq -r '.payload' | base64 -d | jq '.predicate' > "$OUT/$name.predicate.json"
  echo "ok: $name attestation verified"
}

echo "Verifying $REF"
# shellcheck disable=SC2046
cosign verify $(identity_args) "$REF" > "$OUT/signature.json" 2> "$OUT/signature.log" \
  || { echo "FAIL: image is not signed by the factory" >&2; cat "$OUT/signature.log" >&2; exit 1; }
echo "ok: signature verified"

predicate_of spdxjson sbom
predicate_of slsaprovenance1 provenance
predicate_of vuln vuln
predicate_of "$TEST_RESULTS_TYPE" tests

# The validation tests must have passed.
jq -e '.passed == true' "$OUT/tests.predicate.json" > /dev/null \
  || { echo "FAIL: test-results attestation says tests did not pass" >&2; exit 1; }
echo "ok: validation tests passed"

# The provenance must point back to this factory repo.
jq -e --arg repo "https://github.com/${FACTORY_REPO}" \
  '.buildDefinition.externalParameters.workflow.repository == $repo' "$OUT/provenance.predicate.json" > /dev/null \
  || { echo "FAIL: provenance was not produced by ${FACTORY_REPO}" >&2; exit 1; }
echo "ok: provenance points to ${FACTORY_REPO} commit $(jq -r '.buildDefinition.resolvedDependencies[0].digest.gitCommit' "$OUT/provenance.predicate.json")"

# The scan must be recent; old scans miss newly published CVEs.
scanned="$(jq -r '.metadata.scanFinishedOn // .metadata.scanStartedOn' "$OUT/vuln.predicate.json")"
age_days=$(( ( $(date -u +%s) - $(date -u -d "$scanned" +%s) ) / 86400 ))
if (( age_days > MAX_SCAN_AGE_DAYS )); then
  echo "FAIL: vulnerability scan is ${age_days} days old (max ${MAX_SCAN_AGE_DAYS}); rebuild or rescan first" >&2
  exit 1
fi
echo "ok: vulnerability scan is ${age_days} day(s) old"
echo "TRUSTED: $REF"
