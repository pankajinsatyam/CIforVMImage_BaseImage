#!/usr/bin/env bash
# Signs an image (or the VM image record) by digest with Cosign, then attaches the evidence
# as signed attestations: SBOM, SLSA provenance, vulnerability scan, and test results.
#
# Usage: scripts/sign-and-attest.sh REGISTRY/NAME@sha256:... EVIDENCE_DIR
#   EVIDENCE_DIR must contain: sbom.spdx.json provenance.json vuln.cosign.json tests.json
#
# Signing modes (picked automatically):
#   1. COSIGN_KEY_REF is set   -> a key held in a vault/KMS/HSM, e.g. awskms://alias/golden-signing,
#                                 hashivault://golden-signing, gcpkms://..., azurekms://...
#   2. COSIGN_PRIVATE_KEY set  -> an encrypted key stored as a GitHub secret (+ COSIGN_PASSWORD)
#   3. neither                 -> keyless: a short-lived certificate tied to this workflow's identity
set -euo pipefail

REF="$1"
EVIDENCE="$2"
TEST_RESULTS_TYPE="https://github.com/${FACTORY_REPO:-${GITHUB_REPOSITORY}}/attestations/test-results/v1"

[[ "$REF" == *@sha256:* ]] || { echo "refusing to sign '$REF': always sign by digest, never by tag" >&2; exit 1; }

# key_args: prints the cosign flag that selects the signing key (empty for keyless).
key_args() {
  if [[ -n "${COSIGN_KEY_REF:-}" ]]; then
    echo "--key ${COSIGN_KEY_REF}"
  elif [[ -n "${COSIGN_PRIVATE_KEY:-}" ]]; then
    echo "--key env://COSIGN_PRIVATE_KEY"
  fi
}

# signing_mode: a human-readable name for the log and job summary.
signing_mode() {
  if [[ -n "${COSIGN_KEY_REF:-}" ]]; then echo "key in vault/KMS (${COSIGN_KEY_REF%%://*})"
  elif [[ -n "${COSIGN_PRIVATE_KEY:-}" ]]; then echo "key from GitHub secret"
  else echo "keyless (GitHub OIDC identity)"; fi
}

# attest: attaches one predicate file to the image as a signed attestation of the given type.
attest() {
  local type="$1" file="$2"
  [[ -s "$EVIDENCE/$file" ]] || { echo "missing evidence file $EVIDENCE/$file" >&2; exit 1; }
  echo "attesting $file as $type"
  # shellcheck disable=SC2046
  cosign attest --yes $(key_args) --type "$type" --predicate "$EVIDENCE/$file" "$REF"
}

echo "Signing $REF using $(signing_mode)"
# shellcheck disable=SC2046
cosign sign --yes $(key_args) "$REF"

attest spdxjson sbom.spdx.json
attest slsaprovenance1 provenance.json
attest vuln vuln.cosign.json
attest "$TEST_RESULTS_TYPE" tests.json

echo "signing_mode=$(signing_mode)"
