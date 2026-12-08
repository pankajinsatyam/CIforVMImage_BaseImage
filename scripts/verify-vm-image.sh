#!/usr/bin/env bash
# "Image check for VMs": run this before launching an AMI (in a Terraform/CI step, an ASG
# pipeline, etc.). It only prints an AMI ID if the signed record for it verifies.
#
# Usage: FACTORY_REPO=owner/repo scripts/verify-vm-image.sh [TAG]   (TAG: dev | prod | dev-<version>)
# Prints:  AMI_ID=ami-...  AMI_REGION=...
# Needs:   cosign, crane, oras, jq; registry login if the package is private.
set -euo pipefail

TAG="${1:-prod}"
FACTORY_REPO="${FACTORY_REPO:-${GITHUB_REPOSITORY:?set FACTORY_REPO=owner/repo}}"
OWNER="${FACTORY_REPO%%/*}"
RECORD="ghcr.io/${OWNER,,}/golden-al2023-ami"
WORK="$(mktemp -d)"
HERE="$(cd "$(dirname "$0")" && pwd)"

# Resolve the tag to an immutable digest first; everything after uses the digest.
digest="$(crane digest "${RECORD}:${TAG}")"
ref="${RECORD}@${digest}"

# Signature + SBOM + provenance + scan + tests must all verify.
bash "$HERE/verify-image.sh" "$ref" "$WORK/verify" >&2

# Read the AMI ID from the verified record.
oras pull "$ref" -o "$WORK/record" >&2
ami="$(jq -r '.ami_id' "$WORK/record/vm-image.json")"
region="$(jq -r '.region' "$WORK/record/vm-image.json")"
[[ "$ami" =~ ^ami-[0-9a-f]+$ ]] || { echo "record has no valid AMI ID" >&2; exit 1; }

# Optional extra check: the AMI's own tag must point back to this exact record.
if command -v aws > /dev/null && aws sts get-caller-identity > /dev/null 2>&1; then
  tagged="$(aws ec2 describe-images --region "$region" --image-ids "$ami" \
    --query "Images[0].Tags[?Key=='SignedRecord'].Value | [0]" --output text)"
  [[ "$tagged" == "$ref" ]] || { echo "AMI $ami is not linked to record $ref (found '$tagged')" >&2; exit 1; }
  echo "ok: AMI tag links back to the signed record" >&2
fi

echo "AMI_ID=${ami}"
echo "AMI_REGION=${region}"
