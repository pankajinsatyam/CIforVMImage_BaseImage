#!/usr/bin/env bash
# Makes sure the VM base AMI is pinned (the VM version of "pinned by digest").
#
# Usage: AWS_REGION=ap-south-1 scripts/pin-vm-base.sh [--refresh]
#   - Reuses SOURCE_AMI from base/vm-base.lock unless --refresh is given, the lock is empty,
#     or the lock was made for a different region.
#   - Otherwise reads the newest Amazon Linux 2023 AMI ID from AWS's public SSM parameter.
# Output lines (for $GITHUB_OUTPUT): source_ami=..., ssm_parameter=..., changed=true|false
set -euo pipefail

LOCK="base/vm-base.lock"
REFRESH="${1:-}"
: "${AWS_REGION:?set AWS_REGION}"

# shellcheck disable=SC1090
source "$LOCK"

# set_lock_value: replaces KEY=... in the lock file.
set_lock_value() {
  sed -i "s|^$1=.*|$1=$2|" "$LOCK"
}

changed=false
if [[ "$REFRESH" == "--refresh" || -z "${SOURCE_AMI:-}" || "${SOURCE_AMI_REGION:-}" != "$AWS_REGION" ]]; then
  latest="$(aws ssm get-parameter --region "$AWS_REGION" --name "$SSM_PARAMETER" --query 'Parameter.Value' --output text)"
  [[ "$latest" =~ ^ami-[0-9a-f]{8,17}$ ]] || { echo "unexpected AMI id '$latest'" >&2; exit 1; }
  if [[ "$latest" != "${SOURCE_AMI:-}" || "${SOURCE_AMI_REGION:-}" != "$AWS_REGION" ]]; then
    echo "Base AMI changed: ${SOURCE_AMI:-<none>} (${SOURCE_AMI_REGION:-?}) -> $latest ($AWS_REGION)" >&2
    set_lock_value SOURCE_AMI "$latest"
    set_lock_value SOURCE_AMI_REGION "$AWS_REGION"
    SOURCE_AMI="$latest"
    changed=true
  else
    echo "Base AMI unchanged: $SOURCE_AMI" >&2
  fi
fi

echo "source_ami=${SOURCE_AMI}"
echo "ssm_parameter=${SSM_PARAMETER}"
echo "changed=${changed}"
