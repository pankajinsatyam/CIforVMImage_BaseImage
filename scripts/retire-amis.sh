#!/usr/bin/env bash
# Lifecycle for golden AMIs: reports age and retires old ones (deregister + delete snapshots).
# Keeps: anything tagged Stage=prod, and the newest KEEP_NEWEST AMIs. Dry run unless --apply.
#
# Usage: AWS_REGION=ap-south-1 scripts/retire-amis.sh [--apply] [REPORT_FILE]
set -euo pipefail

APPLY=false
[[ "${1:-}" == "--apply" ]] && { APPLY=true; shift; }
REPORT="${1:-/dev/stdout}"
RETIRE_DAYS="${RETIRE_DAYS:-90}"
KEEP_NEWEST="${KEEP_NEWEST:-3}"
: "${AWS_REGION:?set AWS_REGION}"

# list_amis: our AMIs as "creation-date ami-id stage name snapshot-ids", newest first.
list_amis() {
  # shellcheck disable=SC2016  # backticks are JMESPath literals, not shell
  aws ec2 describe-images --region "$AWS_REGION" --owners self \
    --filters "Name=tag:ManagedBy,Values=golden-image-factory" \
    --query 'Images[].[CreationDate, ImageId, (Tags[?Key==`Stage`].Value)[0] || `none`, Name, join(`,`, BlockDeviceMappings[].Ebs.SnapshotId)]' \
    --output text | sort -r
}

# retire: deregisters one AMI and deletes its snapshots.
retire() {
  local ami="$1" snaps="$2" snap
  aws ec2 deregister-image --region "$AWS_REGION" --image-id "$ami"
  for snap in ${snaps//,/ }; do
    [[ "$snap" == snap-* ]] && aws ec2 delete-snapshot --region "$AWS_REGION" --snapshot-id "$snap"
  done
}

now=$(date -u +%s)
{
  echo "## Lifecycle: golden AMIs (${AWS_REGION})"
  echo
  echo "| AMI | Name | Stage | Age | Action |"
  echo "|---|---|---|---|---|"
} >> "$REPORT"

index=0
while read -r created ami stage name snaps; do
  [[ -z "${ami:-}" ]] && continue
  index=$((index + 1))
  age=$(( (now - $(date -u -d "$created" +%s)) / 86400 ))
  action="keep"
  if [[ "$stage" != "prod" && $index -gt $KEEP_NEWEST && $age -gt $RETIRE_DAYS ]]; then
    if $APPLY; then retire "$ami" "$snaps"; action="retired"; else action="would retire (dry run)"; fi
  elif [[ "$stage" != "prod" && $age -gt $((RETIRE_DAYS * 2 / 3)) ]]; then
    action="deprecated"
  fi
  echo "| \`$ami\` | $name | $stage | ${age}d | $action |" >> "$REPORT"
done < <(list_amis)

(( index == 0 )) && echo "_No golden AMIs found._" >> "$REPORT"
echo >> "$REPORT"
