#!/usr/bin/env bash
# Commits an updated lock file back to the current branch and prints the new commit SHA.
# Used after a base refresh so the pinned digest/AMI is recorded in Git (the audit trail).
#
# Usage: scripts/commit-lock.sh FILE "commit message"
set -euo pipefail

FILE="$1"
MESSAGE="$2"
BRANCH="${GITHUB_REF_NAME:-main}"

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git add "$FILE"
git commit -m "$MESSAGE" >&2

# push_with_retry: another factory run may have pushed meanwhile, so rebase and retry a few times.
push_with_retry() {
  for attempt in 1 2 3; do
    if git pull --rebase origin "$BRANCH" >&2 && git push origin "HEAD:$BRANCH" >&2; then
      return 0
    fi
    echo "push attempt $attempt failed, retrying" >&2
    sleep $((attempt * 5))
  done
  return 1
}

push_with_retry
git rev-parse HEAD
