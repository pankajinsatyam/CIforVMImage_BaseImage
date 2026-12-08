#!/usr/bin/env bash
# Last step before the AMI snapshot: remove anything that must not be baked into the image.
set -euo pipefail

log() { echo "[cleanup] $*"; }

# remove_build_leftovers: factory tools, scanner caches and package caches.
remove_build_leftovers() {
  log "removing factory tools and caches"
  rm -rf /tmp/factory /root/.cache/trivy /root/.cache/syft
  dnf clean all
}

# remove_identity: each new instance must get its own SSH host keys and machine-id,
# and the temporary Packer key must not stay authorised.
remove_identity() {
  log "removing host keys, machine-id and build SSH keys"
  rm -f /etc/ssh/ssh_host_*
  truncate -s 0 /etc/machine-id
  rm -f /home/ec2-user/.ssh/authorized_keys /root/.ssh/authorized_keys
}

# remove_history_and_logs: build-time logs and shell history are noise and can leak details.
remove_history_and_logs() {
  log "clearing logs and history"
  cloud-init clean --logs || true
  find /var/log -type f -exec truncate -s 0 {} +
  rm -f /root/.bash_history /home/ec2-user/.bash_history
}

remove_build_leftovers
remove_identity
remove_history_and_logs
log "image is clean"
