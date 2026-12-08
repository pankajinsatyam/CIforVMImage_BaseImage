#!/usr/bin/env bash
# Generates the SBOM and runs the vulnerability gate inside the VM, before the AMI is made.
# Tools are downloaded into /tmp/factory/bin (checksums are verified by their install scripts)
# and removed again by cleanup.sh, so they are never part of the image.
set -euo pipefail

BIN=/tmp/factory/bin
OUT=/tmp/factory/out
SYFT_VERSION="${SYFT_VERSION:-v1.18.1}"
TRIVY_VERSION="${TRIVY_VERSION:-v0.58.1}"
SKIP_DIRS="/proc,/sys,/dev,/run,/tmp/factory"

log() { echo "[sbom-and-scan] $*"; }

# install_tools: fetches pinned versions of Syft and Trivy.
install_tools() {
  log "installing syft ${SYFT_VERSION} and trivy ${TRIVY_VERSION}"
  curl -sSfL "https://raw.githubusercontent.com/anchore/syft/${SYFT_VERSION}/install.sh" -o /tmp/factory/install-syft.sh
  sh /tmp/factory/install-syft.sh -b "$BIN" "$SYFT_VERSION"
  curl -sSfL "https://raw.githubusercontent.com/aquasecurity/trivy/${TRIVY_VERSION}/contrib/install.sh" -o /tmp/factory/install-trivy.sh
  sh /tmp/factory/install-trivy.sh -b "$BIN" "$TRIVY_VERSION"
}

# make_sbom: lists every installed OS package (RPM database) as an SPDX document.
make_sbom() {
  log "generating SBOM"
  "$BIN/syft" scan dir:/ --select-catalogers rpm --source-name golden-al2023 \
    -o "spdx-json=$OUT/sbom.spdx.json"
}

# scan_reports: full reports for people (JSON) and for signing (cosign vuln format).
scan_reports() {
  log "scanning (reports)"
  "$BIN/trivy" rootfs --scanners vuln --pkg-types os --skip-dirs "$SKIP_DIRS" --no-progress \
    --format json -o "$OUT/vuln-report.json" /
  "$BIN/trivy" rootfs --scanners vuln --pkg-types os --skip-dirs "$SKIP_DIRS" --no-progress \
    --format cosign-vuln -o "$OUT/vuln.cosign.json" /
}

# scan_gate: fails (exit 1) on any CRITICAL vulnerability that has no active exception.
scan_gate() {
  log "scan gate: CRITICAL findings fail the build"
  "$BIN/trivy" rootfs --scanners vuln --pkg-types os --skip-dirs "$SKIP_DIRS" --no-progress \
    --severity CRITICAL --ignorefile /tmp/factory/.trivyignore --exit-code 1 /
}

install_tools
make_sbom
scan_reports
chmod 0644 "$OUT"/*
scan_gate
log "done"
