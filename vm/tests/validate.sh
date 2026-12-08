#!/usr/bin/env bash
# Validation tests for the golden VM image, run as root inside the build instance after hardening.
# Writes a JSON report (later attached to the image as a signed attestation).
# Usage: validate.sh /path/to/tests.json     Exit code 1 if any test fails.
set -uo pipefail

REPORT="$1"
RESULTS=()
FAILED=0

# check: runs one test command; records PASS/FAIL with a short description.
check() {
  local name="$1" description="$2"; shift 2
  if "$@" > /dev/null 2>&1; then
    echo "PASS  $name"
    RESULTS+=("{\"name\":\"$name\",\"description\":\"$description\",\"passed\":true}")
  else
    echo "FAIL  $name"
    RESULTS+=("{\"name\":\"$name\",\"description\":\"$description\",\"passed\":false}")
    FAILED=$((FAILED + 1))
  fi
}

# sshd_has: true if the effective sshd setting matches (sshd -T prints the final config).
sshd_has() { sshd -T 2>/dev/null | grep -qi "^$1 $2$"; }

# sysctl_is: true if a kernel setting has the expected value right now.
sysctl_is() { [[ "$(sysctl -n "$1")" == "$2" ]]; }

# not_installed: true if none of the given packages are installed.
not_installed() { ! rpm -q "$@" 2>/dev/null | grep -qv "not installed"; }

# no_security_updates_pending: dnf exits 100 when updates are available, 0 when none.
no_security_updates_pending() { dnf -q check-update --security > /dev/null; }

# app_user_ok: appsvc exists, is not uid 0, and has no login shell.
app_user_ok() {
  local entry; entry="$(getent passwd appsvc)" || return 1
  [[ "$(cut -d: -f3 <<<"$entry")" != "0" && "$(cut -d: -f7 <<<"$entry")" == */nologin ]]
}

# no_world_writable_files: nothing outside temp folders is writable by everyone.
no_world_writable_files() {
  [[ -z "$(find / -xdev -type f -perm -0002 -not -path '/tmp/*' -not -path '/var/tmp/*' -not -path '/proc/*' -print -quit)" ]]
}

check ssh_no_root_login      "SSH does not allow root login"            sshd_has permitrootlogin no
check ssh_no_passwords       "SSH allows keys only, no passwords"       sshd_has passwordauthentication no
check ssh_no_x11             "SSH X11 forwarding is off"                sshd_has x11forwarding no
check ip_forwarding_off      "Host does not route traffic"              sysctl_is net.ipv4.ip_forward 0
check aslr_full              "Full address-space randomisation"         sysctl_is kernel.randomize_va_space 2
check suid_dumps_off         "setuid programs cannot dump core"         sysctl_is fs.suid_dumpable 0
check core_dumps_limited     "Core dumps disabled for all users"        grep -q '^\* hard core 0' /etc/security/limits.d/50-golden-cis.conf
check auditd_enabled         "auditd starts at boot"                    systemctl is-enabled auditd
check legacy_services_absent "telnet/rsh/tftp/rpcbind not installed"    not_installed telnet rsh tftp ypbind rpcbind
check usb_storage_blocked    "USB storage module blocked"               grep -q '^install usb-storage /bin/false' /etc/modprobe.d/golden-cis.conf
check app_user_non_root      "appsvc is a non-root, no-login user"      app_user_ok
check shadow_locked_down     "/etc/shadow is not readable"              test "$(stat -c %a /etc/shadow)" = "0"
check no_world_writable      "No world-writable files outside tmp"      no_world_writable_files
check security_updates_done  "No pending security updates"              no_security_updates_pending

TOTAL=${#RESULTS[@]}
JOINED=$(IFS=,; echo "${RESULTS[*]}")
PASSED_BOOL=$([[ $FAILED -eq 0 ]] && echo true || echo false)
cat > "$REPORT" <<EOF
{"suite":"golden-vm-validation","passed":${PASSED_BOOL},"total":${TOTAL},"failed":${FAILED},"finishedOn":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","results":[${JOINED}]}
EOF
chmod 0644 "$REPORT"
echo "$((TOTAL - FAILED))/${TOTAL} tests passed"
[[ $FAILED -eq 0 ]]
