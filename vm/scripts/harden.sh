#!/usr/bin/env bash
# CIS-style hardening for the Amazon Linux 2023 golden VM image. Runs as root inside the
# temporary build instance. Each function is one group of controls.
set -euo pipefail

log() { echo "[harden] $*"; }

# apply_updates: installs every available fix, including ones released after the base AMI.
apply_updates() {
  log "applying all updates"
  dnf -y upgrade --refresh --releasever=latest
}

# remove_unneeded_packages: fewer packages = fewer vulnerabilities and less attack surface.
remove_unneeded_packages() {
  local pkg
  for pkg in telnet tftp rsh ypbind talk xinetd rpcbind nfs-utils; do
    if rpm -q "$pkg" > /dev/null 2>&1; then
      log "removing $pkg"
      dnf -y remove "$pkg"
    fi
  done
}

# disable_unused_filesystems: kernel modules we never need (CIS 1.1.1).
disable_unused_filesystems() {
  log "blocking unused filesystem and USB storage modules"
  cat > /etc/modprobe.d/golden-cis.conf <<'EOF'
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install jffs2 /bin/false
install udf /bin/false
install usb-storage /bin/false
EOF
}

# kernel_network_settings: safe network and memory defaults (CIS 3.x and 1.5).
kernel_network_settings() {
  log "writing sysctl hardening"
  cat > /etc/sysctl.d/90-golden-cis.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.suid_dumpable = 0
EOF
  sysctl --system > /dev/null
}

# disable_core_dumps: core dumps can leak secrets from memory (CIS 1.5.1).
disable_core_dumps() {
  log "disabling core dumps"
  echo '* hard core 0' > /etc/security/limits.d/50-golden-cis.conf
  mkdir -p /etc/systemd/coredump.conf.d
  printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/50-golden-cis.conf
}

# harden_ssh: no root login, keys only, short timeouts (CIS 5.2). File name starts with 00 so it
# wins over later drop-ins (sshd uses the first value it reads).
harden_ssh() {
  log "hardening sshd"
  cat > /etc/ssh/sshd_config.d/00-golden-cis.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
AllowTcpForwarding no
Banner /etc/issue.net
EOF
  chmod 0600 /etc/ssh/sshd_config /etc/ssh/sshd_config.d/00-golden-cis.conf
  sshd -t   # fail the build if the config is invalid
}

# login_banner: legal warning shown before login (CIS 1.7).
login_banner() {
  local text="Authorized use only. Activity on this system is monitored and logged."
  echo "$text" > /etc/issue
  echo "$text" > /etc/issue.net
  chmod 0644 /etc/issue /etc/issue.net
}

# password_policy: password ageing defaults for any local accounts (CIS 5.5).
password_policy() {
  log "setting password ageing"
  sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs
  sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
  sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
}

# enable_auditing: record security-relevant events (CIS 4.1).
enable_auditing() {
  log "enabling auditd"
  rpm -q audit > /dev/null 2>&1 || dnf -y install audit
  cat > /etc/audit/rules.d/50-golden-cis.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /etc/ssh/sshd_config -p wa -k sshd
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
EOF
  systemctl enable auditd
}

# create_app_user: workloads run as this non-root system user, never as root.
create_app_user() {
  if ! id appsvc > /dev/null 2>&1; then
    log "creating non-root service user appsvc"
    useradd --system --shell /sbin/nologin --home-dir /opt/app --create-home appsvc
  fi
  chmod 0750 /opt/app
}

# file_permissions: tighten permissions on sensitive system files (CIS 6.1).
file_permissions() {
  chmod 0644 /etc/passwd /etc/group
  chmod 0000 /etc/shadow /etc/gshadow
  [[ -f /etc/crontab ]] && chmod 0600 /etc/crontab
  return 0
}

apply_updates
remove_unneeded_packages
disable_unused_filesystems
kernel_network_settings
disable_core_dumps
harden_ssh
login_banner
password_policy
enable_auditing
create_app_user
file_permissions
log "hardening complete"
