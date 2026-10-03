#!/bin/bash
# Create intentionally weak (or tricky) security states in a DISPOSABLE VM.
#   sudo ./scripts/lab_state.sh list
#   sudo ./scripts/lab_state.sh S2-ssh-weak
#   sudo ./scripts/lab_state.sh restore
# Take a VirtualBox/VMware snapshot first. Snapshots are the primary way back;
# 'restore' only removes what this script added.
set -u
LAB=/var/lib/grandmashield-lab
mkdir -p "$LAB"

need_root() { [ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }; }
log() { echo "  + $*"; }

ensure_pkg() {
  dpkg -s "$1" >/dev/null 2>&1 || { log "installing $1"; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1" >/dev/null; }
}

firewall_off() { ensure_pkg ufw; ufw --force disable >/dev/null; log "ufw disabled"; }

ssh_weak() {
  ensure_pkg openssh-server
  printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-lab-weak.conf
  systemctl enable --now ssh >/dev/null 2>&1; systemctl try-reload-or-restart ssh
  log "sshd: PermitRootLogin yes, PasswordAuthentication yes (10-lab-weak.conf)"
}

perms_weak() {
  chmod 644 /etc/shadow; log "/etc/shadow -> 644"
  touch /etc/lab-world-writable.conf; chmod 666 /etc/lab-world-writable.conf
  log "/etc/lab-world-writable.conf -> 666"
}

accounts_weak() {
  for u in labadmin1 labadmin2; do
    id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"; usermod -aG sudo "$u"
  done; log "labadmin1, labadmin2 added to sudo"
  echo 'labadmin1 ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-lab; chmod 440 /etc/sudoers.d/90-lab
  log "/etc/sudoers.d/90-lab NOPASSWD"
  id labnopw >/dev/null 2>&1 || useradd -m -s /bin/bash labnopw; passwd -d labnopw >/dev/null
  log "labnopw has an EMPTY password"
}

uid0_weak() {
  id labroot >/dev/null 2>&1 || useradd -o -u 0 -g 0 -M -s /usr/sbin/nologin labroot
  log "labroot has UID 0 (nologin shell)"
}

services_weak() {
  ensure_pkg vsftpd; systemctl enable --now vsftpd >/dev/null 2>&1; log "vsftpd (FTP, port 21) running"
}

updates_weak() {
  f=/etc/apt/apt.conf.d/20auto-upgrades
  [ -f "$f" ] && [ ! -f "$LAB/20auto-upgrades.orig" ] && cp -a "$f" "$LAB/20auto-upgrades.orig"
  printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' > "$f"
  log "automatic updates disabled in $f"
}

kernel_weak() { sysctl -qw kernel.randomize_va_space=0; log "ASLR = 0 (until reboot)"; }

false_positive_checks() {
  # Things that look suspicious but are acceptable -> must NOT produce new findings.
  ensure_pkg openssh-server
  printf 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n' > /etc/ssh/sshd_config.d/10-lab-weak.conf
  systemctl try-reload-or-restart ssh
  log "sshd: PermitRootLogin prohibit-password (acceptable), PasswordAuthentication no"
  nohup python3 -m http.server --bind 127.0.0.1 8765 >/dev/null 2>&1 &
  echo $! > "$LAB/http.pid"; log "loopback-only web server on 127.0.0.1:8765 (not exposed)"
  touch /etc/lab-sticky-dir 2>/dev/null; rm -f /etc/lab-sticky-dir
  mkdir -p /etc/lab-sticky; chmod 1777 /etc/lab-sticky; log "/etc/lab-sticky is 1777 (sticky; not flagged)"
}

restore() {
  rm -f /etc/ssh/sshd_config.d/10-lab-weak.conf; systemctl try-reload-or-restart ssh 2>/dev/null
  chmod 640 /etc/shadow; chown root:shadow /etc/shadow
  rm -f /etc/lab-world-writable.conf; rm -rf /etc/lab-sticky
  rm -f /etc/sudoers.d/90-lab
  for u in labadmin1 labadmin2 labnopw; do id "$u" >/dev/null 2>&1 && userdel -r "$u" 2>/dev/null; done
  grep -q '^labroot:' /etc/passwd && userdel labroot 2>/dev/null
  if dpkg -s vsftpd >/dev/null 2>&1; then systemctl disable --now vsftpd >/dev/null 2>&1; apt-get purge -y -qq vsftpd >/dev/null; fi
  [ -f "$LAB/20auto-upgrades.orig" ] && cp -a "$LAB/20auto-upgrades.orig" /etc/apt/apt.conf.d/20auto-upgrades
  sysctl -qw kernel.randomize_va_space=2
  [ -f "$LAB/http.pid" ] && kill "$(cat "$LAB/http.pid")" 2>/dev/null; rm -f "$LAB/http.pid"
  echo "Lab changes removed (firewall state and GrandmaShield's own changes are left as they are)."
}

need_root
case "${1:-list}" in
  list)
    cat <<'L'
States (expected NEW findings compared with the S0 baseline):
  S0-baseline        nothing changed
  S1-firewall-off    FIREWALL_INACTIVE (+ EXPOSED_PORTS raised to MEDIUM if something listens)
  S2-ssh-weak        SSH_ROOT_LOGIN, SSH_PASSWORD_AUTH
  S3-perms           SENSITIVE_FILE_PERMS, WORLD_WRITABLE_ETC
  S4-accounts        TOO_MANY_ADMINS, SUDO_NOPASSWD, EMPTY_PASSWORD_ACCOUNT
  S5-services        RISKY_SERVICE, EXPOSED_PORTS, AUTO_UPDATES_DISABLED, ASLR_DISABLED
  S6-all-weak        all of the above + EXTRA_UID0
  S7-false-positive  nothing new (acceptable-but-suspicious configuration)
  restore            remove lab changes
L
    ;;
  S0-baseline) echo "No changes." ;;
  S1-firewall-off) firewall_off ;;
  S2-ssh-weak) ssh_weak ;;
  S3-perms) perms_weak ;;
  S4-accounts) accounts_weak ;;
  S5-services) services_weak; updates_weak; kernel_weak ;;
  S6-all-weak) firewall_off; ssh_weak; perms_weak; accounts_weak; uid0_weak; services_weak; updates_weak; kernel_weak ;;
  S7-false-positive) false_positive_checks ;;
  restore) restore ;;
  *) echo "unknown state '$1' (try: list)"; exit 1 ;;
esac
