#!/usr/bin/env bash
# Secure SSH (public key only, post-quantum key exchange) and apply essential
# server hardening. Safe to run through: curl ... | sudo bash -s -- <flags>
set -euo pipefail

DROPIN=/etc/ssh/sshd_config.d/00-hardening.conf
MAIN_CONF=/etc/ssh/sshd_config
SYSCONFIG=/etc/sysconfig/sshd
BACKUP_DIR=/var/backups/secure-ssh

USER_NAME="" GITHUB_USER="" KEY_ARG="" KEY_FILE="" NEW_PORT="" ALLOW=""
SKIP_FIREWALL=0 SKIP_FAIL2BAN=0 SKIP_UPDATES=0 SKIP_SYSCTL=0 DRY_RUN=0 ROLLBACK=0
KEYS="" SSHD="" PKG="" APT_UPDATED=0 SNAPSHOT="" APPLYING=0

log()  { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
has_systemd() { [ -d /run/systemd/system ] && have systemctl; }

usage() {
  cat <<'EOF'
Usage: secure-ssh.sh --user NAME (--github USER | --key "ssh-ed25519 ..." | --key-file PATH) [options]

  --user NAME        sudo user to create or reuse (not root)
  --github USER      install the public keys from github.com/USER.keys
  --key KEY          install this public key
  --key-file PATH    install the public keys in this file
  --port N           move SSH to port N (default: keep current port)
  --allow LIST       extra firewall ports, e.g. 80,443,51820/udp
  --skip-firewall    --skip-fail2ban    --skip-updates    --skip-sysctl
  --dry-run          validate and show the settings, change nothing
  --rollback         restore the SSH config from before the first run
  -h, --help
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --user|--github|--key|--key-file|--port|--allow)
        [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
        case "$1" in
          --user) USER_NAME=$2 ;;
          --github) GITHUB_USER=$2 ;;
          --key) KEY_ARG=$2 ;;
          --key-file) KEY_FILE=$2 ;;
          --port) NEW_PORT=$2 ;;
          --allow) ALLOW=$2 ;;
        esac
        shift 2 ;;
      --skip-firewall) SKIP_FIREWALL=1; shift ;;
      --skip-fail2ban) SKIP_FAIL2BAN=1; shift ;;
      --skip-updates) SKIP_UPDATES=1; shift ;;
      --skip-sysctl) SKIP_SYSCTL=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --rollback) ROLLBACK=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
  done
}

valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]; }

validate_args() {
  local p
  [ -n "$USER_NAME" ] || die "--user is required (see --help)"
  [[ $USER_NAME =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "invalid user name: $USER_NAME"
  [ "$USER_NAME" != root ] || die "--user must not be root"
  if id "$USER_NAME" >/dev/null 2>&1 && [ "$(id -u "$USER_NAME")" -eq 0 ]; then
    die "$USER_NAME has uid 0; use a non-root user"
  fi
  [ -n "$GITHUB_USER$KEY_ARG$KEY_FILE" ] || die "one of --github, --key or --key-file is required"
  if [ -n "$NEW_PORT" ]; then valid_port "$NEW_PORT" || die "invalid port: $NEW_PORT"; fi
  for p in ${ALLOW//,/ }; do
    if ! { [[ $p =~ ^[0-9]+(/(tcp|udp))?$ ]] && valid_port "${p%/*}"; }; then die "invalid --allow entry: $p"; fi
  done
}

fetch() {
  if have curl; then curl -fsSL --proto '=https' "$1"
  elif have wget; then wget -qO- "$1"
  else die "curl or wget is required"
  fi
}

# Collect the requested keys into KEYS, rejecting anything that is not a public key.
load_keys() {
  local raw="" line tmp
  if [ -n "$GITHUB_USER" ]; then
    [[ $GITHUB_USER =~ ^[A-Za-z0-9-]+$ ]] || die "invalid GitHub user: $GITHUB_USER"
    raw+="$(fetch "https://github.com/$GITHUB_USER.keys")"$'\n' || die "cannot fetch keys for $GITHUB_USER"
  fi
  [ -z "$KEY_ARG" ] || raw+="$KEY_ARG"$'\n'
  if [ -n "$KEY_FILE" ]; then
    [ -r "$KEY_FILE" ] || die "cannot read $KEY_FILE"
    raw+="$(cat "$KEY_FILE")"$'\n'
  fi

  tmp=$(mktemp)
  while IFS= read -r line; do
    line=${line%$'\r'}
    case "$line" in ''|'#'*) continue ;; esac
    [[ $line =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)[[:space:]] ]] \
      || { rm -f "$tmp"; die "not a public key: ${line:0:40}..."; }
    printf '%s\n' "$line" >"$tmp"
    ssh-keygen -l -f "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; die "corrupt public key: ${line:0:40}..."; }
    KEYS+="$line"$'\n'
  done <<<"$raw"
  rm -f "$tmp"
  [ -n "$KEYS" ] || die "no public key found; nothing was changed"
}

detect_system() {
  if have apt-get; then PKG=apt
  elif have dnf; then PKG=dnf
  elif have yum; then PKG=yum
  elif have zypper; then PKG=zypper
  fi
  SSHD=$(command -v sshd || true)
  [ -n "$SSHD" ] || { [ -x /usr/sbin/sshd ] && SSHD=/usr/sbin/sshd; } || die "openssh-server is not installed"
  have ssh-keygen || die "ssh-keygen is not installed"
}

pkg_install() {
  case "$PKG" in
    apt)
      if [ "$APT_UPDATED" -eq 0 ]; then apt-get update -qq || return 1; APT_UPDATED=1; fi
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >/dev/null ;;
    dnf|yum) "$PKG" install -y -q "$@" >/dev/null ;;
    zypper) zypper --non-interactive --quiet install "$@" >/dev/null ;;
    *) warn "no supported package manager; cannot install $*"; return 1 ;;
  esac
}

# sshd_supports KEYWORD VALUE
sshd_supports() { "$SSHD" -T -o "$1=$2" >/dev/null 2>&1; }

# supported_list KEYWORD ALGO... -> comma separated subset this sshd accepts
supported_list() {
  local key=$1 algo out=""
  shift
  for algo in "$@"; do
    if sshd_supports "$key" "$algo"; then out+="${out:+,}$algo"; fi
  done
  printf '%s' "$out"
}

effective() { "$SSHD" -T 2>/dev/null | awk -v k="$1" '$1==k {$1=""; sub(/^ /,""); print}'; }

build_dropin() {
  local kex ciphers macs ports p
  kex=$(supported_list KexAlgorithms mlkem768x25519-sha256 sntrup761x25519-sha512 \
    sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org)
  ciphers=$(supported_list Ciphers chacha20-poly1305@openssh.com aes256-gcm@openssh.com \
    aes128-gcm@openssh.com aes256-ctr aes192-ctr aes128-ctr)
  macs=$(supported_list MACs hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com \
    umac-128-etm@openssh.com)

  # Without --port, keep a port that an earlier run wrote into the drop-in.
  ports=$NEW_PORT
  if [ -z "$ports" ] && [ -f "$DROPIN" ]; then ports=$(awk '$1=="Port" {print $2}' "$DROPIN"); fi

  echo "# Managed by secure-ssh.sh. Changes here are overwritten."
  for p in $ports; do echo "Port $p"; done
  cat <<'EOF'
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowAgentForwarding no
UseDNS no
LogLevel VERBOSE
EOF
  if sshd_supports ChallengeResponseAuthentication no; then echo "ChallengeResponseAuthentication no"; fi
  if [ -n "$kex" ]; then echo "KexAlgorithms $kex"; fi
  if [ -n "$ciphers" ]; then echo "Ciphers $ciphers"; fi
  if [ -n "$macs" ]; then echo "MACs $macs"; fi
}

ensure_user() {
  local home group file line shell
  if ! id "$USER_NAME" >/dev/null 2>&1; then
    log "Creating user $USER_NAME"
    if have useradd; then useradd -m -s /bin/bash "$USER_NAME"
    else adduser -D -s /bin/sh "$USER_NAME"
    fi
    # '*' means no password; unlike '!' it does not mark the account as locked.
    echo "$USER_NAME:*" | chpasswd -e
  fi
  IFS=: read -r _ _ _ _ _ home shell < <(getent passwd "$USER_NAME")
  case "$shell" in */nologin|*/false) die "$USER_NAME has no login shell ($shell)" ;; esac
  [ -d "$home" ] || die "home directory of $USER_NAME does not exist: $home"
  group=$(id -gn "$USER_NAME")
  file=$home/.ssh/authorized_keys
  [ ! -L "$home/.ssh" ] && [ ! -L "$file" ] || die "$home/.ssh must not contain symlinks"

  chmod go-w "$home" # sshd rejects keys under a group/world writable home
  install -d -m 700 -o "$USER_NAME" -g "$group" "$home/.ssh"
  touch "$file"
  [ -z "$(tail -c1 "$file")" ] || echo >>"$file"
  while IFS= read -r line; do
    [ -z "$line" ] || grep -qxF -- "$line" "$file" || printf '%s\n' "$line" >>"$file"
  done <<<"$KEYS"
  chown "$USER_NAME:$group" "$file"
  chmod 600 "$file"
}

ensure_sudo() {
  local tmp target=/etc/sudoers.d/90-secure-ssh-$USER_NAME
  have sudo && have visudo || pkg_install sudo || die "cannot install sudo; SSH was not changed"
  [ -d /etc/sudoers.d ] || install -d -m 750 /etc/sudoers.d
  tmp=$(mktemp)
  echo "$USER_NAME ALL=(ALL) NOPASSWD: ALL" >"$tmp"
  visudo -cf "$tmp" >/dev/null || die "generated sudoers file is invalid"
  install -m 440 "$tmp" "$target"
  rm -f "$tmp"
}

# An existing AllowUsers/AllowGroups that omits the user would lock everyone out.
check_allow_lists() {
  local users groups pattern g
  users=$(effective allowusers | tr '\n' ' ')
  groups=$(effective allowgroups | tr '\n' ' ')
  set -f
  if [ -n "$users" ]; then
    for pattern in $users; do
      # shellcheck disable=SC2053
      if [[ $USER_NAME == ${pattern%@*} ]]; then users=""; break; fi
    done
  fi
  if [ -n "$groups" ]; then
    for pattern in $groups; do
      for g in $(id -nG "$USER_NAME"); do
        # shellcheck disable=SC2053
        if [[ $g == $pattern ]]; then groups=""; break 2; fi
      done
    done
  fi
  set +f
  [ -z "$users" ] || die "sshd AllowUsers does not include $USER_NAME; add it first"
  [ -z "$groups" ] || die "sshd AllowGroups does not include a group of $USER_NAME; add it first"
}

# copy_ssh_config FROM_ROOT TO_ROOT
copy_ssh_config() {
  local from=$1 to=$2
  install -d -m 700 "$to/etc/ssh" "$to/etc/sysconfig" 2>/dev/null || true
  cp -p "$from$MAIN_CONF" "$to$MAIN_CONF"
  rm -rf "$to/etc/ssh/sshd_config.d"
  if [ -d "$from/etc/ssh/sshd_config.d" ]; then cp -a "$from/etc/ssh/sshd_config.d" "$to/etc/ssh/"; fi
  if [ -f "$from$SYSCONFIG" ]; then cp -p "$from$SYSCONFIG" "$to$SYSCONFIG"; fi
}

save_config() { # DEST
  install -d -m 700 "$1" "$1/etc" "$1/etc/ssh" "$1/etc/sysconfig"
  copy_ssh_config "" "$1"
}

restore_config() { # SRC
  cp -p "$1$MAIN_CONF" "$MAIN_CONF"
  rm -rf /etc/ssh/sshd_config.d
  if [ -d "$1/etc/ssh/sshd_config.d" ]; then cp -a "$1/etc/ssh/sshd_config.d" /etc/ssh/; fi
  if [ -f "$1$SYSCONFIG" ]; then cp -p "$1$SYSCONFIG" "$SYSCONFIG"; fi
}

# Make sure the drop-in is read before any other setting.
ensure_include() {
  local first tmp wildcard='^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*\.conf'
  first=$(grep -vE '^[[:space:]]*(#|$)' "$MAIN_CONF" | head -n1 || true)
  if [[ $first =~ $wildcard ]]; then return 0; fi
  if [[ $first == "Include $DROPIN" ]]; then return 0; fi
  tmp=$(mktemp)
  if grep -qE "$wildcard" "$MAIN_CONF"; then
    { echo "Include /etc/ssh/sshd_config.d/*.conf"; sed -E "s@$(printf '%s' "$wildcard" | sed 's/@/\\@/g')@# &@" "$MAIN_CONF"; } >"$tmp"
  else
    { echo "Include $DROPIN"; cat "$MAIN_CONF"; } >"$tmp"
  fi
  cat "$tmp" >"$MAIN_CONF"
  rm -f "$tmp"
}

# 'Port' is cumulative, so other Port lines must go when a new port is requested.
disable_other_ports() {
  local f
  for f in "$MAIN_CONF" /etc/ssh/sshd_config.d/*.conf; do
    if [ -f "$f" ] && [ "$f" != "$DROPIN" ]; then
      sed -i -E 's/^[[:space:]]*Port[[:space:]]+[0-9]+/# &/' "$f"
    fi
  done
}

# RHEL 8 passes CRYPTO_POLICY on the sshd command line, overriding sshd_config.
disable_crypto_policy_override() {
  [ -f "$SYSCONFIG" ] && grep -q CRYPTO_POLICY "$SYSCONFIG" || return 0
  grep -qx 'CRYPTO_POLICY=' "$SYSCONFIG" && return 0
  sed -i -E 's/^[[:space:]]*CRYPTO_POLICY=/# &/' "$SYSCONFIG"
  echo 'CRYPTO_POLICY=' >>"$SYSCONFIG"
}

allow_selinux_port() {
  [ -n "$NEW_PORT" ] && [ "$NEW_PORT" != 22 ] || return 0
  have getenforce && [ "$(getenforce)" != Disabled ] || return 0
  have semanage || pkg_install policycoreutils-python-utils || die "semanage is required to change the port under SELinux"
  semanage port -a -t ssh_port_t -p tcp "$NEW_PORT" 2>/dev/null \
    || semanage port -m -t ssh_port_t -p tcp "$NEW_PORT" \
    || die "cannot allow port $NEW_PORT in SELinux"
}

# Every return is explicit: a bare 'return' inside the EXIT trap would report
# the status of the failure that triggered the trap.
restart_sshd() {
  local unit pid
  if has_systemd; then
    systemctl daemon-reload
    if systemctl is-active --quiet ssh.socket; then
      systemctl restart ssh.socket || return 1
      systemctl try-restart ssh.service || return 1
      return 0
    fi
    for unit in sshd ssh; do
      if systemctl cat "$unit.service" >/dev/null 2>&1; then
        systemctl restart "$unit.service" || return 1
        return 0
      fi
    done
    return 1
  fi
  if have rc-service; then
    rc-service sshd restart || return 1
    return 0
  fi
  pid=$(cat /run/sshd.pid 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill -HUP "$pid" || return 1
    return 0
  fi
  warn "sshd is not running under a known service manager; restart it yourself"
  return 0
}

verify_effective() {
  local out want
  for conn in "" "user=$USER_NAME,host=localhost,addr=127.0.0.1" "user=root,host=localhost,addr=127.0.0.1"; do
    if [ -n "$conn" ]; then out=$("$SSHD" -T -C "$conn") || return 1
    else out=$("$SSHD" -T) || return 1
    fi
    for want in "permitrootlogin no" "passwordauthentication no" "permitemptypasswords no" \
      "kbdinteractiveauthentication no" "pubkeyauthentication yes" "authenticationmethods publickey"; do
      grep -qx "$want" <<<"$out" || { warn "effective setting is not '$want' ${conn:+for $conn}"; return 1; }
    done
    grep -qE '^authorizedkeysfile .*\.ssh/authorized_keys( |$)' <<<"$out" \
      || { warn "AuthorizedKeysFile does not include .ssh/authorized_keys"; return 1; }
  done
}

listening_on() { # PORT
  grep -qE ":$1\$" <<<"$(ss -H -tln | awk '{print $4}')"
}

on_exit() {
  local rc=$?
  if [ "$APPLYING" -eq 1 ]; then
    warn "failed, restoring the previous SSH config"
    restore_config "$SNAPSHOT"
    restart_sshd || warn "could not restart sshd; check it before closing this session"
  fi
  [ -z "$SNAPSHOT" ] || rm -rf "$SNAPSHOT"
  exit "$rc"
}

apply_ssh() {
  local content tmp
  content=$(build_dropin)

  if [ ! -d "$BACKUP_DIR/original" ]; then save_config "$BACKUP_DIR/original"; fi
  SNAPSHOT=$(mktemp -d)
  save_config "$SNAPSHOT"
  APPLYING=1

  install -d -m 755 /etc/ssh/sshd_config.d
  tmp=$(mktemp)
  printf '%s\n' "$content" >"$tmp"
  install -m 600 "$tmp" "$DROPIN"
  rm -f "$tmp"
  ensure_include
  if [ -n "$NEW_PORT" ]; then disable_other_ports; fi
  disable_crypto_policy_override

  "$SSHD" -t || die "sshd rejected the new config"
  verify_effective || die "another setting overrides the hardening (look for Match blocks)"
  restart_sshd || die "sshd did not restart"
  if [ -n "$NEW_PORT" ] && has_systemd && have ss; then
    sleep 2
    listening_on "$NEW_PORT" || die "sshd is not listening on port $NEW_PORT"
  fi
  APPLYING=0

  if grep -qihE '^[[:space:]]*Match[[:space:]]' "$MAIN_CONF" /etc/ssh/sshd_config.d/*.conf; then
    warn "your config has Match blocks; review them, they can re-enable passwords for some logins"
  fi
  if ! grep -qE '^KexAlgorithms .*(mlkem|sntrup)' "$DROPIN"; then
    warn "this OpenSSH has NO post-quantum key exchange; upgrade to OpenSSH 8.5 or newer"
  fi
}

ssh_ports() { effective port | sort -un; }

firewall_kind() {
  if have firewall-cmd; then echo firewalld
  elif have ufw; then echo ufw
  elif [ "$PKG" = apt ]; then echo ufw
  elif [ -n "$PKG" ]; then echo firewalld
  fi
}

firewall_active() {
  case "$(firewall_kind)" in
    firewalld) have firewall-cmd && firewall-cmd --state >/dev/null 2>&1 ;;
    ufw) have ufw && grep -q '^Status: active' <<<"$(ufw status)" ;;
    *) return 1 ;;
  esac
}

firewall_allow() { # PORT/PROTO
  if [ "$(firewall_kind)" = ufw ]; then ufw allow "$1" >/dev/null
  else firewall-cmd -q --permanent --add-port="$1" && firewall-cmd -q --add-port="$1"
  fi
}

# Open a new SSH port before sshd moves to it.
open_new_port_early() {
  if [ -n "$NEW_PORT" ] && firewall_active; then
    firewall_allow "$NEW_PORT/tcp" || die "cannot open port $NEW_PORT in the firewall"
  fi
}

# Publicly listening sockets as PORT/PROTO, ignoring loopback and DHCP.
public_ports() {
  ss -H -tuln | awk '{
    proto=$1; addr=$5; port=addr; sub(/.*:/, "", port)
    if (addr ~ /^127\./ || addr ~ /^\[::1\]/ || addr ~ /%lo:/) next
    if (proto=="udp" && (port==68 || port==546)) next
    print port "/" proto
  }' | sort -u
}

setup_firewall() {
  local kind wanted="" p blocked=""
  kind=$(firewall_kind)
  [ -n "$kind" ] || { warn "no supported firewall for this distro"; return 0; }
  for p in $(ssh_ports); do wanted+=" $p/tcp"; done
  for p in ${ALLOW//,/ }; do
    case "$p" in */*) wanted+=" $p" ;; *) wanted+=" $p/tcp" ;; esac
  done

  if firewall_active; then
    log "Firewall ($kind) is active; allowing:$wanted"
    for p in $wanted; do firewall_allow "$p" || return 1; done
    return 0
  fi

  have ss || { warn "'ss' not found, cannot check open ports; firewall not enabled"; return 0; }
  for p in $(public_ports); do
    [[ " $wanted " == *" $p "* ]] || blocked+=" $p"
  done
  if [ -n "$blocked" ]; then
    warn "firewall NOT enabled, it would block these listening ports:$blocked"
    warn "re-run with --allow (ports to keep open) to enable it"
    return 0
  fi

  log "Enabling firewall ($kind), allowing:$wanted"
  has_systemd || { warn "no systemd; enable the firewall yourself"; return 0; }
  if [ "$kind" = ufw ]; then
    have ufw || pkg_install ufw || return 1
    for p in $wanted; do ufw allow "$p" >/dev/null || return 1; done
    ufw --force enable >/dev/null
  else
    have firewall-cmd || pkg_install firewalld || return 1
    for p in $wanted; do firewall-offline-cmd -q --add-port="$p" || return 1; done
    systemctl enable --now firewalld >/dev/null 2>&1
  fi
}

setup_fail2ban() {
  local ports banaction=""
  log "Setting up fail2ban"
  case "$PKG" in
    apt) pkg_install fail2ban python3-systemd || return 1 ;;
    dnf|yum)
      pkg_install epel-release || warn "epel-release is not available"
      pkg_install fail2ban-server || return 1
      if firewall_active; then pkg_install fail2ban-firewalld || return 1
      else pkg_install nftables || return 1; banaction="nftables-multiport"
      fi ;;
    zypper) pkg_install fail2ban || return 1 ;;
    *) warn "cannot install fail2ban on this distro"; return 0 ;;
  esac
  ports=$(ssh_ports | paste -sd, -)
  {
    printf '[sshd]\nenabled = true\nport = %s\n' "$ports"
    printf 'maxretry = 5\nfindtime = 10m\nbantime = 1h\n'
    if has_systemd; then echo "backend = systemd"; fi
    if [ -n "$banaction" ]; then echo "banaction = $banaction"; fi
  } >/etc/fail2ban/jail.d/zz-secure-ssh.local
  has_systemd || { warn "no systemd; start fail2ban yourself"; return 0; }
  systemctl enable fail2ban >/dev/null 2>&1 && systemctl restart fail2ban
}

setup_updates() {
  local timer=dnf-automatic.timer conf=/etc/dnf/automatic.conf
  log "Enabling automatic security updates"
  case "$PKG" in
    apt)
      pkg_install unattended-upgrades || return 1
      printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
        >/etc/apt/apt.conf.d/20auto-upgrades ;;
    dnf)
      if grep -q dnf5 <<<"$(dnf --version 2>/dev/null)"; then
        pkg_install dnf5-plugin-automatic || return 1
        timer=dnf5-automatic.timer
      else
        pkg_install dnf-automatic || return 1
      fi
      if [ -f "$conf" ]; then
        sed -i -E 's/^upgrade_type *=.*/upgrade_type = security/; s/^apply_updates *=.*/apply_updates = yes/' "$conf"
      else
        printf '[commands]\nupgrade_type = security\napply_updates = yes\n' >"$conf"
      fi
      has_systemd || { warn "no systemd; schedule dnf-automatic yourself"; return 0; }
      systemctl enable --now "$timer" >/dev/null 2>&1 ;;
    *) warn "automatic updates are not set up for this distro" ;;
  esac
}

setup_sysctl() {
  local file=/etc/sysctl.d/99-secure-ssh.conf
  log "Applying kernel network settings"
  install -d /etc/sysctl.d
  cat >"$file" <<'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
  have sysctl || { warn "sysctl not found; settings apply after reboot"; return 0; }
  sysctl -e -q -p "$file" >/dev/null 2>&1 || warn "some kernel settings could not be applied now"
}

rollback() {
  local p jail=/etc/fail2ban/jail.d/zz-secure-ssh.local
  [ -d "$BACKUP_DIR/original" ] || die "no backup found in $BACKUP_DIR"
  restore_config "$BACKUP_DIR/original"
  "$SSHD" -t || die "restored config is invalid; fix it before closing this session"
  # The firewall may only allow the port being rolled back from; open the old one first.
  if firewall_active; then
    for p in $(ssh_ports); do firewall_allow "$p/tcp" || die "cannot open port $p in the firewall"; done
  fi
  restart_sshd || die "sshd did not restart"
  if [ -f "$jail" ]; then
    sed -i "s/^port = .*/port = $(ssh_ports | paste -sd, -)/" "$jail"
    if has_systemd; then systemctl try-restart fail2ban || warn "could not restart fail2ban"; fi
  fi
  log "SSH config restored. The user, sudo rule, packages, firewall and sysctl settings are unchanged."
}

main() {
  parse_args "$@"
  [ "$(id -u)" -eq 0 ] || die "run as root (use sudo)"
  export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
  umask 022
  detect_system
  [ -d /run/sshd ] || mkdir -p /run/sshd # Debian needs it for sshd -t
  ssh-keygen -A >/dev/null 2>&1 || true  # only creates missing host keys

  if [ "$ROLLBACK" -eq 1 ]; then rollback; return; fi

  validate_args
  "$SSHD" -t || die "the current sshd config is invalid; fix it first"
  load_keys

  if [ "$DRY_RUN" -eq 1 ]; then
    log "Dry run: user=$USER_NAME, keys=$(grep -c . <<<"$KEYS"). $DROPIN would be:"
    build_dropin
    return
  fi

  trap on_exit EXIT
  trap 'exit 130' INT TERM HUP
  if id "$USER_NAME" >/dev/null 2>&1; then check_allow_lists; fi
  ensure_user
  check_allow_lists
  ensure_sudo
  allow_selinux_port
  open_new_port_early
  log "Hardening SSH"
  apply_ssh

  [ "$SKIP_FIREWALL" -eq 1 ] || setup_firewall || warn "firewall setup failed"
  [ "$SKIP_FAIL2BAN" -eq 1 ] || setup_fail2ban || warn "fail2ban setup failed"
  [ "$SKIP_UPDATES" -eq 1 ] || setup_updates || warn "automatic updates setup failed"
  [ "$SKIP_SYSCTL" -eq 1 ] || setup_sysctl || warn "sysctl setup failed"

  log "Done. KEEP THIS SESSION OPEN and test in a new terminal:"
  echo "      ssh -p $(ssh_ports | head -n1) $USER_NAME@<server-address>"
  echo "    Undo the SSH changes with: secure-ssh.sh --rollback"
}

# Everything runs from main, so a truncated download does nothing.
main "$@" </dev/null
