#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# StaySafe — Raspberry Pi setup script
# Run once after cloning:  sudo bash setup.sh
# Tested on Raspberry Pi OS (Bullseye / Bookworm) and Ubuntu 22.04
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

info()  { echo -e "\e[36m[INFO]\e[0m  $*"; }
ok()    { echo -e "\e[32m[ OK ]\e[0m  $*"; }
warn()  { echo -e "\e[33m[WARN]\e[0m  $*"; }
error() { echo -e "\e[31m[ERR ]\e[0m  $*"; exit 1; }

[[ $EUID -ne 0 ]] && error "Run as root: sudo bash setup.sh"

info "=== StaySafe Raspberry Pi Setup ==="
info "Working directory: $SCRIPT_DIR"

# ── 1. System packages ────────────────────────────────────────────────────────
info "Installing system packages …"
apt-get update -qq
apt-get install -y --no-install-recommends \
    nmap \
    arp-scan \
    ebtables \
    iptables \
    iptables-persistent \
    net-tools \
    tcpdump \
    python3 \
    python3-pip \
    python3-venv \
    libpcap-dev \
    libffi-dev \
    build-essential
ok "System packages installed."

# ── 2. Python virtual environment ────────────────────────────────────────────
VENV="$SCRIPT_DIR/venv"
if [[ ! -d "$VENV" ]]; then
    info "Creating Python virtual environment …"
    python3 -m venv "$VENV"
fi
ok "Virtual environment: $VENV"

info "Installing Python dependencies …"
"$VENV/bin/pip" install --upgrade pip -q
"$VENV/bin/pip" install -r "$SCRIPT_DIR/requirements.txt" -q
ok "Python packages installed."

# ── 3. Config file ────────────────────────────────────────────────────────────
if [[ ! -f "$SCRIPT_DIR/config.yaml" ]]; then
    cp "$SCRIPT_DIR/config.yaml.example" "$SCRIPT_DIR/config.yaml"
    warn "config.yaml created from example — EDIT IT before running StaySafe."
    warn "  nano $SCRIPT_DIR/config.yaml"
else
    ok "config.yaml already exists."
fi

# ── 4. Data directories ───────────────────────────────────────────────────────
mkdir -p "$SCRIPT_DIR"/{data,reports,logs,hardening}
ok "Directories created."

# ── 5. Enable IP forwarding (required if Pi acts as gateway/router) ───────────
info "Enabling IPv4 forwarding …"
sysctl -w net.ipv4.ip_forward=1 > /dev/null
grep -qxF 'net.ipv4.ip_forward=1' /etc/sysctl.conf \
    || echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf
ok "IP forwarding enabled."

# ── 6. Disable IPv6 (user explicitly does not want IPv6) ──────────────────────
info "Disabling IPv6 …"
cat > /etc/sysctl.d/98-disable-ipv6.conf <<'EOF'
# StaySafe: IPv6 disabled per user configuration
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
sysctl --system -q
ok "IPv6 disabled system-wide."

# ── 7. Harden SSH on the Pi ───────────────────────────────────────────────────
SSHD_CONF="/etc/ssh/sshd_config"
if [[ -f "$SSHD_CONF" ]]; then
    info "Hardening SSH configuration …"

    apply_sshd() {
        local key="$1" val="$2"
        if grep -q "^#\?$key " "$SSHD_CONF"; then
            sed -i "s/^#\?$key .*/$key $val/" "$SSHD_CONF"
        else
            echo "$key $val" >> "$SSHD_CONF"
        fi
    }

    apply_sshd "PermitRootLogin"          "no"
    apply_sshd "PasswordAuthentication"   "no"
    apply_sshd "ChallengeResponseAuth"    "no"
    apply_sshd "X11Forwarding"            "no"
    apply_sshd "MaxAuthTries"             "3"
    apply_sshd "LoginGraceTime"           "30"
    apply_sshd "Protocol"                 "2"
    apply_sshd "AllowTcpForwarding"       "no"

    systemctl restart ssh 2>/dev/null || true
    ok "SSH hardened (password auth disabled — ensure you have key-based access!)."
else
    warn "sshd_config not found — skipping SSH hardening."
fi

# ── 8. UFW firewall ───────────────────────────────────────────────────────────
if command -v ufw &>/dev/null; then
    info "Configuring UFW firewall …"
    ufw --force reset > /dev/null
    ufw default deny incoming  > /dev/null
    ufw default allow outgoing > /dev/null
    ufw allow ssh              > /dev/null   # Allow SSH in
    ufw --force enable         > /dev/null
    ok "UFW enabled: default deny inbound, SSH allowed."
else
    warn "ufw not found — install with: sudo apt install ufw"
fi

# ── 9. Wrapper script ─────────────────────────────────────────────────────────
WRAPPER="/usr/local/bin/staysafe"
cat > "$WRAPPER" <<EOF
#!/bin/bash
# StaySafe wrapper — activates venv and runs main.py
cd "$SCRIPT_DIR"
exec "$VENV/bin/python" "$SCRIPT_DIR/main.py" "\$@"
EOF
chmod +x "$WRAPPER"
ok "Installed wrapper:  staysafe  (callable system-wide with sudo)"

# ── 10. Summary ───────────────────────────────────────────────────────────────
echo ""
echo "══════════════════════════════════════════════════════"
echo "  StaySafe setup complete!"
echo "══════════════════════════════════════════════════════"
echo ""
echo "  Next steps:"
echo "  1. Edit your config:   nano $SCRIPT_DIR/config.yaml"
echo "  2. First scan:         sudo staysafe scan"
echo "  3. Build ARP baseline: (done automatically after scan)"
echo "  4. Start MITM monitor: sudo staysafe monitor"
echo "  5. Harden ARP:         sudo staysafe harden"
echo "  6. Block Chromecast:   sudo staysafe block --chromecast"
echo "  7. Full report + AI:   sudo staysafe report --ai"
echo ""
echo "  GitHub token for AI:   export GITHUB_TOKEN=ghp_..."
echo "  Docs:                  cat $SCRIPT_DIR/README.md"
echo ""
