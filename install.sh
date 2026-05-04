#!/bin/bash
# Blackwall installer — sets up all dependencies, config, autostart entries, and sudoers rules

set -e

# ── Colors ────────────────────────────────────────────────────────
R='\033[0;31m'
G='\033[0;32m'
Y='\033[0;33m'
B='\033[0;36m'
NC='\033[0m'

REPO_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
INSTALL_DIR="$HOME/.local/share/blackwall"
CONFIG_DIR="$HOME/.config/blackwall"
AUTOSTART_DIR="$HOME/.config/autostart"

echo -e "${R}╔══════════════════════════════════════════════╗${NC}"
echo -e "${R}║       BLACKWALL // INSTALLATION              ║${NC}"
echo -e "${R}╚══════════════════════════════════════════════╝${NC}"
echo

# ── Check OS ──────────────────────────────────────────────────────
if ! grep -qi kali /etc/os-release 2>/dev/null; then
  echo -e "${Y}[!] Warning: this was built for Kali Linux. Other distros may need extra setup.${NC}"
  read -p "Continue anyway? [y/N] " -n 1 -r
  echo
  [[ ! $REPLY =~ ^[Yy]$ ]] && exit 1
fi

# ── Dependencies ──────────────────────────────────────────────────
echo -e "${B}[*] Checking dependencies...${NC}"
MISSING=()
for cmd in kismet bettercap tshark python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    MISSING+=("$cmd")
  fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
  echo -e "${Y}[!] Missing: ${MISSING[*]}${NC}"
  read -p "Install via apt? [Y/n] " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Nn]$ ]]; then
    sudo apt update
    sudo apt install -y "${MISSING[@]}"
  fi
fi

# ── Directories ───────────────────────────────────────────────────
echo -e "${B}[*] Creating directories...${NC}"
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$AUTOSTART_DIR"

# ── Copy files ────────────────────────────────────────────────────
echo -e "${B}[*] Installing files to $INSTALL_DIR...${NC}"
cp "$REPO_DIR/src/proxy.py" "$INSTALL_DIR/"
cp "$REPO_DIR/src/tshark_feed.py" "$INSTALL_DIR/"
cp "$REPO_DIR/src/blackwall.py" "$INSTALL_DIR/"
cp "$REPO_DIR/src/hud.html" "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR"/*.py

# ── Config ────────────────────────────────────────────────────────
if [ ! -f "$CONFIG_DIR/config.ini" ]; then
  echo -e "${B}[*] Creating config at $CONFIG_DIR/config.ini${NC}"
  cp "$REPO_DIR/config.ini.example" "$CONFIG_DIR/config.ini"

  # Auto-detect interface and IP
  WLAN_IFACE=$(ip route | grep default | grep -oP 'dev \K\w+' | head -1 || echo "wlan0")
  MY_IP=$(ip -4 addr show "$WLAN_IFACE" 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | head -1 || echo "192.168.1.19")
  HOME_SUB=$(echo "$MY_IP" | sed 's/\.[0-9]*$/./')

  echo -e "${B}[*] Auto-detected: interface=$WLAN_IFACE, IP=$MY_IP${NC}"

  sed -i "s|^wlan_interface = .*|wlan_interface = $WLAN_IFACE|" "$CONFIG_DIR/config.ini"
  sed -i "s|^monitor_interface = .*|monitor_interface = ${WLAN_IFACE}mon|" "$CONFIG_DIR/config.ini"
  sed -i "s|^my_ip = .*|my_ip = $MY_IP|" "$CONFIG_DIR/config.ini"
  sed -i "s|^home_subnet = .*|home_subnet = $HOME_SUB|" "$CONFIG_DIR/config.ini"
else
  echo -e "${Y}[!] Config already exists at $CONFIG_DIR/config.ini — leaving alone${NC}"
fi

# ── Kismet credentials ────────────────────────────────────────────
echo
echo -e "${B}[*] Kismet credentials${NC}"
echo "    Find these in /etc/kismet/kismet.conf (httpd_username and httpd_password)"
read -p "    Kismet username [admin]: " KISMET_USER
KISMET_USER=${KISMET_USER:-admin}
read -sp "    Kismet password: " KISMET_PASS
echo
sed -i "s|^user = admin|user = $KISMET_USER|" "$CONFIG_DIR/config.ini"
sed -i "0,/^password = admin/{s|^password = admin|password = $KISMET_PASS|}" "$CONFIG_DIR/config.ini"

# ── Sudoers ───────────────────────────────────────────────────────
echo
echo -e "${B}[*] Setting up passwordless sudo for kismet/bettercap/tshark...${NC}"
echo "    (this is needed so autostart can launch them without prompting)"
read -p "    Set up sudoers? [Y/n] " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Nn]$ ]]; then
  sudo tee /etc/sudoers.d/blackwall > /dev/null <<EOF
# Blackwall — passwordless sudo for capture tools
$USER ALL=(ALL) NOPASSWD: /usr/bin/kismet
$USER ALL=(ALL) NOPASSWD: /usr/bin/bettercap
$USER ALL=(ALL) NOPASSWD: /usr/bin/tshark
$USER ALL=(ALL) NOPASSWD: /usr/bin/python3 $INSTALL_DIR/tshark_feed.py
EOF
  sudo chmod 440 /etc/sudoers.d/blackwall
fi

# ── Autostart ─────────────────────────────────────────────────────
echo -e "${B}[*] Installing autostart entries...${NC}"
cp "$REPO_DIR/autostart"/*.desktop "$AUTOSTART_DIR/"
# Replace placeholders
for f in "$AUTOSTART_DIR"/blackwall-*.desktop; do
  sed -i "s|__INSTALL_DIR__|$INSTALL_DIR|g" "$f"
  sed -i "s|__USER__|$USER|g" "$f"
done

# ── Done ──────────────────────────────────────────────────────────
echo
echo -e "${G}╔══════════════════════════════════════════════╗${NC}"
echo -e "${G}║          INSTALLATION COMPLETE               ║${NC}"
echo -e "${G}╚══════════════════════════════════════════════╝${NC}"
echo
echo "  Config:    $CONFIG_DIR/config.ini"
echo "  Install:   $INSTALL_DIR"
echo "  Autostart: $AUTOSTART_DIR"
echo
echo -e "  Next: ${B}reboot or log out and back in${NC} to start everything,"
echo -e "  or run ${B}$INSTALL_DIR/start.sh${NC} to launch right now."
echo
echo -e "  Then open ${B}http://localhost:8080/hud.html${NC} in your browser."
echo
