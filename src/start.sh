#!/bin/bash
# Manually start all Blackwall components (alternative to autostart)
INSTALL_DIR="$HOME/.local/share/blackwall"
CONFIG_DIR="$HOME/.config/blackwall"

# Read interface from config
WLAN_IFACE=$(grep '^wlan_interface' "$CONFIG_DIR/config.ini" | awk -F= '{print $2}' | tr -d ' ')
KISMET_USER=$(grep -A1 '\[kismet\]' "$CONFIG_DIR/config.ini" | grep '^user' | awk -F= '{print $2}' | tr -d ' ')
KISMET_PASS=$(grep -A2 '\[kismet\]' "$CONFIG_DIR/config.ini" | grep '^password' | awk -F= '{print $2}' | tr -d ' ')

echo "[*] Stopping any existing instances..."
pkill -f proxy.py 2>/dev/null || true
pkill -f tshark_feed.py 2>/dev/null || true
pkill -f blackwall.py 2>/dev/null || true
pkill -f "kismet -c" 2>/dev/null || true
sudo pkill -f "bettercap -iface" 2>/dev/null || true
sleep 1

echo "[*] Starting Kismet on $WLAN_IFACE..."
sudo kismet -c "$WLAN_IFACE" --no-ncurses >/dev/null 2>&1 &
sleep 3

echo "[*] Starting Bettercap..."
sudo bettercap -iface "$WLAN_IFACE" \
  -eval "set api.rest.username bettercap; set api.rest.password bettercap; set api.rest.port 8081; api.rest on; net.probe on; net.recon on" \
  >/dev/null 2>&1 &
sleep 3

echo "[*] Starting tshark feed..."
sudo python3 "$INSTALL_DIR/tshark_feed.py" >/dev/null 2>&1 &
sleep 2

echo "[*] Starting Blackwall anomaly engine..."
python3 "$INSTALL_DIR/blackwall.py" >/dev/null 2>&1 &
sleep 1

echo "[*] Starting unified proxy..."
python3 "$INSTALL_DIR/proxy.py" >/dev/null 2>&1 &
sleep 1

echo
echo "[+] All systems online."
echo "    Open http://localhost:8080/hud.html"
echo
