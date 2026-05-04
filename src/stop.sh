#!/bin/bash
# Stop all Blackwall components
echo "[*] Stopping Blackwall stack..."
pkill -f proxy.py 2>/dev/null
pkill -f tshark_feed.py 2>/dev/null
pkill -f blackwall.py 2>/dev/null
pkill -f "kismet -c" 2>/dev/null
sudo pkill -f "bettercap -iface" 2>/dev/null
echo "[+] Stopped."
