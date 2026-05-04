#!/usr/bin/env python3
"""
blackwall.py — passive anomaly detection + LAN/air cross-referencing + SQLite logging
Serves on port 8083
"""
import json
import time
import threading
import urllib.request
import base64
import sqlite3
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from collections import defaultdict, deque

PORT      = 8083
TSHARK    = 'http://127.0.0.1:8082/packets'
BC_URL    = 'http://127.0.0.1:8081/api/session'
BC_USER   = 'bettercap'
BC_PASS   = 'bettercap'
BC_CREDS  = base64.b64encode(f'{BC_USER}:{BC_PASS}'.encode()).decode()

HOME_SUBNET = '192.168.1.'   # your LAN subnet
MY_IP       = '192.168.1.19' # your machine's IP

DB_PATH = os.path.expanduser('~/netrunner/blackwall.db')

# ── Shared state ──────────────────────────────────────────────────
lock          = threading.Lock()
alerts        = deque(maxlen=200)
alert_counter = [0]

# Cross-reference state
lan_macs      = {}   # mac -> {ip, vendor, hostname}  — from bettercap
air_macs      = {}   # mac -> {ssid, type, last_seen} — from kismet/tshark

# Anomaly tracking
beacon_tracker  = defaultdict(set)   # ssid -> set of bssids
deauth_tracker  = defaultdict(list)  # src_mac -> [timestamps]
probe_tracker   = defaultdict(set)   # src_mac -> set of probed ssids
seen_macs       = set()

CRITICAL = 'CRITICAL'
HIGH     = 'HIGH'
MEDIUM   = 'MEDIUM'
LOW      = 'LOW'

# ── Database ──────────────────────────────────────────────────────
def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT,
        epoch REAL,
        severity TEXT,
        category TEXT,
        title TEXT,
        detail TEXT,
        mac TEXT,
        ip TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS devices_seen (
        mac TEXT PRIMARY KEY,
        first_seen TEXT,
        last_seen TEXT,
        times_seen INTEGER DEFAULT 1,
        ssid TEXT,
        vendor TEXT,
        ip TEXT,
        is_home INTEGER DEFAULT 0
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS lan_hosts (
        ip TEXT PRIMARY KEY,
        mac TEXT,
        vendor TEXT,
        hostname TEXT,
        first_seen TEXT,
        last_seen TEXT,
        times_seen INTEGER DEFAULT 1
    )''')
    conn.commit()
    conn.close()

def db_log_alert(severity, category, title, detail, mac='', ip=''):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute('''INSERT INTO alerts (ts, epoch, severity, category, title, detail, mac, ip)
                        VALUES (?,?,?,?,?,?,?,?)''',
                     (time.strftime('%Y-%m-%d %H:%M:%S'), time.time(),
                      severity, category, title, detail, mac, ip))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def db_log_device(mac, ssid='', vendor='', ip='', is_home=0):
    try:
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        conn = sqlite3.connect(DB_PATH)
        conn.execute('''INSERT INTO devices_seen (mac, first_seen, last_seen, ssid, vendor, ip, is_home)
                        VALUES (?,?,?,?,?,?,?)
                        ON CONFLICT(mac) DO UPDATE SET
                            last_seen=excluded.last_seen,
                            times_seen=times_seen+1,
                            ssid=COALESCE(NULLIF(excluded.ssid,''), ssid),
                            vendor=COALESCE(NULLIF(excluded.vendor,''), vendor),
                            ip=COALESCE(NULLIF(excluded.ip,''), ip),
                            is_home=MAX(is_home, excluded.is_home)''',
                     (mac, now, now, ssid, vendor, ip, is_home))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def db_log_lan_host(ip, mac, vendor, hostname):
    try:
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        conn = sqlite3.connect(DB_PATH)
        conn.execute('''INSERT INTO lan_hosts (ip, mac, vendor, hostname, first_seen, last_seen)
                        VALUES (?,?,?,?,?,?)
                        ON CONFLICT(ip) DO UPDATE SET
                            last_seen=excluded.last_seen,
                            times_seen=times_seen+1,
                            hostname=COALESCE(NULLIF(excluded.hostname,''), hostname),
                            vendor=COALESCE(NULLIF(excluded.vendor,''), vendor)''',
                     (ip, mac, vendor, hostname, now, now))
        conn.commit()
        conn.close()
    except Exception as e:
        pass

def db_get_stats():
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('SELECT COUNT(*) FROM devices_seen')
        total_devices = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM devices_seen WHERE is_home=1')
        home_devices = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM lan_hosts')
        total_hosts = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM alerts')
        total_alerts = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM alerts WHERE severity="CRITICAL"')
        critical_alerts = c.fetchone()[0]
        c.execute('SELECT mac, times_seen, first_seen FROM devices_seen ORDER BY times_seen DESC LIMIT 5')
        top_devices = c.fetchall()
        conn.close()
        return {
            'total_devices_ever': total_devices,
            'home_devices_ever': home_devices,
            'total_lan_hosts': total_hosts,
            'total_alerts_ever': total_alerts,
            'critical_alerts_ever': critical_alerts,
            'top_seen_devices': [{'mac': r[0], 'times': r[1], 'first': r[2]} for r in top_devices],
        }
    except:
        return {}

# ── Alert push ────────────────────────────────────────────────────
def push_alert(severity, category, title, detail, mac='', ip=''):
    with lock:
        alert_counter[0] += 1
        alerts.appendleft({
            'id':       alert_counter[0],
            'severity': severity,
            'category': category,
            'title':    title,
            'detail':   detail,
            'mac':      mac,
            'ip':       ip,
            'time':     time.strftime('%H:%M:%S'),
            'ts':       time.time(),
        })
    threading.Thread(target=db_log_alert, args=(severity, category, title, detail, mac, ip), daemon=True).start()

# ── Cross-reference ───────────────────────────────────────────────
def get_home_macs():
    with lock:
        return set(lan_macs.keys())

def is_home_device(mac):
    return mac.lower() in {m.lower() for m in get_home_macs()}

def get_crossref():
    """Return list of MACs seen in the air that are also on the LAN."""
    with lock:
        lm = dict(lan_macs)
        am = dict(air_macs)
    result = []
    for mac, air_info in am.items():
        mac_lower = mac.lower()
        for lan_mac, lan_info in lm.items():
            if mac_lower == lan_mac.lower():
                result.append({
                    'mac': mac,
                    'ip': lan_info.get('ip', ''),
                    'vendor': lan_info.get('vendor', ''),
                    'hostname': lan_info.get('hostname', ''),
                    'ssid': air_info.get('ssid', ''),
                    'type': air_info.get('type', ''),
                    'last_seen': air_info.get('last_seen', ''),
                })
                break
    return result

# ── Tshark analysis ───────────────────────────────────────────────
last_tshark_id = [None]

def analyze_tshark():
    while True:
        try:
            r = urllib.request.urlopen(TSHARK, timeout=5)
            pkts = json.loads(r.read())
            if not pkts:
                time.sleep(2)
                continue

            fid = pkts[0].get('ts','') + pkts[0].get('src','')
            if fid == last_tshark_id[0]:
                time.sleep(2)
                continue
            last_tshark_id[0] = fid

            now = time.time()
            home = get_home_macs()

            for p in pkts:
                src   = p.get('src', '').lower()
                dst   = p.get('dst', '').lower()
                ptype = p.get('type', '')
                ssid  = p.get('ssid', '')
                info  = p.get('info', '')

                if not src or src == 'ff:ff:ff:ff:ff:ff':
                    continue

                # Track in air_macs
                with lock:
                    air_macs[src] = {
                        'ssid': ssid or air_macs.get(src, {}).get('ssid', ''),
                        'type': ptype,
                        'last_seen': p.get('time', ''),
                    }

                # Log to DB
                is_home = 1 if src in {m.lower() for m in home} else 0
                threading.Thread(target=db_log_device,
                    args=(src, ssid, '', '', is_home), daemon=True).start()

                # ── DEAUTH FLOOD ──
                if ptype == 'DEAUTH':
                    deauth_tracker[src].append(now)
                    deauth_tracker[src] = [t for t in deauth_tracker[src] if now-t < 30]
                    count = len(deauth_tracker[src])
                    target = f' → {dst}' if dst != 'ff:ff:ff:ff:ff:ff' else ' (broadcast)'
                    home_tag = ' [YOUR NETWORK DEVICE]' if src in {m.lower() for m in home} else ''
                    if count >= 10:
                        push_alert(CRITICAL, 'DEAUTH_FLOOD',
                            f'Deauth flood{home_tag}',
                            f'{src}{target} — {count} deauth frames in 30s. Active DoS attack.',
                            mac=src)
                    elif count == 5:
                        push_alert(HIGH, 'DEAUTH_SPIKE',
                            f'Deauth spike',
                            f'{src}{target} — {count} deauth frames in 30s.',
                            mac=src)

                # ── EVIL TWIN ──
                if ptype == 'BEACON' and ssid and src:
                    if ssid in beacon_tracker:
                        existing = beacon_tracker[ssid]
                        if src not in existing:
                            # Check if any existing BSSID is a home device
                            home_ssid = any(b in {m.lower() for m in home} for b in existing)
                            severity = CRITICAL if home_ssid else HIGH
                            push_alert(severity, 'EVIL_TWIN',
                                f'Evil twin — "{ssid}"' + (' [YOUR NETWORK]' if home_ssid else ''),
                                f'New BSSID {src} advertising your network SSID. '
                                f'Known: {", ".join(list(existing)[:2])}',
                                mac=src)
                        existing.add(src)
                    else:
                        beacon_tracker[ssid] = {src}

                # ── EAPOL HANDSHAKE ──
                if ptype == 'EAPOL':
                    home_tag = ' [HOME DEVICE]' if src in {m.lower() for m in home} else ''
                    push_alert(HIGH, 'EAPOL_HANDSHAKE',
                        f'WPA handshake{home_tag}',
                        f'{src} → {dst} — authentication handshake capturable for offline cracking.',
                        mac=src)

                # ── AGGRESSIVE PROBE ──
                if ptype == 'PROBE' and ssid:
                    probe_tracker[src].add(ssid)
                    if len(probe_tracker[src]) == 20:
                        push_alert(MEDIUM, 'PROBE_SCAN',
                            'Aggressive probe scanning',
                            f'{src} probed {len(probe_tracker[src])} SSIDs — possible wardriving tool.',
                            mac=src)

                # ── NEW MAC IN AIR ──
                if src not in seen_macs:
                    seen_macs.add(src)
                    if len(seen_macs) > 20:  # past startup noise
                        home_tag = ' [HOME DEVICE]' if src in {m.lower() for m in home} else ''
                        push_alert(LOW, 'NEW_AIR_DEVICE',
                            f'New device in air{home_tag}',
                            f'First detection of {src}' + (f' (SSID: {ssid})' if ssid else ''),
                            mac=src)

        except Exception as e:
            pass
        time.sleep(2)

# ── Bettercap analysis ────────────────────────────────────────────
known_lan = {}

def analyze_bettercap():
    while True:
        try:
            req = urllib.request.Request(BC_URL, headers={'Authorization': f'Basic {BC_CREDS}'})
            r = urllib.request.urlopen(req, timeout=5)
            data = json.loads(r.read())

            hosts = data.get('lan', {}).get('hosts', [])
            traffic = data.get('packets', {}).get('traffic', {})

            new_lan = {}
            for host in hosts:
                ip       = host.get('ipv4', '')
                mac      = host.get('mac', '').lower()
                vendor   = host.get('vendor', '')
                meta     = host.get('meta', {}).get('values', {})
                hostname = meta.get('mdns:hostname', host.get('hostname', ''))

                if not ip or not mac:
                    continue

                new_lan[mac] = {'ip': ip, 'vendor': vendor, 'hostname': hostname}

                # Log to DB
                threading.Thread(target=db_log_lan_host,
                    args=(ip, mac, vendor, hostname), daemon=True).start()

                # New LAN host alert
                if ip not in known_lan and len(known_lan) > 2:
                    push_alert(MEDIUM, 'NEW_LAN_HOST',
                        f'New host on your network: {ip}',
                        f'MAC: {mac} | Vendor: {vendor or "Unknown"} | {hostname or ""}',
                        mac=mac, ip=ip)

                known_lan[ip] = True

                # Traffic spike
                tf = traffic.get(ip, {})
                total = tf.get('sent', 0) + tf.get('received', 0)

            with lock:
                lan_macs.clear()
                lan_macs.update(new_lan)

        except Exception as e:
            pass
        time.sleep(8)

# ── HTTP server ───────────────────────────────────────────────────
class BlackwallHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == '/alerts':
            with lock:
                data = list(alerts)
            self._json(data)

        elif self.path == '/crossref':
            self._json(get_crossref())

        elif self.path == '/status':
            with lock:
                data = {
                    'alerts_total': len(alerts),
                    'critical': sum(1 for a in alerts if a['severity'] == CRITICAL),
                    'high':     sum(1 for a in alerts if a['severity'] == HIGH),
                    'medium':   sum(1 for a in alerts if a['severity'] == MEDIUM),
                    'low':      sum(1 for a in alerts if a['severity'] == LOW),
                    'lan_macs': len(lan_macs),
                    'air_macs': len(air_macs),
                    'crossref': len(get_crossref()),
                    'db': db_get_stats(),
                }
            self._json(data)

        elif self.path == '/history':
            try:
                conn = sqlite3.connect(DB_PATH)
                c = conn.cursor()
                c.execute('SELECT * FROM alerts ORDER BY epoch DESC LIMIT 100')
                rows = [dict(zip([col[0] for col in c.description], row)) for row in c.fetchall()]
                conn.close()
                self._json(rows)
            except:
                self._json([])

        else:
            self.send_response(404)
            self.end_headers()

    def _json(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    print('[blackwall] initializing database...')
    init_db()
    print('[blackwall] starting anomaly detection...')
    threading.Thread(target=analyze_tshark, daemon=True).start()
    threading.Thread(target=analyze_bettercap, daemon=True).start()
    print(f'[blackwall] serving on http://127.0.0.1:{PORT}')
    HTTPServer(('127.0.0.1', PORT), BlackwallHandler).serve_forever()
