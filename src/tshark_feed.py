#!/usr/bin/env python3
"""
tshark_feed.py — captures packets via tshark on the monitor interface
Serves last N packets as JSON on port 8082
"""
import subprocess
import threading
import json
import time
import os
import configparser
from http.server import HTTPServer, BaseHTTPRequestHandler
from collections import deque

CONFIG_PATH = os.path.expanduser('~/.config/blackwall/config.ini')
config = configparser.ConfigParser()
config.read(CONFIG_PATH)

INTERFACE = config.get('capture', 'monitor_interface', fallback='wlan0mon')
PORT = config.getint('tshark', 'port', fallback=8082)
MAX_PACKETS = 100

packets = deque(maxlen=MAX_PACKETS)
lock = threading.Lock()


def classify(proto, info):
    il = info.lower()
    if 'beacon' in il: return 'BEACON'
    if 'probe req' in il or 'probe resp' in il: return 'PROBE'
    if 'deauth' in il: return 'DEAUTH'
    if 'auth' in il: return 'AUTH'
    if 'assoc' in il: return 'ASSOC'
    if 'disassoc' in il: return 'DISASSOC'
    if 'data' in il: return 'DATA'
    if 'ack' in il: return 'ACK'
    if 'rts' in il or 'cts' in il: return 'CTRL'
    if 'eapol' in il: return 'EAPOL'
    return proto[:8] if proto else 'OTHER'


def extract_ssid(info):
    if 'SSID="' in info:
        s = info.find('SSID="') + 6
        e = info.find('"', s)
        if e > s:
            return info[s:e]
    return ''


def capture_loop():
    cmd = [
        'tshark', '-i', INTERFACE,
        '-T', 'fields',
        '-e', 'frame.time_relative',
        '-e', 'wlan.sa',
        '-e', 'wlan.da',
        '-e', '_ws.col.Protocol',
        '-e', 'frame.len',
        '-e', '_ws.col.Info',
        '-E', 'separator=|',
        '-E', 'quote=n',
        '-E', 'occurrence=f',
        '-l',
    ]
    while True:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
            for line in proc.stdout:
                line = line.strip()
                if not line: continue
                parts = line.split('|')
                if len(parts) < 6: continue
                ts, src, dst, proto, length, info = parts[0], parts[1], parts[2], parts[3], parts[4], '|'.join(parts[5:])
                ptype = classify(proto, info)
                if ptype in ('ACK', 'CTRL'): continue
                ssid = extract_ssid(info)
                pkt = {
                    'ts': ts[:10],
                    'src': src.upper() if src else '??',
                    'dst': dst.upper() if dst else '??',
                    'type': ptype,
                    'len': length,
                    'info': info[:80],
                    'ssid': ssid,
                    'time': time.strftime('%H:%M:%S'),
                }
                with lock:
                    packets.appendleft(pkt)
            proc.wait()
        except Exception as e:
            print(f'[tshark_feed] capture error: {e}')
            time.sleep(3)


class FeedHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/packets':
            with lock:
                data = list(packets)
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    print(f'[tshark_feed] capturing on {INTERFACE}, serving on port {PORT}')
    threading.Thread(target=capture_loop, daemon=True).start()
    HTTPServer(('127.0.0.1', PORT), FeedHandler).serve_forever()
