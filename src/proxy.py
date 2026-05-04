#!/usr/bin/env python3
"""
proxy.py — Blackwall unified proxy
Routes requests to Kismet, Bettercap, tshark feed, and Blackwall on a single port (8080)
"""
import http.server
import urllib.request
import base64
import os
import configparser

# Load config
CONFIG_PATH = os.path.expanduser('~/.config/blackwall/config.ini')
config = configparser.ConfigParser()
config.read(CONFIG_PATH)

KISMET = config.get('kismet', 'url', fallback='http://localhost:2501')
KISMET_USER = config.get('kismet', 'user', fallback='admin')
KISMET_PASS = config.get('kismet', 'password', fallback='admin')
KISMET_CREDS = base64.b64encode(f'{KISMET_USER}:{KISMET_PASS}'.encode()).decode()

BETTERCAP = config.get('bettercap', 'url', fallback='http://localhost:8081')
BC_USER = config.get('bettercap', 'user', fallback='bettercap')
BC_PASS = config.get('bettercap', 'password', fallback='bettercap')
BC_CREDS = base64.b64encode(f'{BC_USER}:{BC_PASS}'.encode()).decode()

TSHARK    = config.get('tshark', 'url', fallback='http://localhost:8082')
BLACKWALL = config.get('blackwall', 'url', fallback='http://localhost:8083')

HUD_PATH = os.path.expanduser(config.get('paths', 'hud', fallback='~/.local/share/blackwall/hud.html'))


class Proxy(http.server.BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path in ('/hud.html', '/'):
            try:
                with open(HUD_PATH, 'rb') as f:
                    data = f.read()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(data)
            except FileNotFoundError:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'HUD file not found at ' + HUD_PATH.encode())
            return

        if self.path.startswith('/bc/'):
            self._proxy(BETTERCAP + self.path[3:], auth=BC_CREDS)
            return

        if self.path.startswith('/ts/'):
            self._proxy(TSHARK + self.path[3:])
            return

        if self.path.startswith('/bw/'):
            self._proxy(BLACKWALL + self.path[3:])
            return

        # Default: route to Kismet
        self._proxy(KISMET + self.path, auth=KISMET_CREDS)

    def _proxy(self, url, auth=None):
        try:
            headers = {}
            if auth:
                headers['Authorization'] = f'Basic {auth}'
            req = urllib.request.Request(url, headers=headers)
            resp = urllib.request.urlopen(req, timeout=10)
            data = resp.read()
            self.send_response(200)
            self.send_header('Content-Type', resp.headers.get('Content-Type', 'application/json'))
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            self.send_response(502)
            self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    print('[proxy] Blackwall unified proxy listening on http://127.0.0.1:8080')
    http.server.HTTPServer(('127.0.0.1', 8080), Proxy).serve_forever()
