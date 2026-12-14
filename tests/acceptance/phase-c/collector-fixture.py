# Loopback-only synthetic API and harmless TCP listeners.
import http.server
import json
import os
import socket
import threading
import sys

marker = os.environ["C3_CANARY"]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + marker:
            self.send_error(403)
            return
        if self.path in tuple("/v1/servers/" + str(n) for n in range(123, 129)):
            n = int(self.path.rsplit("/", 1)[1])
            attachments = [] if n == 125 else [{"id": n + 100, "status": "pending" if n == 126 else "applied"}]
            data = {"server": {"id": 999 if n == 127 else n, "public_net": {
                "ipv4": {"ip": "203.0.113.5"}, "ipv6": {"ip": "2001:db8::/64"},
                "firewalls": attachments},
                "labels": {"secret": marker}, "root_password": marker}}
        elif self.path in ("/v1/firewalls/223", "/v1/firewalls/224", "/v1/firewalls/226"):
            n = int(self.path.rsplit("/", 1)[1])
            rules = [] if n != 224 else [{"direction": "in", "description": marker}]
            data = {"firewall": {"id": n, "rules": rules, "labels": {"secret": marker}}}
        else:
            self.send_error(404)
            return
        body = json.dumps(data)
        if self.path == "/v1/servers/128":
            # Duplicate nested server ID with the correct value last.
            body = body.replace('"id": 128', '"id": 999, "id": 128', 1)
        body = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
sockets = []
for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    sock = socket.socket(family, socket.SOCK_STREAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, 18080))
    sock.listen(16)
    sockets.append(sock)
    def accept_loop(s):
        while True:
            conn, _ = s.accept()
            conn.close()
    threading.Thread(target=accept_loop, args=(sock,), daemon=True).start()
with open(sys.argv[1], "w") as f:
    f.write(str(server.server_port))
server.serve_forever()
