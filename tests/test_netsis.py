#!/usr/bin/env python3
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import netsis

cfg = netsis.load_config(str(Path(__file__).resolve().parents[1] / "config.example.json"))
passed = 0

def check(name, cond):
    global passed
    assert cond, name
    passed += 1
    print("ok", name)

check("cidr", netsis.parse_targets(["192.168.1.0/30"], cfg) == ["192.168.1.1", "192.168.1.2"])
check("range", netsis.parse_targets(["10.0.0.5-7"], cfg) == ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
check("exclude", netsis.parse_targets(["10.0.0.0/29"], cfg, exclude=["10.0.0.2"]) == ["10.0.0.1", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"])
check("ports list", netsis.parse_ports("22,80,8000-8002", cfg) == [22, 80, 8000, 8001, 8002])
check("ports service", netsis.parse_ports("ssh,https", cfg) == [22, 443])
check("top ports", len(netsis.parse_ports(None, cfg, top=10)) == 10)
check("fast ports", len(netsis.parse_ports(None, cfg, fast=True)) == 100)
check("timing", cfg["timing"]["T4"]["workers"] > cfg["timing"]["T2"]["workers"])
check("version ssh", "OpenSSH" in netsis.extract_version("SSH-2.0-OpenSSH_9.6", cfg))
check("version server", netsis.extract_version("HTTP/1.1 200 OK\r\nServer: nginx/1.25", cfg) == "nginx/1.25")
http_info = netsis.parse_http("HTTP/1.1 200 OK\r\nServer: test/1\r\nX-Frame-Options: DENY\r\n\r\n<title> Hello </title>")
check("http parse", http_info["title"] == "Hello" and http_info["server"] == "test/1")
guess = netsis.os_guess({"ttl": 128}, [{"port": 445, "state": "open", "banner": "Microsoft", "version": ""}])
check("os windows", guess["guess"] == "Windows" and guess["confidence"] > 50)
guess2 = netsis.os_guess({"ttl": 64}, [{"port": 22, "state": "open", "banner": "Ubuntu OpenSSH", "version": ""}])
check("os linux", guess2["guess"] == "Linux")
check("vendor", netsis.mac_vendor("b8:27:eb:00:00:01", cfg) == "Raspberry Pi")
check("checksum", netsis.checksum(b"\x00\x01") == 0xFFFE)

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<title>netsis test</title>hello"
        self.send_response(200)
        self.send_header("Server", "netsis-test/1.0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
cfg["probe_ports"][str(port)] = "http"
cfg["services"][str(port)] = "http"
timing = dict(cfg["timing"]["T3"])
entry = netsis.tcp_connect_scan("127.0.0.1", port, cfg, timing, version=True, host_label="127.0.0.1")
check("localhost open", entry["state"] == "open")
check("localhost banner", "netsis test" in entry.get("banner", "") or entry.get("http", {}).get("title") == "netsis test")
findings = netsis.script_checks("127.0.0.1", "127.0.0.1", [entry], cfg, timing)
check("script http headers", any(f["script"] == "http-headers" for f in findings))
closed_sock = socket.socket()
closed_sock.bind(("127.0.0.1", 0))
closed_port = closed_sock.getsockname()[1]
closed_sock.close()
closed = netsis.tcp_connect_scan("127.0.0.1", closed_port, cfg, timing)
check("localhost closed", closed["state"] == "closed")
result = {"tool": "netsis", "version": netsis.VERSION, "started": netsis.now(), "hosts": [{"host": "127.0.0.1", "ip": "127.0.0.1", "up": True, "hostname": "", "mac": "", "vendor": "", "rtt_ms": 1, "ports": [entry], "scripts": findings, "os": guess2}], "summary": {"hosts": 1, "up": 1, "open_ports": 1, "seconds": 0.1}}
check("normal format", "PORT" in netsis.format_normal(result))
check("grepable", "Host: 127.0.0.1" in netsis.format_grepable(result))
check("xml", "<netsis" in netsis.format_xml(result))
check("html", "netsis report" in netsis.format_html(result))
old = json.loads(json.dumps(result))
new = json.loads(json.dumps(result))
new["hosts"][0]["ports"].append({"port": 9999, "proto": "tcp", "state": "open", "service": "x"})
diff = netsis.diff_scans(old, new)
check("diff new port", diff["new_ports"]["127.0.0.1"] == [9999])
state_path = "/tmp/netsis-test-state.json"
netsis.save_state(state_path, {"127.0.0.1": {str(port): entry}})
check("state resume", str(port) in netsis.load_state(state_path)["127.0.0.1"])
scan = netsis.run_scan(["127.0.0.1"], [port], cfg, timing, {"scan_type": "connect", "version": True, "scripts": True, "os": True, "progress": False, "history": False})
check("run scan", scan["summary"]["open_ports"] == 1 and scan["hosts"][0]["up"])
server.shutdown()
print(str(passed) + " tests passed")
