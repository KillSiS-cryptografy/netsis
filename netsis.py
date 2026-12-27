#!/usr/bin/env python3
import argparse
import concurrent.futures
import errno
import hashlib
import html
import ipaddress
import json
import os
import random
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
FALLBACK = {
    "timing": {
        "T0": {"workers": 1, "timeout": 5.0, "retries": 2, "rate": 1, "delay": 1.0},
        "T1": {"workers": 4, "timeout": 3.0, "retries": 1, "rate": 10, "delay": 0.2},
        "T2": {"workers": 16, "timeout": 2.0, "retries": 1, "rate": 50, "delay": 0.05},
        "T3": {"workers": 64, "timeout": 1.0, "retries": 1, "rate": 200, "delay": 0},
        "T4": {"workers": 256, "timeout": 0.7, "retries": 0, "rate": 1000, "delay": 0},
        "T5": {"workers": 512, "timeout": 0.4, "retries": 0, "rate": 3000, "delay": 0},
    },
    "top_ports": [80, 443, 22, 21, 25, 53, 110, 143, 993, 995, 3306, 3389, 5900, 8080, 8443, 8000, 8888, 5432, 6379, 27017, 445, 139, 135, 389, 636, 161, 23, 69, 123, 631, 873, 1080, 1433, 1521, 1883, 2375, 3000, 5000, 5060, 5222, 5601, 5672, 5985, 6443, 6667, 7001, 8009, 9000, 9090, 9200, 10000, 11211],
    "services": {"21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns", "80": "http", "110": "pop3", "143": "imap", "389": "ldap", "443": "https", "445": "microsoft-ds", "631": "ipp", "993": "imaps", "995": "pop3s", "3306": "mysql", "3389": "rdp", "5432": "postgresql", "5900": "vnc", "6379": "redis", "8000": "http-alt", "8080": "http-proxy", "8443": "https-alt", "8888": "http-alt", "9200": "elasticsearch", "11211": "memcached", "27017": "mongodb"},
    "ssl_ports": [443, 465, 636, 993, 995, 8443, 9443],
    "discovery_ports": [80, 443, 22, 445, 3389],
    "probes": {"http": "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: netsis\r\n\r\n", "generic": "\r\n", "redis": "PING\r\n", "smtp": "EHLO netsis\r\n", "pop3": "CAPA\r\n", "imap": "a001 CAPABILITY\r\n"},
    "probe_ports": {"80": "http", "8000": "http", "8080": "http", "8888": "http", "3000": "http", "9000": "http", "25": "smtp", "587": "smtp", "110": "pop3", "143": "imap", "6379": "redis"},
    "version_patterns": [r"(SSH-[\d.]+-[^\s]+)", r"(Apache/[\d.]+)", r"(nginx/[\d.]+)", r"(Microsoft-IIS/[\d.]+)", r"(OpenSSH[_/][\d.]+[^\s]*)", r"(vsftpd [\d.]+)", r"Server:\s*([^\r\n]+)"],
    "oui": {"00:0c:29": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "00:1a:11": "Google", "ac:de:48": "Apple"},
    "scripts": {"http-headers": True, "ssl-check": True, "ssh-version": True, "ftp-anon": True, "smb-hint": True, "dns-recursion": True},
    "limits": {"max_hosts": 4096, "banner_bytes": 2048, "history_db": "netsis-history.db", "state_file": ".netsis-state.json"},
    "safe": {"workers": 8, "timeout": 2.0, "rate": 20},
}

def load_config(path=None):
    cfg = json.loads(json.dumps(FALLBACK))
    candidates = [path] if path else ["config.json", "config.example.json", str(Path(__file__).with_name("config.json")), str(Path(__file__).with_name("config.example.json"))]
    for item in candidates:
        if item and Path(item).exists():
            try:
                data = json.loads(Path(item).read_text())
                for key, value in data.items():
                    if isinstance(value, dict) and isinstance(cfg.get(key), dict):
                        cfg[key].update(value)
                    else:
                        cfg[key] = value
                break
            except Exception:
                pass
    return cfg

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0

def raw_ok():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        return True
    except Exception:
        return False

def expand_target(token, cfg):
    token = token.strip()
    if not token:
        return []
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
            hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
            limit = cfg["limits"]["max_hosts"]
            return [str(h) for h in hosts[:limit]]
        except ValueError:
            return [token]
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", token)
    if m:
        return [m.group(1) + str(i) for i in range(int(m.group(2)), int(m.group(3)) + 1)]
    return [token]

def parse_targets(specs, cfg, exclude=None, target_file=None):
    raw = []
    for spec in specs or []:
        raw.extend([x for x in re.split(r"[,\s]+", spec) if x])
    if target_file:
        raw.extend([x.strip() for x in Path(target_file).read_text().splitlines() if x.strip() and not x.strip().startswith("#")])
    excluded = set()
    for spec in exclude or []:
        for token in re.split(r"[,\s]+", spec):
            if token:
                excluded.update(expand_target(token, cfg))
    out = []
    seen = set()
    for token in raw:
        for host in expand_target(token, cfg):
            if host not in seen and host not in excluded:
                seen.add(host)
                out.append(host)
    return out[: cfg["limits"]["max_hosts"]]

def parse_ports(spec, cfg, top=None, fast=False):
    if top:
        return list(cfg["top_ports"][: int(top)])
    if fast:
        return list(cfg["top_ports"][:100])
    if not spec:
        return list(cfg["top_ports"][:100])
    if spec in ("-", "all"):
        return list(range(1, 65536))
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif part.isdigit():
            ports.append(int(part))
        else:
            for num, name in cfg["services"].items():
                if name == part.lower():
                    ports.append(int(num))
    return sorted({p for p in ports if 1 <= p <= 65535})

def service_name(port, cfg):
    if str(port) in cfg["services"]:
        return cfg["services"][str(port)]
    try:
        return socket.getservbyport(port)
    except Exception:
        return "unknown"

def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None)
        return infos[0][4][0], infos[0][0]
    except Exception:
        return None, None

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""

def arp_table():
    table = {}
    p = Path("/proc/net/arp")
    if p.exists():
        for line in p.read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                table[parts[0]] = parts[3].lower()
    return table

def mac_vendor(mac, cfg):
    if not mac:
        return ""
    return cfg["oui"].get(mac.lower()[:8], "")

def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF

def icmp_ping(ip, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except Exception:
        return None
    ident = os.getpid() & 0xFFFF
    header = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    packet = header + b"netsis-ping-payload"
    packet = struct.pack("!BBHHH", 8, 0, checksum(packet), ident, 1) + b"netsis-ping-payload"
    s.settimeout(timeout)
    start = time.time()
    try:
        s.sendto(packet, (ip, 0))
        while time.time() - start < timeout:
            data, addr = s.recvfrom(1024)
            if addr[0] == ip and len(data) >= 28:
                ttl = data[8]
                return {"rtt_ms": round((time.time() - start) * 1000, 2), "ttl": ttl}
    except Exception:
        return None
    finally:
        s.close()
    return None

def tcp_ping(ip, ports, timeout):
    for port in ports:
        start = time.time()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return {"rtt_ms": round((time.time() - start) * 1000, 2), "port": port}
        except OSError as e:
            if e.errno == errno.ECONNREFUSED:
                return {"rtt_ms": round((time.time() - start) * 1000, 2), "port": port}
    return None

def discover(host, cfg, timing):
    ip, family = resolve(host)
    result = {"host": host, "ip": ip or "", "hostname": "", "mac": "", "vendor": "", "up": False, "rtt_ms": None, "ttl": None, "discovery": ""}
    if not ip:
        result["error"] = "cannot resolve"
        return result
    result["hostname"] = reverse_dns(ip) if ip != host else ""
    mac = arp_table().get(ip, "")
    result["mac"] = mac
    result["vendor"] = mac_vendor(mac, cfg)
    if ":" in ip:
        probe = tcp_ping6(ip, cfg["discovery_ports"], timing["timeout"])
        if probe:
            result.update(up=True, rtt_ms=probe["rtt_ms"], discovery="tcp6")
        return result
    ping = icmp_ping(ip, min(timing["timeout"], 1.0))
    if ping:
        result.update(up=True, rtt_ms=ping["rtt_ms"], ttl=ping["ttl"], discovery="icmp")
        return result
    probe = tcp_ping(ip, cfg["discovery_ports"], timing["timeout"])
    if probe:
        result.update(up=True, rtt_ms=probe["rtt_ms"], discovery="tcp")
    elif mac:
        result.update(up=True, discovery="arp")
    return result

def tcp_ping6(ip, ports, timeout):
    for port in ports:
        start = time.time()
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((ip, port, 0, 0))
            s.close()
            return {"rtt_ms": round((time.time() - start) * 1000, 2), "port": port}
        except OSError as e:
            if e.errno == errno.ECONNREFUSED:
                return {"rtt_ms": round((time.time() - start) * 1000, 2), "port": port}
    return None

def extract_version(banner, cfg):
    for pattern in cfg["version_patterns"]:
        m = re.search(pattern, banner, re.I)
        if m:
            return m.group(1).strip()[:120]
    first = banner.strip().splitlines()[0].strip() if banner.strip() else ""
    return first[:120]

def parse_http(banner):
    info = {}
    m = re.search(r"(?im)^Server:\s*(.+)$", banner)
    if m:
        info["server"] = m.group(1).strip()
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", banner)
    if m:
        info["title"] = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120]
    m = re.search(r"(?im)^Location:\s*(.+)$", banner)
    if m:
        info["redirect"] = m.group(1).strip()
    m = re.match(r"HTTP/[\d.]+ (\d+)", banner)
    if m:
        info["status"] = int(m.group(1))
    headers = {}
    for line in banner.splitlines()[1:]:
        if ":" in line and not line.startswith("<"):
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if headers:
        info["headers"] = headers
    return info

def tls_info(host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                der = s.getpeercert(binary_form=True)
                info = {"version": s.version(), "cipher": s.cipher()[0] if s.cipher() else "", "sha256": hashlib.sha256(der).hexdigest() if der else ""}
                if cert:
                    info["subject"] = dict(x[0] for x in cert.get("subject", []))
                    info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                    info["not_after"] = cert.get("notAfter", "")
                    info["san"] = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                return info
    except Exception as e:
        return {"error": str(e)[:120]}

def grab_banner(ip, port, cfg, timeout, host_label):
    banner = ""
    probe_name = cfg["probe_ports"].get(str(port))
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                data = s.recv(cfg["limits"]["banner_bytes"])
                banner = data.decode("utf-8", "replace")
            except Exception:
                banner = ""
            if not banner.strip() and probe_name:
                probe = cfg["probes"].get(probe_name, "").format(host=host_label)
                s.sendall(probe.encode())
                chunks = []
                try:
                    while sum(len(c) for c in chunks) < cfg["limits"]["banner_bytes"]:
                        data = s.recv(1024)
                        if not data:
                            break
                        chunks.append(data)
                        if b"\r\n\r\n" in b"".join(chunks) and probe_name == "http":
                            pass
                except Exception:
                    pass
                banner = b"".join(chunks).decode("utf-8", "replace")
    except Exception:
        pass
    return banner.strip()

def tcp_connect_scan(ip, port, cfg, timing, version=False, host_label=""):
    attempts = timing["retries"] + 1
    last = "filtered"
    rtt = None
    for _ in range(attempts):
        start = time.time()
        try:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(timing["timeout"])
            addr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            code = s.connect_ex(addr)
            rtt = round((time.time() - start) * 1000, 2)
            s.close()
            if code == 0:
                entry = {"port": port, "proto": "tcp", "state": "open", "service": service_name(port, cfg), "rtt_ms": rtt}
                if version:
                    banner = grab_banner(ip, port, cfg, timing["timeout"], host_label or ip)
                    entry["banner"] = banner[:500]
                    entry["version"] = extract_version(banner, cfg)
                    if banner.startswith("HTTP/"):
                        entry["http"] = parse_http(banner)
                    if port in cfg["ssl_ports"]:
                        entry["tls"] = tls_info(host_label or ip, port, timing["timeout"])
                return entry
            if code == errno.ECONNREFUSED:
                last = "closed"
                break
            last = "filtered"
        except Exception:
            last = "filtered"
    return {"port": port, "proto": "tcp", "state": last, "service": service_name(port, cfg), "rtt_ms": rtt}

def udp_scan(ip, port, cfg, timing):
    payloads = {53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03", 123: b"\x1b" + b"\x00" * 47, 161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timing["timeout"])
        s.connect((ip, port))
        s.send(payloads.get(port, b"\x00"))
        data = s.recv(2048)
        s.close()
        return {"port": port, "proto": "udp", "state": "open", "service": service_name(port, cfg), "banner": data[:200].decode("utf-8", "replace")}
    except ConnectionRefusedError:
        return {"port": port, "proto": "udp", "state": "closed", "service": service_name(port, cfg)}
    except Exception:
        return {"port": port, "proto": "udp", "state": "open|filtered", "service": service_name(port, cfg)}

def local_ip_for(ip):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((ip, 80))
        addr = s.getsockname()[0]
        s.close()
        return addr
    except Exception:
        return "127.0.0.1"

def raw_tcp_packet(src, dst, sport, dport, flags):
    seq = random.randint(0, 4294967295)
    offset_flags = (5 << 12) | flags
    header = struct.pack("!HHIIHHHH", sport, dport, seq, 0, offset_flags, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(header))
    check = checksum(pseudo + header)
    return struct.pack("!HHIIHHHH", sport, dport, seq, 0, offset_flags, 64240, check, 0)

def raw_scan(ip, port, cfg, timing, kind):
    flag_map = {"SYN": 0x02, "FIN": 0x01, "NULL": 0x00, "XMAS": 0x29, "ACK": 0x10}
    if not raw_ok():
        return {"port": port, "proto": "tcp", "state": "error", "service": service_name(port, cfg), "note": kind + " scan needs root/raw sockets; use -sT"}
    src = local_ip_for(ip)
    sport = random.randint(32768, 60999)
    try:
        sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 0)
        listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        listener.settimeout(timing["timeout"])
        sender.sendto(raw_tcp_packet(src, ip, sport, port, flag_map[kind]), (ip, 0))
        start = time.time()
        state = "filtered" if kind == "SYN" else "open|filtered"
        while time.time() - start < timing["timeout"]:
            data, addr = listener.recvfrom(2048)
            if addr[0] != ip or len(data) < 40:
                continue
            ihl = (data[0] & 0x0F) * 4
            tcp = data[ihl:]
            if len(tcp) < 20:
                continue
            src_port, dst_port = struct.unpack("!HH", tcp[:4])
            if src_port != port or dst_port != sport:
                continue
            flags = tcp[13]
            if kind == "SYN":
                state = "open" if flags & 0x12 == 0x12 else "closed" if flags & 0x04 else "filtered"
            elif kind == "ACK":
                state = "unfiltered" if flags & 0x04 else "filtered"
            else:
                state = "closed" if flags & 0x04 else "open|filtered"
            break
        sender.close()
        listener.close()
        return {"port": port, "proto": "tcp", "state": state, "service": service_name(port, cfg)}
    except Exception as e:
        return {"port": port, "proto": "tcp", "state": "error", "service": service_name(port, cfg), "note": str(e)[:120]}

def os_guess(host_result, ports):
    ttl = host_result.get("ttl")
    banners = " ".join(p.get("banner", "") + " " + p.get("version", "") for p in ports).lower()
    scores = {"Linux": 0, "Windows": 0, "macOS/BSD": 0, "network device": 0}
    reasons = []
    if ttl:
        if ttl > 200:
            scores["network device"] += 40
            reasons.append("ttl near 255")
        elif ttl > 100:
            scores["Windows"] += 40
            reasons.append("ttl near 128")
        elif ttl > 50:
            scores["Linux"] += 30
            scores["macOS/BSD"] += 25
            reasons.append("ttl near 64")
    clues = [("ubuntu", "Linux", 35), ("debian", "Linux", 35), ("openssh", "Linux", 15), ("microsoft", "Windows", 40), ("iis", "Windows", 40), ("win32", "Windows", 30), ("darwin", "macOS/BSD", 40), ("freebsd", "macOS/BSD", 40), ("cisco", "network device", 40), ("mikrotik", "network device", 40), ("routeros", "network device", 40)]
    for word, name, points in clues:
        if word in banners:
            scores[name] += points
            reasons.append("banner: " + word)
    open_ports = {p["port"] for p in ports if p["state"] == "open"}
    if {135, 139, 445} & open_ports:
        scores["Windows"] += 25
        reasons.append("smb/rpc ports open")
    if 22 in open_ports:
        scores["Linux"] += 10
        reasons.append("ssh open")
    best = max(scores, key=scores.get)
    confidence = min(95, scores[best]) if scores[best] else 0
    return {"guess": best if confidence else "unknown", "confidence": confidence, "reasons": reasons, "scores": scores, "note": "heuristic guess, not fingerprint proof"}

def script_checks(host, ip, ports, cfg, timing):
    findings = []
    enabled = cfg["scripts"]
    by_port = {p["port"]: p for p in ports if p["state"] == "open"}
    for port, entry in by_port.items():
        http = entry.get("http") or {}
        if enabled.get("http-headers") and http:
            headers = http.get("headers", {})
            wanted = ["strict-transport-security", "x-content-type-options", "x-frame-options", "content-security-policy"]
            missing = [h for h in wanted if h not in headers]
            grade = "A" if not missing else "B" if len(missing) == 1 else "C" if len(missing) == 2 else "D" if len(missing) == 3 else "F"
            findings.append({"script": "http-headers", "port": port, "grade": grade, "missing": missing, "title": http.get("title", ""), "server": http.get("server", "")})
        if enabled.get("ssl-check") and entry.get("tls"):
            tls = entry["tls"]
            weak = tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3")
            findings.append({"script": "ssl-check", "port": port, "version": tls.get("version", ""), "weak": bool(weak), "not_after": tls.get("not_after", ""), "issuer": tls.get("issuer", {})})
        if enabled.get("ssh-version") and port == 22:
            findings.append({"script": "ssh-version", "port": port, "version": entry.get("version", "")})
        if enabled.get("ftp-anon") and port == 21:
            findings.append({"script": "ftp-anon", "port": port, "anonymous": ftp_anon(ip, timing["timeout"])})
        if enabled.get("smb-hint") and port in (139, 445):
            findings.append({"script": "smb-hint", "port": port, "note": "SMB exposed; check signing and guest access manually"})
    if enabled.get("dns-recursion") and 53 in by_port:
        findings.append({"script": "dns-recursion", "port": 53, "recursive": dns_recursion(ip, timing["timeout"])})
    return findings

def ftp_anon(ip, timeout):
    try:
        with socket.create_connection((ip, 21), timeout=timeout) as s:
            s.settimeout(timeout)
            s.recv(1024)
            s.sendall(b"USER anonymous\r\n")
            data = s.recv(1024).decode("utf-8", "replace")
            if data.startswith("331"):
                s.sendall(b"PASS netsis@example.com\r\n")
                data = s.recv(1024).decode("utf-8", "replace")
            return data.startswith("230")
    except Exception:
        return False

def dns_recursion(ip, timeout):
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(query, (ip, 53))
        data, _ = s.recvfrom(2048)
        flags = struct.unpack("!H", data[2:4])[0]
        return bool(flags & 0x0080)
    except Exception:
        return False

def traceroute(ip, max_hops=20, timeout=1.0):
    hops = []
    if ":" in ip:
        return [{"error": "traceroute IPv6 not supported"}]
    try:
        receiver = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except Exception:
        return [{"error": "traceroute needs root/raw ICMP socket"}]
    receiver.settimeout(timeout)
    port = 33434
    for ttl in range(1, max_hops + 1):
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        start = time.time()
        sender.sendto(b"netsis", (ip, port + ttl))
        hop = {"ttl": ttl, "ip": "", "hostname": "", "rtt_ms": None}
        try:
            data, addr = receiver.recvfrom(1024)
            hop["ip"] = addr[0]
            hop["hostname"] = reverse_dns(addr[0])
            hop["rtt_ms"] = round((time.time() - start) * 1000, 2)
        except Exception:
            pass
        sender.close()
        hops.append(hop)
        if hop["ip"] == ip:
            break
    receiver.close()
    return hops

def format_normal(result):
    lines = []
    lines.append("netsis " + VERSION + " scan report  " + result["started"])
    for host in result["hosts"]:
        title = host["host"]
        if host.get("ip") and host["ip"] != host["host"]:
            title += " (" + host["ip"] + ")"
        lines.append("")
        lines.append("Host: " + title + "  " + ("up" if host["up"] else "down/no response") + (("  " + str(host["rtt_ms"]) + " ms") if host.get("rtt_ms") is not None else ""))
        if host.get("hostname"):
            lines.append("Hostname: " + host["hostname"])
        if host.get("mac"):
            lines.append("MAC: " + host["mac"] + ((" (" + host["vendor"] + ")") if host.get("vendor") else ""))
        if host.get("os"):
            lines.append("OS guess: " + host["os"]["guess"] + " (" + str(host["os"]["confidence"]) + "% heuristic)")
        ports = host.get("ports", [])
        shown = [p for p in ports if p["state"] not in ("closed",)]
        closed = len([p for p in ports if p["state"] == "closed"])
        if closed:
            lines.append("Not shown: " + str(closed) + " closed ports")
        if shown:
            lines.append("PORT      STATE         SERVICE       VERSION")
            for p in shown:
                lines.append(("%d/%s" % (p["port"], p["proto"])).ljust(10) + p["state"].ljust(14) + p["service"].ljust(14) + (p.get("version", "") or p.get("note", "")))
                if p.get("http", {}).get("title"):
                    lines.append("          title: " + p["http"]["title"])
        for f in host.get("scripts", []):
            lines.append("script " + f["script"] + " " + str(f.get("port", "")) + ": " + json.dumps({k: v for k, v in f.items() if k not in ("script", "port")}, ensure_ascii=False))
        for hop in host.get("traceroute", []):
            lines.append("hop " + str(hop.get("ttl", "")) + " " + str(hop.get("ip", hop.get("error", ""))) + " " + str(hop.get("rtt_ms", "")))
    s = result["summary"]
    lines.append("")
    lines.append("Done: %d hosts, %d up, %d open ports, %.2fs" % (s["hosts"], s["up"], s["open_ports"], s["seconds"]))
    return "\n".join(lines)

def format_grepable(result):
    lines = []
    for host in result["hosts"]:
        ports = ",".join("%d/%s/%s/%s" % (p["port"], p["state"], p["proto"], p["service"]) for p in host.get("ports", []))
        lines.append("Host: %s (%s)\tStatus: %s\tPorts: %s" % (host.get("ip") or host["host"], host.get("hostname", ""), "Up" if host["up"] else "Down", ports))
    return "\n".join(lines)

def format_xml(result):
    root = ET.Element("netsis", {"version": VERSION, "started": result["started"]})
    for host in result["hosts"]:
        h = ET.SubElement(root, "host", {"name": host["host"], "ip": host.get("ip", ""), "up": str(host["up"]).lower()})
        if host.get("os"):
            ET.SubElement(h, "os", {"guess": host["os"]["guess"], "confidence": str(host["os"]["confidence"])})
        ports_el = ET.SubElement(h, "ports")
        for p in host.get("ports", []):
            ET.SubElement(ports_el, "port", {"number": str(p["port"]), "proto": p["proto"], "state": p["state"], "service": p["service"], "version": p.get("version", "")})
    return ET.tostring(root, encoding="unicode", xml_declaration=True)

def format_html(result):
    rows = []
    for host in result["hosts"]:
        port_rows = "".join("<tr><td>%d/%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (p["port"], p["proto"], html.escape(p["state"]), html.escape(p["service"]), html.escape(p.get("version", ""))) for p in host.get("ports", []) if p["state"] != "closed")
        os_text = ""
        if host.get("os"):
            os_text = "<p>OS guess: %s (%d%% heuristic)</p>" % (html.escape(host["os"]["guess"]), host["os"]["confidence"])
        scripts = "".join("<li>%s %s: %s</li>" % (html.escape(f["script"]), f.get("port", ""), html.escape(json.dumps(f, ensure_ascii=False))) for f in host.get("scripts", []))
        rows.append("<section><h2>%s (%s) %s</h2>%s<table><tr><th>Port</th><th>State</th><th>Service</th><th>Version</th></tr>%s</table><ul>%s</ul></section>" % (html.escape(host["host"]), html.escape(host.get("ip", "")), "up" if host["up"] else "down", os_text, port_rows, scripts))
    return "<!doctype html><html><head><meta charset='utf-8'><title>netsis report</title><style>body{font-family:monospace;background:#0a0a0a;color:#d8ffd8}table{border-collapse:collapse}td,th{border:1px solid #2a5;padding:4px 10px}h1{color:#5f5}</style></head><body><h1>netsis report</h1><p>%s</p>%s</body></html>" % (html.escape(result["started"]), "".join(rows))

def diff_scans(old, new):
    def index(result):
        out = {}
        for host in result["hosts"]:
            key = host.get("ip") or host["host"]
            out[key] = {p["port"]: p for p in host.get("ports", []) if p["state"] == "open"}
        return out
    a, b = index(old), index(new)
    return {
        "new_hosts": sorted(set(b) - set(a)),
        "gone_hosts": sorted(set(a) - set(b)),
        "new_ports": {h: sorted(set(b[h]) - set(a.get(h, {}))) for h in b if set(b[h]) - set(a.get(h, {}))},
        "closed_ports": {h: sorted(set(a[h]) - set(b.get(h, {}))) for h in a if set(a[h]) - set(b.get(h, {}))},
    }

def save_history(result, cfg):
    try:
        db = sqlite3.connect(cfg["limits"]["history_db"])
        db.execute("create table if not exists scans (id integer primary key, started text, hosts int, up int, open_ports int, json text)")
        s = result["summary"]
        db.execute("insert into scans (started, hosts, up, open_ports, json) values (?, ?, ?, ?, ?)", (result["started"], s["hosts"], s["up"], s["open_ports"], json.dumps(result)))
        db.commit()
        db.close()
    except Exception:
        pass

def load_state(path):
    if path and Path(path).exists():
        try:
            return json.loads(Path(path).read_text())
        except Exception:
            return {}
    return {}

def save_state(path, state):
    if path:
        Path(path).write_text(json.dumps(state))

class RateLimiter:
    def __init__(self, rate):
        self.rate = max(1, rate)
        self.lock_time = 0.0
        import threading
        self.lock = threading.Lock()
    def wait(self):
        with self.lock:
            now_t = time.time()
            gap = 1.0 / self.rate
            if now_t < self.lock_time:
                time.sleep(self.lock_time - now_t)
                now_t = time.time()
            self.lock_time = now_t + gap

def scan_host(host, ports, cfg, timing, opts, limiter, state, state_path):
    info = discover(host, cfg, timing)
    info["ports"] = []
    info["scripts"] = []
    if not info["ip"]:
        return info
    if opts.get("ping_only"):
        return info
    ip = info["ip"]
    done_key = ip
    cached = state.get(done_key, {}) if opts.get("resume") else {}
    todo = [p for p in ports if str(p) not in cached]
    results = {int(k): v for k, v in cached.items()}
    def work(port):
        limiter.wait()
        if timing.get("delay"):
            time.sleep(timing["delay"])
        kind = opts["scan_type"]
        if kind == "udp":
            return udp_scan(ip, port, cfg, timing)
        if kind in ("SYN", "FIN", "NULL", "XMAS", "ACK"):
            entry = raw_scan(ip, port, cfg, timing, kind)
            if entry["state"] == "open" and opts.get("version"):
                banner = grab_banner(ip, port, cfg, timing["timeout"], host)
                entry["banner"] = banner[:500]
                entry["version"] = extract_version(banner, cfg)
            return entry
        return tcp_connect_scan(ip, port, cfg, timing, version=opts.get("version"), host_label=host)
    total = len(todo)
    finished = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, timing["workers"])) as pool:
        futures = {pool.submit(work, p): p for p in todo}
        for future in concurrent.futures.as_completed(futures):
            entry = future.result()
            results[entry["port"]] = entry
            finished += 1
            if opts.get("progress") and total:
                bar = int(30 * finished / total)
                sys.stderr.write("\r%s [%s%s] %d/%d" % (host, "#" * bar, "-" * (30 - bar), finished, total))
                sys.stderr.flush()
    if opts.get("progress") and total:
        sys.stderr.write("\n")
    info["ports"] = [results[p] for p in sorted(results)]
    if any(p["state"] in ("open", "open|filtered", "unfiltered") for p in info["ports"]):
        info["up"] = True
    if opts.get("os") or opts.get("aggressive"):
        info["os"] = os_guess(info, info["ports"])
    if opts.get("scripts") or opts.get("aggressive"):
        info["scripts"] = script_checks(host, ip, info["ports"], cfg, timing)
    if opts.get("traceroute") or opts.get("aggressive"):
        info["traceroute"] = traceroute(ip)
    if state_path:
        state[done_key] = {str(p["port"]): p for p in info["ports"]}
        save_state(state_path, state)
    return info

def run_scan(targets, ports, cfg, timing, opts):
    started = time.time()
    result = {"tool": "netsis", "version": VERSION, "started": now(), "targets": targets, "ports": ports, "hosts": []}
    limiter = RateLimiter(timing["rate"])
    state_path = cfg["limits"]["state_file"] if opts.get("resume") else None
    state = load_state(state_path) if state_path else {}
    for host in targets:
        result["hosts"].append(scan_host(host, ports, cfg, timing, opts, limiter, state, state_path))
    result["summary"] = {"hosts": len(result["hosts"]), "up": len([h for h in result["hosts"] if h["up"]]), "open_ports": sum(len([p for p in h["ports"] if p["state"] == "open"]) for h in result["hosts"]), "seconds": round(time.time() - started, 2)}
    if opts.get("history", True):
        save_history(result, cfg)
    return result

def doctor(cfg):
    hostname = socket.gethostname()
    try:
        local = socket.gethostbyname(hostname)
    except Exception:
        local = "unknown"
    lines = ["netsis " + VERSION, "hostname: " + hostname, "local ip: " + local, "root: " + str(is_root()), "raw tcp socket: " + str(raw_ok()), "connect scan: always available, no root", "SYN/FIN/NULL/Xmas/ACK + traceroute: need root/raw", "arp entries: " + str(len(arp_table())), "config top ports: " + str(len(cfg["top_ports"]))]
    return "\n".join(lines)

def first_run_notice():
    marker = Path.home() / ".netsis-accepted"
    if not marker.exists():
        print("netsis: scan only networks you own or are authorized to test. Rate limits are on by default.", file=sys.stderr)
        try:
            marker.write_text(now())
        except Exception:
            pass

def build_parser():
    p = argparse.ArgumentParser(prog="netsis", description="netsis network scanner")
    p.add_argument("targets", nargs="*")
    p.add_argument("-sS", action="store_true", dest="syn")
    p.add_argument("-sT", action="store_true", dest="connect")
    p.add_argument("-sU", action="store_true", dest="udp")
    p.add_argument("-sF", action="store_true", dest="fin")
    p.add_argument("-sN", action="store_true", dest="null")
    p.add_argument("-sX", action="store_true", dest="xmas")
    p.add_argument("-sA", action="store_true", dest="ack")
    p.add_argument("-sn", action="store_true", dest="ping_only")
    p.add_argument("-sV", action="store_true", dest="version")
    p.add_argument("-O", action="store_true", dest="os")
    p.add_argument("-A", action="store_true", dest="aggressive")
    p.add_argument("-sC", action="store_true", dest="scripts")
    p.add_argument("--traceroute", action="store_true")
    p.add_argument("-p", dest="ports")
    p.add_argument("-F", action="store_true", dest="fast")
    p.add_argument("--top-ports", type=int, dest="top_ports")
    p.add_argument("-T", dest="timing", default="T3")
    p.add_argument("--exclude", action="append", default=[])
    p.add_argument("-iL", dest="target_file")
    p.add_argument("-oN", dest="out_normal")
    p.add_argument("-oJ", dest="out_json")
    p.add_argument("-oX", dest="out_xml")
    p.add_argument("-oH", dest="out_html")
    p.add_argument("-oG", dest="out_grep")
    p.add_argument("--config")
    p.add_argument("--safe", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--no-progress", action="store_true")
    p.add_argument("--watch", type=int, default=0)
    p.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"))
    p.add_argument("--doctor", action="store_true")
    p.add_argument("--menu", action="store_true")
    p.add_argument("--no-history", action="store_true")
    return p

def menu(cfg):
    print("netsis " + VERSION)
    print("1 quick scan top ports")
    print("2 full tcp scan one host")
    print("3 service + os + scripts")
    print("4 host discovery subnet")
    print("5 doctor")
    choice = input("choice: ").strip()
    if choice == "5":
        print(doctor(cfg))
        return
    target = input("target: ").strip()
    timing = dict(cfg["timing"]["T3"])
    opts = {"scan_type": "connect", "version": choice == "3", "os": choice == "3", "scripts": choice == "3", "aggressive": choice == "3", "ping_only": choice == "4", "progress": True, "history": True}
    ports = parse_ports("-" if choice == "2" else None, cfg)
    targets = parse_targets([target], cfg)
    print(format_normal(run_scan(targets, ports, cfg, timing, opts)))

def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    first_run_notice()
    if args.doctor:
        print(doctor(cfg))
        return 0
    if args.diff:
        old = json.loads(Path(args.diff[0]).read_text())
        new = json.loads(Path(args.diff[1]).read_text())
        print(json.dumps(diff_scans(old, new), indent=1))
        return 0
    if args.menu or not args.targets and not args.target_file:
        menu(cfg)
        return 0
    timing_name = args.timing if args.timing.startswith("T") else "T" + args.timing
    timing = dict(cfg["timing"].get(timing_name, cfg["timing"]["T3"]))
    if args.safe:
        timing.update(cfg["safe"])
    scan_type = "connect"
    for flag, name in [(args.syn, "SYN"), (args.udp, "udp"), (args.fin, "FIN"), (args.null, "NULL"), (args.xmas, "XMAS"), (args.ack, "ACK")]:
        if flag:
            scan_type = name
    if scan_type in ("SYN", "FIN", "NULL", "XMAS", "ACK") and not raw_ok():
        print("netsis: " + scan_type + " scan needs root/raw sockets. Falling back message only; rerun with sudo or use -sT.", file=sys.stderr)
    opts = {"scan_type": scan_type, "version": args.version or args.aggressive, "os": args.os, "scripts": args.scripts, "aggressive": args.aggressive, "traceroute": args.traceroute, "ping_only": args.ping_only, "progress": not args.no_progress, "resume": args.resume, "history": not args.no_history}
    targets = parse_targets(args.targets, cfg, exclude=args.exclude, target_file=args.target_file)
    ports = parse_ports(args.ports, cfg, top=args.top_ports, fast=args.fast)
    previous = None
    while True:
        result = run_scan(targets, ports, cfg, timing, opts)
        text = format_normal(result)
        print(text)
        if args.out_normal:
            Path(args.out_normal).write_text(text + "\n")
        if args.out_json:
            Path(args.out_json).write_text(json.dumps(result, indent=1))
        if args.out_xml:
            Path(args.out_xml).write_text(format_xml(result))
        if args.out_html:
            Path(args.out_html).write_text(format_html(result))
        if args.out_grep:
            Path(args.out_grep).write_text(format_grepable(result) + "\n")
        if previous:
            change = diff_scans(previous, result)
            if change["new_hosts"] or change["gone_hosts"] or change["new_ports"] or change["closed_ports"]:
                print("CHANGE: " + json.dumps(change))
        previous = result
        if not args.watch:
            break
        time.sleep(args.watch)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
