# netsis

Terminal network scanner. Covers the nmap core people actually use, with cleaner
output, HTML/JSON reports, scan diffing, watch mode and history built in.
Python standard library only. No install, no root for the default scan.

Scan only networks you own or are authorized to test. Rate limits are on by
default, `--safe` slows it down further.

## Run

```
python3 netsis.py 192.168.1.1
python3 netsis.py -sV -O -sC 192.168.1.0/24
python3 netsis.py -A example.com
python3 netsis.py -F -T4 10.0.0.5-20 --exclude 10.0.0.7
python3 netsis.py -p 22,80,443,8000-8100 --top-ports 1000 host
python3 netsis.py -p- host
python3 netsis.py -sn 192.168.1.0/24
python3 netsis.py -iL targets.txt -oJ scan.json -oH scan.html -oX scan.xml -oG scan.grep
python3 netsis.py --diff old.json new.json
python3 netsis.py --watch 300 -sV 192.168.1.1
python3 netsis.py --doctor
python3 netsis.py --menu
sudo python3 netsis.py -sS -p 1-1000 host
sudo python3 netsis.py -sU --top-ports 50 host
```

Targets: single IP/hostname, CIDR, last-octet range, comma list, `-iL` file,
`--exclude`. IPv6 works for connect scans and discovery basics.

## What it does

- Discovery: ICMP ping when permitted, TCP ping fallback, Linux ARP table,
  reverse DNS, MAC vendor from the config OUI table.
- Port scans: TCP connect (default, no root), SYN/FIN/NULL/Xmas/ACK via raw
  sockets with root, UDP best-effort. Port specs: lists, ranges, service
  names, `-F`, `--top-ports N`, `-p-` for all 65535.
- Timing `-T0` to `-T5` from config: workers, timeout, retries, rate limit.
  Progress bar, `--resume` from a state file, `--safe` mode.
- Service/version: banner grab plus per-port probes (HTTP, SMTP, POP3, IMAP,
  Redis), version regexes from config, TLS certificate grab on SSL ports,
  HTTP title/server/redirect.
- OS guess: TTL, banner clues, open-port clues, with a confidence score.
  It is a heuristic guess, labeled as one, not nmap-style fingerprinting.
- Safe script checks (`-sC`): HTTP security-header grade, SSL version/expiry,
  SSH version, FTP anonymous login, SMB exposure hint, DNS recursion.
  No default-credential checks, no open-relay test, nothing exploitative.
- Traceroute with root. Output: terminal table, JSON, XML, HTML, grepable.
  `--diff` between two JSON scans, SQLite history, `--watch` rescans and
  prints changes.

## netsis vs nmap, honestly

| | nmap | netsis |
|---|---|---|
| Raw SYN/FIN/Xmas/ACK | mature, fast, C | implemented, needs root, slower |
| OS fingerprint | real TCP/IP stack fingerprint DB | heuristic guess with confidence |
| UDP scan | solid | basic, open\|filtered is often ambiguous |
| Service probes | huge probe DB | common services, config-driven |
| NSE scripts | thousands | 6 safe checks |
| Speed at huge scale | wins, it is C | Python threads, fine for LAN/small ranges |
| Reports | XML + stylesheets | HTML/JSON/XML/grepable built in |
| Diff/watch/history | external tools | built in |
| Install | package + root for raw | one Python file, stdlib only |

Where netsis is better: zero install, readable output, reports and diffing
without extra tooling, config you can actually edit, menu mode.
Where nmap is better: raw-scan maturity, OS fingerprinting, probe/script
depth, raw speed. Anyone telling you a Python script beats nmap everywhere
is lying to you.

## Config

Copy `config.example.json` to `config.json` and edit: timing templates, top
ports, service names, probes, version regexes, OUI vendors, script toggles,
limits. Nothing important is hardcoded in the logic.

## Limits

- SYN/FIN/NULL/Xmas/ACK, ICMP ping and traceroute need root/raw sockets;
  without them you get a clear message and connect scan still works.
- UDP has no handshake: no reply means open|filtered, same ambiguity as nmap.
- OS detection is a guess. Trust the confidence score accordingly.
- Top-ports list is an approximation from config, not nmap's frequency data.
- Banner grabbing can miss services that wait for the client to speak first
  and have no probe configured.
- History and state files are local; protect them like any scan data.

## Tests

```
python3 tests/test_netsis.py
```

26 tests, no external network: target/port parsing, version extraction, OS
guess, output formats, diff, state resume, localhost scan with banner and
script checks against a local HTTP server.

MIT license.
