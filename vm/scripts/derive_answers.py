#!/usr/bin/env python3
"""Reads conn.log on stdin, derives the 10 answers the same way a real
analyst would, prints them as a JSON object keyed by question number."""
import json
import sys

log = sys.stdin.read()
lines = [l for l in log.strip().split("\n") if l]
rows = []
for l in lines:
    parts = dict(p.split("=") for p in l.split()[1:])
    rows.append((parts["orig"], parts["dest"], int(parts["dport"])))


def is_internal(ip):
    return ip.startswith("10.4.0.")


ext_rows = [r for r in rows if not is_internal(r[0])]
ext_ip, foothold, entry_port = ext_rows[0]

pivot_ports = {445, 3389}
fh_pivots = [r for r in rows if r[0] == foothold and r[2] in pivot_ports]
_, pivot2, pivot_port = fh_pivots[0]
p2_pivots = [r for r in rows if r[0] == pivot2 and r[2] in pivot_ports]
_, final_host, final_port = p2_pivots[0]

chain_hosts = {foothold, pivot2, final_host}

answers = {
    1: len(lines), 2: foothold, 3: ext_ip, 4: entry_port,
    5: pivot2, 6: pivot_port, 7: final_host, 8: final_port,
    9: len(chain_hosts), 10: f"{ext_ip}->{foothold}->{pivot2}->{final_host}",
}
print(json.dumps({str(k): str(v) for k, v in answers.items()}))
