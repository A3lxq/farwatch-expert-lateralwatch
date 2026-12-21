"""
Deterministic scenario generator for farwatch-expert-lateralwatch.

A synthetic Zeek-conn-log-style connection record set: dense ordinary
internal east-west traffic on common ports, plus one real intrusion
chain -- an external IP reaches a public-facing internal host on 443,
which then pivots to a second internal host over 445 (SMB), which
pivots to a third ("crown jewel") host over 3389 (RDP). Background
traffic deliberately never uses 445/3389, so those ports are a clean
signature for the real chain. Fixed seed -> identical content and
ground truth every boot; only flag VALUES differ per team.
"""
import random

random.seed(20261223)

INTERNAL_HOSTS = [f"10.4.0.{i}" for i in range(10, 40)]
EXTERNAL_IP = "198.51.100.212"
FOOTHOLD = "10.4.0.11"   # public-facing host, reached from outside on 443
PIVOT2 = "10.4.0.27"     # reached from FOOTHOLD over 445 (SMB)
FINAL = "10.4.0.33"      # reached from PIVOT2 over 3389 (RDP) -- crown jewel
BACKGROUND_PORTS = [80, 443, 53, 25, 8080, 3306]


def _ts(off):
    h = off // 3600
    m = (off % 3600) // 60
    s = off % 60
    return f"2026-11-11T{h:02d}:{m:02d}:{s:02d}Z"


def build_log():
    rows = []  # (t, orig, dest, dport)
    t = 0
    for _ in range(80):
        t += random.randint(3, 20)
        a, b = random.sample(INTERNAL_HOSTS, 2)
        rows.append((t, a, b, random.choice(BACKGROUND_PORTS)))

    # the real chain, strictly increasing in time, using 443 -> 445 -> 3389
    chain_start = 5000
    rows.append((chain_start, EXTERNAL_IP, FOOTHOLD, 443))
    rows.append((chain_start + 40, FOOTHOLD, PIVOT2, 445))
    rows.append((chain_start + 120, PIVOT2, FINAL, 3389))

    rows.sort(key=lambda r: r[0])
    lines = [f"{_ts(t)} orig={a} dest={b} dport={p}" for (t, a, b, p) in rows]
    log_text = "\n".join(lines) + "\n"

    total = len(lines)

    # Q2/Q3/Q4: first connection in the whole log FROM a non-10.4.0.* source
    def is_internal(ip):
        return ip.startswith("10.4.0.")

    ext_rows = [r for r in rows if not is_internal(r[1])]
    assert len(ext_rows) == 1, "exactly one external-sourced connection must exist for Q2-4 to be unambiguous"
    _, ext_ip, foothold, entry_port = ext_rows[0]

    # Q5/Q6: first-ever connection FROM foothold using 445 or 3389
    pivot_ports = {445, 3389}
    foothold_pivots = [r for r in rows if r[1] == foothold and r[3] in pivot_ports]
    assert len(foothold_pivots) == 1
    _, _, pivot2, pivot_port = foothold_pivots[0]

    # Q7/Q8: next hop from pivot2 using 445/3389
    pivot2_pivots = [r for r in rows if r[1] == pivot2 and r[3] in pivot_ports]
    assert len(pivot2_pivots) == 1
    _, _, final_host, final_port = pivot2_pivots[0]

    chain_hosts = {foothold, pivot2, final_host}
    assert len(chain_hosts) == 3

    answers = {
        1: str(total),
        2: foothold,
        3: ext_ip,
        4: str(entry_port),
        5: pivot2,
        6: str(pivot_port),
        7: final_host,
        8: str(final_port),
        9: str(len(chain_hosts)),
        10: f"{ext_ip}->{foothold}->{pivot2}->{final_host}",
    }
    return log_text, answers


LOG_TEXT, ANSWERS = build_log()

QUESTIONS = {
    1: "How many total connection records are in conn.log?",
    2: "Which internal host (10.4.0.x) received the only connection originating from a non-internal (external) IP?",
    3: "What is that external source IP?",
    4: "What destination port did the external IP connect to?",
    5: "From that internal host, there is exactly one outbound connection to another internal host using port 445 or 3389 "
       "(typical lateral-movement ports, never used by the background traffic in this log). What is the destination host of that connection?",
    6: "What port was used for that pivot?",
    7: "From that second host, there is exactly one further connection to a third internal host, again on port 445 or 3389. "
       "What is that third host's IP?",
    8: "What port was used for that final hop?",
    9: "How many distinct internal hosts make up the full lateral-movement chain (not counting the external IP)?",
    10: "Submit the full chain as '<external_ip>-><host1>-><host2>-><host3>'.",
}
