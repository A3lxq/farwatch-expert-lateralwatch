# Farwatch -- Lateral Watch (Expert tier)

![banner](banner.jpeg)

**Difficulty: Expert tier.** Sixth box of **Farwatch**. Still no live
exploitation -- you're reading a connection-record log (Zeek
`conn.log`-style: orig/dest/port, no payloads, no full pcap).

This box: dense, ordinary east-west traffic between internal hosts on
common ports, plus one real intrusion -- a single external IP reaches
a public-facing host on 443, which pivots to a second host over SMB
(445), which pivots to a third over RDP (3389). The background
traffic never uses 445/3389, so those ports are the chain's one clean
signature. 10 questions walk you through reconstructing the full
three-hop path.

> See [`STORY.md`](STORY.md) for the case file.

## Running it

Built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
backend) -- pulled in as a git submodule under
`boxes-src/farwatch-expert-lateralwatch/`.

```bash
docker build -t ctf-boxes/farwatch-expert-lateralwatch:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/farwatch-expert-lateralwatch:latest
```
Then visit `http://localhost:5000/`.

Also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flags

10 scoring flags, no decoys. `HLC{HMAC-SHA256(secret,
"farwatch-expert-lateralwatch:<n>")[:10]}`. Live orchestrator injects
a fresh per-team `CTF_SECRET`; the VM/OVA uses one fixed secret in
`organizer/release-secret.txt` (gitignored) -- check with
`organizer/verify.py`.
