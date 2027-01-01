# Live Walkthrough (verified 2027-01-01)

This is a real, as-performed walkthrough of every flag in this box,
written after actually building the Docker image via `docker build -f
docker/Dockerfile .`, running it with a test `CTF_SECRET`, and
answering each of the 10 analyst questions against the live container
using real connection-log analysis. No flag below was read off disk
as a shortcut -- each was obtained by submitting a derived answer to
`/answer/<n>` and reading the `flag` field of the JSON response.

## Before you start

Build and run the box, then download the log:

```bash
docker build -t ctf-boxes/farwatch-expert-lateralwatch:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 ctf-boxes/farwatch-expert-lateralwatch:latest
curl -s http://localhost:5000/conn.log -o conn.log
```

## Flag 1 -- total connection records

```
$ wc -l conn.log
83 conn.log
```
```
$ curl -s -X POST http://localhost:5000/answer/1 --data-urlencode "answer=83"
{"correct":true,"flag":"HLC{b8232e5970}"}
```

## Flags 2-4 -- the one external connection

Every internal host in this log is `10.4.0.x`; filter for the one
line whose origin ISN'T:

```
$ grep -vE "orig=10\.4\.0\." conn.log
2026-11-11T01:23:20Z orig=198.51.100.212 dest=10.4.0.11 dport=443
```

One line, one external source, one internal host touched.

```
$ curl -s -X POST http://localhost:5000/answer/2 --data-urlencode "answer=10.4.0.11"
{"correct":true,"flag":"HLC{ddfba5a888}"}
$ curl -s -X POST http://localhost:5000/answer/3 --data-urlencode "answer=198.51.100.212"
{"correct":true,"flag":"HLC{343718bd79}"}
$ curl -s -X POST http://localhost:5000/answer/4 --data-urlencode "answer=443"
{"correct":true,"flag":"HLC{e10f9f8fa0}"}
```

## Flags 5-6 -- the first pivot

From `10.4.0.11`, look for an outbound connection on 445 or 3389 --
ports the background office traffic in this log never uses:

```
$ grep "orig=10.4.0.11" conn.log | grep -E "dport=445|dport=3389"
2026-11-11T01:24:00Z orig=10.4.0.11 dest=10.4.0.27 dport=445
```

```
$ curl -s -X POST http://localhost:5000/answer/5 --data-urlencode "answer=10.4.0.27"
{"correct":true,"flag":"HLC{6e71076561}"}
$ curl -s -X POST http://localhost:5000/answer/6 --data-urlencode "answer=445"
{"correct":true,"flag":"HLC{258af23974}"}
```

## Flags 7-8 -- the second pivot

Repeat from `10.4.0.27`:

```
$ grep "orig=10.4.0.27" conn.log | grep -E "dport=445|dport=3389"
2026-11-11T01:25:20Z orig=10.4.0.27 dest=10.4.0.33 dport=3389
```

Confirmed as the only two 445/3389 lines in the entire 83-line log
(`grep -E "dport=445|dport=3389" conn.log` returns exactly these two)
-- the chain terminates here, there's no third pivot to chase.

```
$ curl -s -X POST http://localhost:5000/answer/7 --data-urlencode "answer=10.4.0.33"
{"correct":true,"flag":"HLC{e9473a90d7}"}
$ curl -s -X POST http://localhost:5000/answer/8 --data-urlencode "answer=3389"
{"correct":true,"flag":"HLC{7e3da00a1c}"}
```

## Flag 9 -- chain length

Three internal hosts: `10.4.0.11`, `10.4.0.27`, `10.4.0.33`.

```
$ curl -s -X POST http://localhost:5000/answer/9 --data-urlencode "answer=3"
{"correct":true,"flag":"HLC{648c2205b3}"}
```

## Flag 10 -- the full chain

```
$ curl -s -X POST http://localhost:5000/answer/10 --data-urlencode "answer=198.51.100.212->10.4.0.11->10.4.0.27->10.4.0.33"
{"correct":true,"flag":"HLC{6c377ea1d3}"}
```

All 10 flags obtained. The chain is findable purely from metadata
(who talked to whom, on what port) by anchoring on two things the
background traffic never does: an external source touching the
network at all, and port 445/3389 between two internal hosts.
