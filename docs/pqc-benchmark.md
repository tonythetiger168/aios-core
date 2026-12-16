# Post-quantum crypto: what it costs

`scripts/bench-pqc.py` measures `aios_pqc` (hybrid ML-DSA-65 + Ed25519 signatures, ML-KEM-768 + X25519
envelopes) against the classical fallback (Ed25519 / X25519) and against no sealing at all, on one
machine, with no network and no paid service:

```
python scripts/bench-pqc.py                  # about a minute
python scripts/bench-pqc.py --quick          # smoke test (CI runs it through tests/test_bench_pqc.py)
python scripts/bench-pqc.py --json out.json  # raw numbers
```

**Short answer:** hybrid sealing adds about **0.75-1 ms per node or A2A request** on loopback, of which
only about 0.3-0.4 ms is the post-quantum part (the rest is the classical envelope it is paired with).
A model call takes 1-30 s, so the cost is below 0.1% of an agent step. What grows noticeably is
**size**: every sealed request carries about 1.6 KB of key material, and a hybrid signature is 3.4 KB
instead of 64 bytes.

Measured on a 4-vCPU cloud container (Linux x86_64). Main run: Python 3.13, `cryptography` 50.0.1;
comparison run: Python 3.11, `cryptography` 51.0.1. Medians, p95 in brackets.

## 1. Operations

| operation | classical | hybrid | hybrid / classical |
|---|---|---|---|
| keygen (identity) | 63 us (108) | 334 us (367) | 5.3x |
| sign | 42 us (60) | 872 us (2.43 ms) | 20.9x |
| verify | 118 us (140) | 336 us (427) | 2.9x |
| seal (to a public key) | 103 us (146) | 190 us (243) | 1.8x |
| open (sealed) | 65 us (94) | 188 us (234) | 2.9x |
| seal_reply + open_reply (symmetric only) | 9 us | 10 us | 1.0x |

Bare library calls underneath (`cryptography` 50 vs 51):

| call | 50.0.1 | 51.0.1 |
|---|---|---|
| ML-DSA-65 keygen | 173 us | 80 us |
| ML-DSA-65 sign | 691 us | 174 us |
| ML-DSA-65 verify | 163 us | 45 us |
| ML-KEM-768 keygen | 86 us | 92 us |
| ML-KEM-768 encapsulate | 20 us | 21 us |
| ML-KEM-768 decapsulate | 31 us | 32 us |
| Ed25519 sign / verify | 32 / 103 us | 32 / 104 us |
| X25519 exchange | 33 us | 33 us |

- **ML-KEM is cheap**: encapsulate + decapsulate is about 50 us, less than one Ed25519 verify. The
  hybrid envelope costs about twice the classical one.
- **ML-DSA signing is the slow part**, and it varies (rejection sampling: p95 is 3x the median).
  `cryptography` 51 signs about 4x and verifies about 3.6x faster than 50, which brings hybrid `sign`
  from 872 us down to 255 us and `verify` from 336 us to 218 us.
- Signing happens rarely in AIOS (an audit anchor, publishing a skill), so even 1 ms is not felt.

## 2. Sizes

| item | classical | hybrid |
|---|---|---|
| public identity, raw / JSON | 64 B / 184 B | 3,200 B / 4,424 B |
| signature, raw / JSON | 64 B / 163 B | 3,373 B / 4,602 B |
| private identity file | 169 B | 359 B (seeds only) |
| sealed request, empty plaintext | 171 B | 1,641 B |
| sealed request, 1 KB plaintext | 1,535 B | 3,005 B |
| sealed request, 64 KB plaintext | 87,551 B | 89,021 B |
| sealed reply, 1 KB plaintext | 1,450 B | 1,450 B |

One node request on the wire (body plus the `Authorization` header when not sealed):

| request | off | classical | hybrid |
|---|---|---|---|
| `POST /node/lease` | 92 B | 299 B (3.3x) | 1,769 B (19x) |
| `POST /node/result`, 1 KB answer | 1,186 B | 1,759 B (1.5x) | 3,229 B (2.7x) |

- The fixed hybrid cost per request is the 1,088-byte ML-KEM ciphertext plus base64, about 1.5 KB.
  Replies add no key material (they reuse the request's key), so they are the same in both modes.
- A node polls and heartbeats a few times a minute: at ~2 KB a request that is well under 1 KB/s per
  node, even with hundreds of nodes.
- Large bodies grow by a third in **both** modes because the ciphertext is base64 inside JSON. That,
  not post-quantum crypto, is the biggest size cost for big checkpoints and answers.

## 3. End to end (real HTTP on loopback)

The real `HubServer` / `HeadClient` and A2A `Server` / `Client`, with sealing off, classical and hybrid.

| path | off | classical | hybrid | classical adds | hybrid adds |
|---|---|---|---|---|---|
| node: empty lease (1 RPC) | 1.06 ms | 1.50 ms | 1.82 ms | +0.44 ms | +0.76 ms |
| node: task cycle, 1 KB answer (2 RPCs) | 2.15 ms | 3.10 ms | 3.83 ms | +0.95 ms | +1.68 ms |
| node: task cycle, 64 KB answer (2 RPCs) | 2.32 ms | 4.41 ms | 4.95 ms | +2.09 ms | +2.63 ms |
| A2A `message/send`, 64 B question | 1.56 ms | 1.96 ms | 2.30 ms | +0.40 ms | +0.74 ms |
| A2A `message/send`, 16 KB question | 1.54 ms | 2.37 ms | 2.58 ms | +0.83 ms | +1.04 ms |

First contact (a node fetching `GET /node/pq` and checking the key) is about 1.6 ms, once per process.

With `cryptography` 51 on Python 3.11 the same table shows +0.97 ms (lease) and +0.97 ms (A2A, 64 B)
for hybrid: loopback HTTP jitter is larger than the difference between the two library versions.

**What this means**: one head core can open and answer about 5,000 hybrid-sealed requests a second, so
crypto is not what limits a swarm (see [stress-test.md](stress-test.md): the model is). There is no
performance reason to turn sealing off.

## Possible improvements (not done here)

- `Identity.sign()` rebuilds the public identity and its fingerprint on every call (~55 us hybrid) and
  `seal()` re-validates the recipient's public key every call; caching both would save ~50-100 us per
  operation.
- Recommend `cryptography>=51` in the `pqc` extra for the 3-4x faster ML-DSA.
- Base64 adds 33% to big sealed bodies; a binary body (or compressing before sealing) would remove it.
