#!/usr/bin/env python3
"""What does post-quantum crypto cost AIOS? Hybrid (ML-DSA-65+Ed25519 / ML-KEM-768+X25519) vs classical
(Ed25519 / X25519) vs none, measured on this machine with no network and no paid service.

Three parts, each a Markdown table on stdout (and one JSON object with everything with --json FILE):

  1. primitives  keygen, sign, verify, seal, open, seal_reply/open_reply through aios_pqc, plus the bare
                 library calls underneath (so the cost of AIOS's own wrapping is visible);
  2. sizes       public identity, signature and envelope bytes (raw and as they go on the wire, JSON+base64);
  3. end to end  real loopback HTTP: a node asking the head for work (`/node/lease`), a whole task round
                 trip (submit -> lease -> result) with small and large answers, and one A2A `message/send`
                 between two AIOS agents, each with sealing off / classical / hybrid.

  python scripts/bench-pqc.py                    # the full run (about a minute)
  python scripts/bench-pqc.py --quick            # a few iterations of everything (CI smoke test)
  python scripts/bench-pqc.py --json out.json    # also write the raw numbers

Needs `cryptography` (>= 48 for the hybrid rows; older versions print only the classical ones).
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import aios_pqc as pq  # noqa: E402

TOKEN = "b" * 32


def timeit(fn, n: int, warmup: int = 3) -> dict:
    """Run fn n times. -> median / p95 / mean in microseconds and ops per second."""
    for _ in range(min(warmup, n)):
        fn()
    xs = []
    for _ in range(n):
        t = time.perf_counter_ns()
        fn()
        xs.append((time.perf_counter_ns() - t) / 1000)
    xs.sort()
    med = statistics.median(xs)
    return {"n": n, "median_us": round(med, 1), "p95_us": round(xs[min(n - 1, int(0.95 * (n - 1) + 0.5))], 1),
            "mean_us": round(statistics.fmean(xs), 1), "ops_s": round(1e6 / med, 1) if med else None}


def fmt_us(us: float) -> str:
    return f"{us / 1000:.2f} ms" if us >= 1000 else f"{us:.1f} us"


def table(head, rows) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


# ---- 1. primitives ----

def bench_primitives(modes, n: int) -> list[dict]:
    ed25519, x25519, mldsa, mlkem = pq.mods()
    msg = os.urandom(256)  # about an audit anchor / skill manifest digest line
    rows = []
    for mode in modes:
        classical = mode == "classical"
        ident = pq.Identity.generate(classical=classical)
        pub = ident.public()
        sig = ident.sign(msg)
        env, key = pq.seal(pub, msg)
        ops = {
            "keygen (identity)": lambda: pq.Identity.generate(classical=classical),
            "sign": lambda: ident.sign(msg),
            "verify": lambda: pq.verify(pub, msg, sig),
            "seal (to a public key)": lambda: pq.seal(pub, msg),
            "open (sealed)": lambda: pq.open_sealed(ident, env),
            "seal_reply + open_reply": lambda: pq.open_reply(key, pq.seal_reply(key, msg)),
            "public() + fingerprint": ident.public,
        }
        for name, fn in ops.items():
            r = timeit(fn, n if name != "keygen (identity)" else max(3, n // 4))
            rows.append({"part": "aios_pqc", "mode": mode, "op": name, **r})
    # the bare library calls, to see what aios_pqc adds on top
    ek = ed25519.Ed25519PrivateKey.generate()
    es = ek.sign(msg)
    xk, xp = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate().public_key()
    raw = {"Ed25519 keygen": ed25519.Ed25519PrivateKey.generate,
           "Ed25519 sign": lambda: ek.sign(msg),
           "Ed25519 verify": lambda: ek.public_key().verify(es, msg),
           "X25519 exchange": lambda: xk.exchange(xp)}
    if mldsa is not None:
        dk = mldsa.MLDSA65PrivateKey.generate()
        ds = dk.sign(msg)
        dp = dk.public_key()
        kk = mlkem.MLKEM768PrivateKey.generate()
        kp = kk.public_key()
        _, ct = kp.encapsulate()
        raw.update({"ML-DSA-65 keygen": mldsa.MLDSA65PrivateKey.generate,
                    "ML-DSA-65 sign": lambda: dk.sign(msg),
                    "ML-DSA-65 verify": lambda: dp.verify(ds, msg),
                    "ML-KEM-768 keygen": mlkem.MLKEM768PrivateKey.generate,
                    "ML-KEM-768 encapsulate": kp.encapsulate,
                    "ML-KEM-768 decapsulate": lambda: kk.decapsulate(ct)})
    for name, fn in raw.items():
        rows.append({"part": "library", "mode": "hybrid" if name.startswith("ML-") else "classical",
                     "op": name, **timeit(fn, n)})
    return rows


# ---- 2. sizes ----

def jlen(obj) -> int:
    return len(json.dumps(obj).encode())


def sizes(modes) -> list[dict]:
    rows = []
    for mode in modes:
        ident = pq.Identity.generate(classical=mode == "classical")
        pub = ident.public()
        sig = ident.sign(b"x")
        raw_pub = sum(len(pq._unb64(pub[k], k)) for k in ("ed25519", "x25519", "ml-dsa-65", "ml-kem-768") if k in pub)
        raw_sig = sum(len(pq._unb64(sig[k], k)) for k in ("ed25519", "ml-dsa-65") if k in sig)
        rows.append({"mode": mode, "item": "public identity", "raw_bytes": raw_pub, "json_bytes": jlen(pub)})
        rows.append({"mode": mode, "item": "signature", "raw_bytes": raw_sig, "json_bytes": jlen(sig)})
        rows.append({"mode": mode, "item": "private identity file", "raw_bytes": None,
                     "json_bytes": len((json.dumps(ident.private_dict(), indent=1) + "\n").encode())})
        for size in (0, 1024, 65536):
            env, key = pq.seal(pub, b"a" * size)
            rows.append({"mode": mode, "item": f"sealed request, {size} B plaintext",
                         "raw_bytes": None, "json_bytes": jlen(env), "overhead_bytes": jlen(env) - size})
        rep = pq.seal_reply(key, b"a" * 1024)
        rows.append({"mode": mode, "item": "sealed reply, 1024 B plaintext", "raw_bytes": None,
                     "json_bytes": jlen(rep), "overhead_bytes": jlen(rep) - 1024})
    return rows


def node_wire(modes) -> list[dict]:
    """Bytes of one node request as they go on the wire (Authorization header counted when plain)."""
    lease = {"node": "n1", "max": 4, "wait": 25}
    result = {"node": "n1", "id": "0123456789abcdef", "status": "ok", "answer": "a" * 1024,
              "tokens_in": 100, "tokens_out": 50}
    rows = []
    for name, body in (("POST /node/lease", lease), ("POST /node/result (1 KB answer)", result)):
        plain = jlen(body) + len(f"Authorization: Bearer {TOKEN}\r\n")
        rows.append({"request": name, "mode": "off", "bytes": plain, "vs_off": "1.00x"})
        for mode in modes:
            pub = pq.Identity.generate(classical=mode == "classical").public()
            env, _ = pq.seal(pub, json.dumps({"auth": f"Bearer {TOKEN}", "body": body}).encode(), b"/node/x")
            rows.append({"request": name, "mode": mode, "bytes": jlen(env), "vs_off": f"{jlen(env) / plain:.2f}x"})
    return rows


# ---- 3. end to end over loopback HTTP ----

def bench_node(modes, n: int) -> list[dict]:
    import aios_node
    rows = []
    for mode in ["off"] + modes:
        ident = None if mode == "off" else pq.Identity.generate(classical=mode == "classical")
        hub = aios_node.Hub()
        srv = aios_node.HubServer(hub, TOKEN, pq=ident).start()
        try:
            c = aios_node.HeadClient(srv.url, TOKEN, pq="off" if mode == "off" else "require")
            t0 = time.perf_counter()
            c.check_pq()  # first contact: GET /node/pq (once per node process)
            first_ms = (time.perf_counter() - t0) * 1000
            r = timeit(lambda: c.lease("n1", 1, 0), n)
            rows.append({"path": "node: empty lease (one RPC)", "mode": mode, **r,
                         "first_contact_ms": round(first_ms, 2)})
            for size in (1024, 65536):
                answer = "a" * size

                def cycle():
                    hub.submit("agent__worker", "t" * 512, "s", lambda *a: None)
                    tasks, _ = c.lease("n1", 1, 0)
                    c.result("n1", tasks[0]["id"], "ok", answer, 1, 1)
                rows.append({"path": f"node: task cycle, {size // 1024} KB answer (2 RPCs)", "mode": mode,
                             **timeit(cycle, max(5, n // 2))})
        finally:
            srv.stop()
            hub.close()
    return rows


def bench_a2a(modes, n: int) -> list[dict]:
    import aios_a2a
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()

    async def run(agent, text):
        return "ok: " + text[:16]
    rows = []
    try:
        for mode in ["off"] + modes:
            ident = None if mode == "off" else pq.Identity.generate(classical=mode == "classical")
            srv = aios_a2a.Server("bench", "Benchmark agent.", TOKEN, run, lambda: "a", loop, port=0, pq=ident).start()
            try:
                c = aios_a2a.Client(f"http://127.0.0.1:{srv.port}/", TOKEN, timeout=30,
                                    pq="off" if mode == "off" else "require")
                c.card()
                for size in (64, 16384):
                    text = "q" * size
                    rows.append({"path": f"A2A message/send, {size} B question", "mode": mode,
                                 **timeit(lambda: c.ask(text, poll=0.01), max(5, n // 2))})
            finally:
                srv.close()
    finally:
        loop.call_soon_threadsafe(loop.stop)
        th.join(5)
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--quick", action="store_true", help="a few iterations only (smoke test)")
    ap.add_argument("-n", type=int, default=None, help="iterations per primitive (default 200, quick 5)")
    ap.add_argument("--json", metavar="FILE", help="also write all numbers as JSON")
    ap.add_argument("--skip-e2e", action="store_true", help="primitives and sizes only")
    a = ap.parse_args(argv)
    if not pq.level():
        print("cryptography is not installed: " + pq.describe())
        return 2
    n = a.n or (5 if a.quick else 200)
    e2e_n = 6 if a.quick else max(20, n // 2)
    modes = ["classical"] + (["hybrid"] if pq.level() == "hybrid" else [])
    import cryptography
    env = {"python": platform.python_version(), "cryptography": cryptography.__version__,
           "machine": f"{platform.system()} {platform.machine()}", "cpus": os.cpu_count(), "level": pq.level()}
    print(f"# aios_pqc benchmark\n\n{env}\n")

    prim = bench_primitives(modes, n)
    print("## 1. Primitives (median, p95)\n")
    ops = list(dict.fromkeys(r["op"] for r in prim if r["part"] == "aios_pqc"))
    by = {(r["mode"], r["op"]): r for r in prim if r["part"] == "aios_pqc"}
    rows = []
    for op in ops:
        row = [op]
        for m in modes:
            r = by[(m, op)]
            row.append(f"{fmt_us(r['median_us'])} ({fmt_us(r['p95_us'])})")
        if "hybrid" in modes:
            row.append(f"{by[('hybrid', op)]['median_us'] / by[('classical', op)]['median_us']:.1f}x")
        rows.append(row)
    print(table(["operation"] + modes + (["hybrid / classical"] if "hybrid" in modes else []), rows))
    print("\nBare library calls (median):\n")
    print(table(["call", "median", "ops/s"], [[r["op"], fmt_us(r["median_us"]), r["ops_s"]]
                                             for r in prim if r["part"] == "library"]))

    sz = sizes(modes)
    print("\n## 2. Sizes (bytes)\n")
    print(table(["item", "mode", "raw", "on the wire (JSON)", "overhead vs plaintext"],
                [[r["item"], r["mode"], r["raw_bytes"] or "", r["json_bytes"], r.get("overhead_bytes", "")]
                 for r in sz]))
    wire = node_wire(modes)
    print("\nOne node request on the wire (body + auth header):\n")
    print(table(["request", "mode", "bytes", "vs off"], [[r["request"], r["mode"], r["bytes"], r["vs_off"]]
                                                         for r in wire]))
    e2e = []
    if not a.skip_e2e:
        e2e = bench_node(modes, e2e_n) + bench_a2a(modes, e2e_n)
        print("\n## 3. End to end, loopback HTTP (median, p95)\n")
        paths = list(dict.fromkeys(r["path"] for r in e2e))
        eb = {(r["path"], r["mode"]): r for r in e2e}
        all_modes = ["off"] + modes
        rows = []
        for p in paths:
            off = eb[(p, "off")]["median_us"]
            rows.append([p] + [f"{fmt_us(eb[(p, m)]['median_us'])} ({fmt_us(eb[(p, m)]['p95_us'])})"
                               for m in all_modes]
                        + [f"+{fmt_us(eb[(p, m)]['median_us'] - off)}" for m in modes])
        print(table(["path"] + all_modes + [f"{m} adds" for m in modes], rows))
        first = [r for r in e2e if "first_contact_ms" in r and r["mode"] != "off"]
        if first:
            print("\nFirst contact (GET /node/pq + key check, once per node): "
                  + ", ".join(f"{r['mode']} {r['first_contact_ms']} ms" for r in first))
    if a.json:
        Path(a.json).write_text(json.dumps({"env": env, "primitives": prim, "sizes": sz, "node_wire": wire,
                                            "e2e": e2e}, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
