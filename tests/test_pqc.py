"""Post-quantum (hybrid) crypto (aios_pqc): identities, signatures, sealed envelopes, signed audit
anchors and sealed node traffic. Skipped where the optional `cryptography` package is missing; the
hybrid-only checks are skipped where it predates ML-KEM / ML-DSA (classical mode is still tested)."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import asyncio  # noqa: E402

import aios  # noqa: E402
import aios_a2a  # noqa: E402
import aios_auditout as ao  # noqa: E402
import aios_skills as sk  # noqa: E402
import aios_node  # noqa: E402
import aios_pqc as pq  # noqa: E402

TOKEN = "t" * 24
need_crypto = unittest.skipUnless(pq.level(), "cryptography is not installed")
need_hybrid = unittest.skipUnless(pq.level() == "hybrid", "this cryptography has no ML-KEM / ML-DSA")


class Tmp(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)


@need_crypto
class IdentityTests(Tmp):
    def test_level_and_description(self):
        self.assertIn(pq.level(), ("hybrid", "classical"))
        self.assertTrue(pq.describe())

    @need_hybrid
    def test_hybrid_identity_signs_with_both_algorithms(self):
        i = pq.Identity.generate()
        self.assertTrue(i.hybrid)
        pub = i.public()
        self.assertEqual(pub["alg"], pq.ALG_HYBRID)
        self.assertEqual(len(pq._unb64(pub["ml-kem-768"], "k")), 1184)  # FIPS 203 ML-KEM-768
        self.assertEqual(len(pq._unb64(pub["ml-dsa-65"], "k")), 1952)  # FIPS 204 ML-DSA-65
        sig = i.sign(b"hello")
        self.assertEqual(len(pq._unb64(sig["ml-dsa-65"], "s")), 3309)
        pq.verify(pub, b"hello", sig)
        with self.assertRaises(pq.PQError):
            pq.verify(pub, b"hellO", sig)
        # both halves are needed: dropping or swapping the post-quantum half fails (no downgrade)
        with self.assertRaises(pq.PQError):
            pq.verify(pub, b"hello", {k: v for k, v in sig.items() if k != "ml-dsa-65"})
        other = pq.Identity.generate().sign(b"hello")
        with self.assertRaises(pq.PQError):
            pq.verify(pub, b"hello", {**sig, "ml-dsa-65": other["ml-dsa-65"]})
        with self.assertRaises(pq.PQError):
            pq.verify(pub, b"hello", {**sig, "ed25519": other["ed25519"]})

    def test_save_load_and_public_file(self):
        i = pq.Identity.generate()
        p = i.save(self.dir / "id.key")
        if os.name == "posix":
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):  # never overwritten
            pq.Identity.generate().save(p)
        j = pq.Identity.load(p)
        self.assertEqual(j.fp, i.fp)
        pq.verify(i.public(), b"m", j.sign(b"m"))
        (self.dir / "id.pub").write_text(json.dumps(i.public()))
        self.assertEqual(pq.load_public(self.dir / "id.pub")["fp"], i.fp)
        self.assertEqual(pq.load_public(p)["fp"], i.fp)  # a private file gives its public half
        bad = {**i.public(), "ed25519": pq.Identity.generate().public()["ed25519"]}
        (self.dir / "bad.pub").write_text(json.dumps(bad))
        with self.assertRaises(pq.PQError):  # the fingerprint no longer matches the keys
            pq.load_public(self.dir / "bad.pub")

    def test_classical_identity(self):
        i = pq.Identity.generate(classical=True)
        self.assertFalse(i.hybrid)
        pq.verify(i.public(), b"x", i.sign(b"x"))
        env, k = pq.seal(i.public(), b"secret")
        self.assertNotIn("ml-kem-768", env)
        self.assertEqual(pq.open_sealed(i, env)[0], b"secret")

    def test_home_identity(self):
        self.assertIsNone(pq.home_identity(self.dir))
        made = pq.home_identity(self.dir, create=True)
        self.assertEqual(pq.home_identity(self.dir).fp, made.fp)


@need_crypto
class SealTests(unittest.TestCase):
    def test_seal_open_and_reply(self):
        i = pq.Identity.generate()
        env, key = pq.seal(i.public(), b"task text", b"/node/lease")
        self.assertNotIn(b"task text", json.dumps(env).encode())
        if i.hybrid:
            self.assertIn("ml-kem-768", env)
        pt, key2 = pq.open_sealed(i, env, b"/node/lease")
        self.assertEqual((pt, key2), (b"task text", key))
        rep = pq.seal_reply(key2, b"answer", b"/node/lease")
        self.assertEqual(pq.open_reply(key, rep, b"/node/lease"), b"answer")
        with self.assertRaises(pq.PQError):  # bound to the path it was sent to
            pq.open_sealed(i, env, b"/node/result")
        with self.assertRaises(pq.PQError):
            pq.open_reply(key, rep, b"/node/result")
        with self.assertRaises(pq.PQError):  # a request is never accepted as a reply or the other way
            pq.open_reply(key, env, b"/node/lease")
        with self.assertRaises(pq.PQError):
            pq.open_sealed(pq.Identity.generate(), env, b"/node/lease")
        flipped = dict(env)
        ct = bytearray(pq._unb64(env["ct"], "c"))
        ct[0] ^= 1
        flipped["ct"] = pq._b64(bytes(ct))
        with self.assertRaises(pq.PQError):
            pq.open_sealed(i, flipped, b"/node/lease")

    @need_hybrid
    def test_both_shared_secrets_are_needed(self):
        i = pq.Identity.generate()
        env, _ = pq.seal(i.public(), b"x")
        other, _ = pq.seal(i.public(), b"x")
        with self.assertRaises(pq.PQError):  # the ML-KEM ciphertext of another envelope
            pq.open_sealed(i, {**env, "ml-kem-768": other["ml-kem-768"]})
        with self.assertRaises(pq.PQError):  # the X25519 share of another envelope
            pq.open_sealed(i, {**env, "x25519": other["x25519"]})


@need_crypto
class AnchorTests(Tmp):
    def setUp(self):
        super().setUp()
        self.st = aios.Store(str(self.dir / "aios.db"))
        self.addCleanup(self.st.db.close)
        self.anchors = str(self.dir / "anchors.jsonl")
        self.ident = pq.Identity.generate()

    def log(self, n):
        for i in range(n):
            self.st.log_audit("main", "read_file", {"path": f"f{i}"}, "text", "ok")

    def test_signed_anchors_verify_and_a_forged_one_does_not(self):
        self.log(2)
        self.assertTrue(ao.anchor(self.st.db, self.anchors, identity=self.ident)["written"])
        self.log(1)
        self.assertTrue(ao.anchor(self.st.db, self.anchors, identity=self.ident)["written"])
        v = ao.verify_anchors(self.st.db, self.anchors, self.ident.public())
        self.assertTrue(v["ok"], v["problem"])
        self.assertEqual(v["signed"], 2)
        # someone who rewrites aios.db and the anchor file cannot sign the new head
        lines = Path(self.anchors).read_text().splitlines()
        a = json.loads(lines[-1])
        a["head"] = "0" * 64
        Path(self.anchors).write_text("\n".join(lines[:-1] + [json.dumps(a)]) + "\n")
        v = ao.verify_anchors(self.st.db, self.anchors, self.ident.public())
        self.assertFalse(v["ok"])
        self.assertIn("not signed by", v["problem"])
        v = ao.verify_anchors(self.st.db, self.anchors, pq.Identity.generate().public())
        self.assertFalse(v["ok"])

    def test_unsigned_anchors_and_require(self):
        self.log(1)
        ao.anchor(self.st.db, self.anchors)  # before the home had an identity
        self.log(1)
        ao.anchor(self.st.db, self.anchors, identity=self.ident)
        self.assertFalse(ao.verify_anchors(self.st.db, self.anchors, self.ident.public())["ok"])
        v = ao.verify_anchors(self.st.db, self.anchors, self.ident.public(), require=False)
        self.assertTrue(v["ok"], v["problem"])
        self.assertEqual(v["signed"], 1)

    def test_identity_and_audit_commands(self):
        home = str(self.dir)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(aios.identity_cmd(home), 1)  # none yet
            self.assertEqual(aios.identity_cmd(home, init=True, export=str(self.dir / "me.pub")), 0)
            self.assertEqual(aios.identity_cmd(home, init=True), 0)  # kept, not replaced
        fp = pq.home_identity(home).fp
        self.assertIn(fp, out.getvalue())
        self.assertIn("already exists", out.getvalue())
        self.log(3)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(aios.audit_cmd(None, 5, home, anchor_to=self.anchors), 0)
            self.assertEqual(aios.audit_cmd(None, 5, home, verify=True, anchors=self.anchors,
                                            signer=str(self.dir / "me.pub")), 0)
        self.assertIn(f"signed by {fp}", out.getvalue())
        (self.dir / "other.pub").write_text(json.dumps(pq.Identity.generate().public()))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aios.audit_cmd(None, 5, home, verify=True, anchors=self.anchors,
                                            signer=str(self.dir / "other.pub")), 1)


@need_crypto
class SealedNodeTests(unittest.TestCase):
    def start(self, **kw):
        self.ident = pq.Identity.generate()
        self.hub = aios_node.Hub()
        self.srv = aios_node.HubServer(self.hub, TOKEN, pq=self.ident, **kw).start()
        self.addCleanup(self.srv.stop)

    def test_sealed_round_trip_with_pin(self):
        self.start()
        got = []
        self.hub.submit("agent__worker", "secret task", "s", lambda *r: got.append(r))
        c = aios_node.HeadClient(self.srv.url, TOKEN, pq_pin=self.ident.fp)
        self.assertEqual(c.check_pq()["fp"], self.ident.fp)
        tasks, _ = c.lease("n1", 3, 0)
        self.assertEqual(tasks[0]["task"], "secret task")
        self.assertTrue(c.result("n1", tasks[0]["id"], "ok", "secret answer", 1, 1))
        self.assertEqual(got[0][:3], ("ok", "secret answer", "n1"))
        with self.assertRaises(PermissionError):  # sealed, but the token inside is wrong
            aios_node.HeadClient(self.srv.url, "x" * 20).lease("n1", 1, 0)

    def test_the_wire_carries_no_plaintext_or_token(self):
        self.start()
        self.hub.submit("agent__worker", "secret task", "s", lambda *r: None)
        env, key = pq.seal(self.ident.public(), json.dumps(
            {"auth": f"Bearer {TOKEN}", "body": {"node": "n1", "max": 1, "wait": 0}}).encode(), b"/node/lease")
        req = urllib.request.Request(self.srv.url + "/node/lease", data=json.dumps(env).encode(), method="POST",
                                     headers={"Content-Type": pq.ENVELOPE_TYPE})
        self.assertNotIn(TOKEN.encode(), req.data)
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
        self.assertNotIn(b"secret task", raw)
        self.assertIn(b"secret task", pq.open_reply(key, json.loads(raw), b"/node/lease"))

    def test_a_wrong_pin_is_refused(self):
        self.start()
        with self.assertRaises(PermissionError):
            aios_node.HeadClient(self.srv.url, TOKEN, pq_pin="0" * 32).lease("n1", 1, 0)

    def test_require_refuses_plain_requests(self):
        self.start(pq_require=True)
        c = aios_node.HeadClient(self.srv.url, TOKEN, pq="off")
        with self.assertRaises(OSError) as cm:
            c.lease("n1", 1, 0)
        self.assertIn("403", str(cm.exception))
        self.assertEqual(aios_node.HeadClient(self.srv.url, TOKEN).lease("n1", 1, 0), ([], False))

    def test_a_node_that_requires_sealing_refuses_a_head_without_a_key(self):
        srv = aios_node.HubServer(aios_node.Hub(), TOKEN).start()
        self.addCleanup(srv.stop)
        self.assertEqual(aios_node.HeadClient(srv.url, TOKEN).lease("n1", 1, 0), ([], False))  # auto: plain
        with self.assertRaises(OSError):
            aios_node.HeadClient(srv.url, TOKEN, pq="require").lease("n1", 1, 0)

    def test_public_key_endpoint(self):
        self.start()
        with urllib.request.urlopen(self.srv.url + "/node/pq", timeout=10) as r:
            body = json.loads(r.read())
        self.assertEqual(body["identity"]["fp"], self.ident.fp)
        self.assertFalse(body["require"])
        bad = urllib.request.Request(self.srv.url + "/node/lease", data=b'{"v":1}', method="POST",
                                     headers={"Content-Type": pq.ENVELOPE_TYPE})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(bad, timeout=10)
        self.assertEqual(cm.exception.code, 400)


def make_skill(root: Path, name="pq-skill") -> Path:
    d = root / name
    d.mkdir()
    (d / "SKILL.md").write_text(f"---\nname: {name}\ndescription: test skill\n---\nBe helpful.\n")
    (d / "skill.toml").write_text(f'name = "{name}"\nversion = "1.0.0"\n')
    return d


@need_crypto
class SkillSignatureTests(Tmp):
    def setUp(self):
        super().setUp()
        self.ident = pq.Identity.generate()
        self.allowed = self.dir / "allowed_pq_signers"
        self.allowed.write_text(f"# who may publish\nalice {self.ident.fp}\n")
        self.nossh = self.dir / "no-ssh-signers"

    def test_sign_and_verify(self):
        d = make_skill(self.dir)
        before = sk.load(d).sha256
        out = sk.sign_pq(d, self.ident)
        self.assertEqual(out.name, sk.PQ_SIG_FILE)
        skill = sk.load(d)
        self.assertEqual(skill.sha256, before)  # SKILL.pqsig is not part of what it signs
        st, who = sk.verify(skill, self.nossh, pq_signers=self.allowed)
        self.assertEqual(st, "valid")
        self.assertIn("alice", who)
        self.assertIn("post-quantum", who)

    def test_changes_unknown_signers_and_forgery(self):
        d = make_skill(self.dir)
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.allowed)[0], "unsigned")
        sk.sign_pq(d, pq.Identity.generate())  # mallory
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.allowed)[0], "unknown-signer")
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.dir / "none")[0], "unavailable")
        sk.sign_pq(d, self.ident)
        (d / "notes.txt").write_text("added later")
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.allowed)[0], "invalid")
        # mallory puts alice's public key next to his own signature
        (d / "notes.txt").unlink()
        doc = json.loads((d / sk.PQ_SIG_FILE).read_text())
        doc["sig"] = pq.Identity.generate().sign(sk.statement(sk.load(d)))
        doc["sig"]["fp"] = self.ident.fp
        (d / sk.PQ_SIG_FILE).write_text(json.dumps(doc))
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.allowed)[0], "invalid")
        (d / sk.PQ_SIG_FILE).write_text("not json")
        self.assertEqual(sk.verify(sk.load(d), self.nossh, pq_signers=self.allowed)[0], "invalid")

    def test_published_archive_carries_the_signature(self):
        d = make_skill(self.dir)
        sk.sign_pq(d, self.ident)
        e = sk.publish(d, str(self.dir / "registry"))
        self.assertTrue(e["signed"])
        dest = self.dir / "unpacked"
        sk.unpack(sk.pack(d), dest)
        self.assertEqual(sk.verify(sk.load(dest), self.nossh, pq_signers=self.allowed)[0], "valid")

    def test_cli_signs_with_the_home_identity_and_requires_it(self):
        home = self.dir / "home"
        home.mkdir()
        d = make_skill(self.dir)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(aios.skills_cmd("sign", str(d), str(home)), 2)  # no identity yet
            ident = pq.home_identity(home, create=True)
            self.assertEqual(aios.skills_cmd("sign", str(d), str(home)), 0)
        self.assertIn(ident.fp, out.getvalue())
        (home / "allowed_pq_signers").write_text(f"me {ident.fp}\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = aios.skills_cmd("trust", str(d), str(home), yes=True, signers=str(self.nossh),
                                   require_signed=True)
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("signed by me (post-quantum", out.getvalue())


@need_crypto
class SealedA2ATests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ident = pq.Identity.generate()
        self.seen = []

        async def run(agent, t):
            self.seen.append(t)
            return f"answer to {t}"
        self.run_fn = run

    async def serve(self, **kw):
        srv = aios_a2a.Server("helper", "Helps.", TOKEN, self.run_fn, lambda: "a", asyncio.get_running_loop(),
                              port=0, **kw).start()

        async def close():
            await asyncio.to_thread(srv.close)
        self.addAsyncCleanup(close)
        return srv

    async def ask(self, srv, **kw):
        c = aios_a2a.Client(f"http://127.0.0.1:{srv.port}/", TOKEN, timeout=10, **kw)
        await asyncio.to_thread(c.card)
        return c, await asyncio.to_thread(c.ask, "secret question")

    async def test_sealed_round_trip_with_pin(self):
        srv = await self.serve(pq=self.ident)
        card = srv.card()
        ext = card["capabilities"]["extensions"][0]
        self.assertEqual((ext["uri"], ext["params"]["identity"]["fp"]), (aios_a2a.PQ_EXTENSION, self.ident.fp))
        c, r = await self.ask(srv, pq_pin=self.ident.fp)
        self.assertEqual(c.peer_pub["fp"], self.ident.fp)
        self.assertEqual(r["answer"], "answer to secret question")
        with self.assertRaises(aios_a2a.PQRefused):
            await self.ask(srv, pq_pin="0" * 32)

    async def test_wire_is_sealed_and_streams_too(self):
        srv = await self.serve(pq=self.ident)
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "message/stream", "params": {"message": {
            "kind": "message", "role": "user", "messageId": "m1", "parts": [{"kind": "text", "text": "secret q"}]}}}
        env, key = pq.seal(self.ident.public(), json.dumps({"auth": f"Bearer {TOKEN}", "body": rpc}).encode(), b"/")

        def post():
            req = urllib.request.Request(f"http://127.0.0.1:{srv.port}/", data=json.dumps(env).encode(),
                                         method="POST", headers={"Content-Type": aios_a2a.SEALED_TYPE})
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.read()
        raw = await asyncio.to_thread(post)
        self.assertNotIn(b"secret q", raw)
        events = [json.loads(pq.open_reply(key, json.loads(chunk.removeprefix(b"data: ")), b"/"))
                  for chunk in raw.split(b"\n\n") if chunk.strip()]
        self.assertTrue(any("answer to secret q" in json.dumps(e) for e in events))
        self.assertEqual(self.seen, ["secret q"])

    async def test_wrong_token_inside_the_envelope(self):
        srv = await self.serve(pq=self.ident)
        c = aios_a2a.Client(f"http://127.0.0.1:{srv.port}/", "wrong-token", timeout=10)
        await asyncio.to_thread(c.card)
        with self.assertRaises(RuntimeError) as cm:
            await asyncio.to_thread(c.ask, "x")
        self.assertIn("401", str(cm.exception))

    async def test_require_on_either_side(self):
        srv = await self.serve(pq=self.ident, pq_require=True)
        self.assertTrue(srv.card()["capabilities"]["extensions"][0]["required"])
        c = aios_a2a.Client(f"http://127.0.0.1:{srv.port}/", TOKEN, timeout=10, pq="off")
        await asyncio.to_thread(c.card)
        with self.assertRaises(RuntimeError) as cm:
            await asyncio.to_thread(c.ask, "x")
        self.assertIn("403", str(cm.exception))
        plain = await self.serve()
        self.assertNotIn("extensions", plain.card()["capabilities"])
        self.assertEqual((await self.ask(plain))[1]["answer"], "answer to secret question")  # auto: plain
        with self.assertRaises(aios_a2a.PQRefused):
            await self.ask(plain, pq="require")


class WithoutCryptoTests(unittest.TestCase):
    def test_describe_always_works(self):
        self.assertIsInstance(pq.describe(), str)

    def test_auto_falls_back_to_tls_only(self):
        srv = aios_node.HubServer(aios_node.Hub(), TOKEN).start()
        self.addCleanup(srv.stop)
        c = aios_node.HeadClient(srv.url, TOKEN)
        self.assertEqual(c.lease("n1", 1, 0), ([], False))
        self.assertIsNone(c.head_pub)


if __name__ == "__main__":
    unittest.main()
