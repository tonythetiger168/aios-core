"""Post-quantum crypto in more modules: sealed and signed backups of aios.db (aios_backup), signed
self-patch decisions (aios_improve) and post-quantum signatures on the public skill registry
(scripts/build-registry.py). Skipped where the optional `cryptography` package is missing."""
import contextlib
import importlib.util
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import aios  # noqa: E402
import aios_backup as bk  # noqa: E402
import aios_improve as im  # noqa: E402
import aios_pqc as pq  # noqa: E402
import aios_skills as sk  # noqa: E402

need_crypto = unittest.skipUnless(pq.level(), "cryptography is not installed")
need_hybrid = unittest.skipUnless(pq.level() == "hybrid", "this cryptography has no ML-KEM / ML-DSA")


class Tmp(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)

    def home(self, name="home", rows=3000, identity=True):
        h = self.dir / name
        h.mkdir()
        con = sqlite3.connect(h / "aios.db")
        con.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
        con.executemany("INSERT INTO notes(body) VALUES(?)", [(f"secret note {i} " * 40,) for i in range(rows)])
        con.commit()
        con.close()
        if identity:
            pq.Identity.generate().save(h / pq.IDENTITY_FILE)
        return h

    def notes(self, h) -> int:
        con = sqlite3.connect(h / "aios.db")
        try:
            return con.execute("SELECT count(*) FROM notes").fetchone()[0]
        finally:
            con.close()


@need_crypto
class BackupTests(Tmp):
    def test_round_trip_keeps_the_old_db_and_hides_the_content(self):
        h = self.home()
        out = self.dir / "b.aiosbak"
        header = bk.create(h, out)
        raw = out.read_bytes()
        self.assertNotIn(b"secret note", raw)  # encrypted, not just compressed
        self.assertEqual(len(header["keys"]), 1)
        self.assertEqual(header["signer"]["alg"],
                         pq.ALG_HYBRID if pq.level() == "hybrid" else pq.ALG_CLASSICAL)
        with self.assertRaisesRegex(bk.BackupError, "--force"):
            bk.restore(out, h)
        self.assertIsNone(bk.restore(out, h, dry_run=True)["restored"])
        con = sqlite3.connect(h / "aios.db")
        con.execute("DELETE FROM notes")
        con.commit()
        con.close()
        res = bk.restore(out, h, force=True)
        self.assertEqual(self.notes(h), 3000)
        self.assertTrue(res["kept"].is_file())

    def test_tampering_truncation_and_extra_data_are_refused(self):
        h = self.home(rows=8000)  # several chunks
        out = self.dir / "b.aiosbak"
        bk.create(h, out)
        data = out.read_bytes()
        head_len = data.index(b"\n") + 1
        cases = {
            "flipped": data[:-5] + bytes([data[-5] ^ 1]) + data[-4:],
            "cut": data[: head_len + (len(data) - head_len) // 2],
            "extra": data + b"x",
            "no chunks": data[:head_len],
        }
        for name, blob in cases.items():
            with self.subTest(name):
                p = self.dir / f"{name}.aiosbak"
                p.write_bytes(blob)
                with self.assertRaises(bk.BackupError):
                    bk.restore(p, h, dry_run=True)

    def test_a_changed_header_breaks_the_signature(self):
        h = self.home()
        out = self.dir / "b.aiosbak"
        bk.create(h, out)
        line, rest = out.read_bytes().split(b"\n", 1)
        header = json.loads(line)
        header["db_size"] += 1
        out.write_bytes(json.dumps(header, sort_keys=True, separators=(",", ":")).encode() + b"\n" + rest)
        with self.assertRaisesRegex(bk.BackupError, "signature"):
            bk.restore(out, h, dry_run=True)

    def test_sealed_to_a_second_machine_which_checks_the_signer(self):
        h, other = self.home(), self.home("other", rows=1)
        other_pub = pq.home_identity(other).public()
        out = self.dir / "b.aiosbak"
        self.assertEqual(len(bk.create(h, out, [other_pub, other_pub])["keys"]), 2)  # duplicates collapse
        with self.assertRaisesRegex(bk.BackupError, "--signer"):
            bk.restore(out, other, force=True)  # not its own signature: who made it must be named
        bk.restore(out, other, signer=pq.home_identity(h).public(), force=True)
        self.assertEqual(self.notes(other), 3000)
        stranger = self.home("stranger", rows=1)
        with self.assertRaisesRegex(bk.BackupError, "not sealed to this home"):
            bk.restore(out, stranger, signer=pq.home_identity(h).public(), dry_run=True)

    def test_needs_an_identity_and_never_writes_in_the_clear(self):
        h = self.home(identity=False)
        with self.assertRaisesRegex(bk.BackupError, "identity --init"):
            bk.create(h, self.dir / "b.aiosbak")
        with mock.patch.object(pq, "level", return_value=None):
            with self.assertRaisesRegex(bk.BackupError, "cryptography"):
                bk.create(h, self.dir / "b.aiosbak")
        self.assertFalse((self.dir / "b.aiosbak").exists())
        self.assertEqual(list(self.dir.glob("*.part")), [])

    def test_not_a_backup(self):
        h = self.home()
        p = self.dir / "x.aiosbak"
        for blob in (b"", b"hello\n", b'{"aios_backup": 2}\n'):
            p.write_bytes(blob)
            with self.subTest(blob), self.assertRaises(bk.BackupError):
                bk.restore(p, h, dry_run=True)

    def test_cli(self):
        h = self.home()
        out = self.dir / "c.aiosbak"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = bk.main(SimpleNamespace(cmd="backup", home=str(h), out=str(out), to=[]))
        self.assertEqual(code, 0, buf.getvalue())
        with contextlib.redirect_stdout(buf):
            code = bk.main(SimpleNamespace(cmd="restore", file=str(out), home=str(h), signer=None,
                                           force=False, dry_run=True))
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("integrity ok", buf.getvalue())


DIFF_OK = """--- a/mod.py
+++ b/mod.py
@@ -1 +1 @@
-X = 1
+X = 2
"""


@unittest.skipUnless(shutil.which("git"), "needs git")
class PatchReceiptTests(Tmp):
    def setUp(self):
        super().setUp()
        self.root = self.dir / "src"
        self.root.mkdir()
        (self.root / "mod.py").write_text("X = 1\n", encoding="utf-8")
        self.store = aios.Store(str(self.dir / "aios.db"))
        self.addCleanup(self.store.db.close)

    def last_patch_audit(self) -> dict:
        row = self.store.db.execute("SELECT args FROM audit WHERE tool='patch' ORDER BY id DESC").fetchone()
        return json.loads(row[0])

    def test_a_digest_pins_what_the_person_reviewed(self):
        pid = im.file_patch(self.store.db, "bot", "mod.py", DIFF_OK, "faster", False)
        sha = im.patch_digest(DIFF_OK)
        with self.assertRaisesRegex(ValueError, "not the one reviewed"):
            im.approve_patch(self.store, pid, self.root, digest="00000000")
        with self.assertRaisesRegex(ValueError, "not the one reviewed"):
            im.approve_patch(self.store, pid, self.root, digest=sha[:4])  # too short to mean anything
        r = im.approve_patch(self.store, pid, self.root, digest=sha[:16].upper())
        self.assertEqual(r["status"], "applied", r["detail"])
        args = self.last_patch_audit()
        self.assertEqual((args["sha256"], args["status"]), (sha, "applied"))
        self.assertNotIn("sig", args)  # no identity given

    @need_crypto
    def test_the_decision_is_signed(self):
        ident = pq.Identity.generate()
        pid = im.file_patch(self.store.db, "bot", "mod.py", DIFF_OK, "faster", False)
        r = im.approve_patch(self.store, pid, self.root, identity=ident)
        self.assertEqual(self.last_patch_audit()["signed_by"], ident.fp)
        row = im.patches(self.store.db)[0]
        self.assertEqual(row["sig"], r["sig"])
        im.verify_receipt(row, ident.public())
        for changed in ({"path": "other.py"}, {"status": "rolled_back"}, {"diff": DIFF_OK + "+Y = 3\n"}):
            with self.subTest(changed), self.assertRaises(pq.PQError):
                im.verify_receipt({**row, **changed}, ident.public())
        with self.assertRaises(pq.PQError):
            im.verify_receipt(row, pq.Identity.generate().public())

    def test_an_older_patches_table_gets_the_column(self):
        db = sqlite3.connect(self.dir / "old.db")
        db.execute("CREATE TABLE improve_patches(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, agent TEXT, "
                   "path TEXT, diff TEXT, reason TEXT, tainted INTEGER, status TEXT DEFAULT 'pending', "
                   "decided_ts TEXT, detail TEXT DEFAULT '')")
        im.ensure(db)
        im.ensure(db)  # twice is fine
        self.assertEqual(im.patches(db), [])
        db.close()


def build_script():
    spec = importlib.util.spec_from_file_location("build_registry", ROOT / "scripts" / "build-registry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@need_hybrid
class RegistryPQTests(Tmp):
    def test_every_skill_gets_a_post_quantum_signature(self):
        src = self.dir / "src"
        shutil.copytree(ROOT / "registry", src)
        ident = pq.Identity.generate()
        key = self.dir / "identity.key"
        ident.save(key)
        (src / "allowed_pq_signers").write_text(f"aios {ident.fp}\n")
        out = self.dir / "site"
        with contextlib.redirect_stdout(io.StringIO()):
            code = build_script().main([str(src), str(out), "--pq-identity", str(key)])
        self.assertEqual(code, 0)
        self.assertTrue((out / "allowed_pq_signers").is_file())
        entries = sk.read_index(str(out))
        self.assertTrue(entries and all(e["signed"] for e in entries))
        for e in entries:
            with self.subTest(e["name"]):
                skill = sk.fetch(str(out), e, self.dir / "dl" / e["name"])
                st, who = sk.verify(skill, self.dir / "none", pq_signers=out / "allowed_pq_signers")
                self.assertEqual(st, "valid", who)

    def test_a_classical_identity_is_refused(self):
        key = self.dir / "identity.key"
        pq.Identity.generate(classical=True).save(key)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = build_script().main([str(ROOT / "registry"), str(self.dir / "site"), "--pq-identity", str(key)])
        self.assertEqual(code, 1)
        self.assertIn("classical", err.getvalue())


if __name__ == "__main__":
    unittest.main()
