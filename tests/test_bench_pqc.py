"""scripts/bench-pqc.py runs end to end (a few iterations) and writes its JSON."""
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import aios_pqc as pq  # noqa: E402


def load_bench():
    spec = importlib.util.spec_from_file_location("bench_pqc", ROOT / "scripts" / "bench-pqc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BenchPQCTests(unittest.TestCase):
    @unittest.skipUnless(pq.level(), "cryptography is not installed")
    def test_quick_run(self):
        bench = load_bench()
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(bench.main(["--quick", "-n", "3", "--json", str(out)]), 0)
            data = json.loads(out.read_text(encoding="utf-8"))
        modes = {"classical"} | ({"hybrid"} if pq.level() == "hybrid" else set())
        self.assertEqual({r["mode"] for r in data["primitives"] if r["part"] == "aios_pqc"}, modes)
        self.assertEqual({r["mode"] for r in data["e2e"]}, {"off"} | modes)
        self.assertTrue(all(r["median_us"] > 0 for r in data["primitives"] + data["e2e"]))
        self.assertIn("## 3. End to end", buf.getvalue())
        if "hybrid" in modes:  # sizes are fixed by FIPS 203/204 (plus Ed25519's 64-byte signature)
            sig = next(r for r in data["sizes"] if r["mode"] == "hybrid" and r["item"] == "signature")
            self.assertEqual(sig["raw_bytes"], 3309 + 64)

    def test_without_crypto_it_says_so(self):
        bench = load_bench()
        if pq.level():
            self.skipTest("cryptography is installed")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bench.main(["--quick"]), 2)


if __name__ == "__main__":
    unittest.main()
