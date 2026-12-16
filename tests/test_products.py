"""The public download page must deliver complete, verifiable bundles, not repository links."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("product_builder", ROOT / "scripts/build-products.py")
products = importlib.util.module_from_spec(spec)
spec.loader.exec_module(products)


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.extend(v for k, v in attrs if k == "href")


class ProductTests(unittest.TestCase):
    def test_download_journey(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "skills.html").write_text("skill catalog", encoding="utf-8")
            products.build(out)
            page = (out / "index.html").read_text(encoding="utf-8")
            self.assertNotIn("github.com", page)
            self.assertNotIn("{{", page)
            for guide in (out / "guides").glob("*.html"):
                self.assertNotIn("github.com", guide.read_text(encoding="utf-8"), guide.name)
            for plan in ("Core", "Team", "Cloud", "Enterprise", "NT$490", "NT$790"):
                self.assertIn(plan, page)
            self.assertIn("自我進化的 AIOS", page)
            for feature in ("Gemma 4", "--model-digest", "node-keys", "遮蔽"):
                self.assertIn(feature, page)
            price_list = page.split('id="pricing"', 1)[1].split("</section>", 1)[0]
            for item in ("Core", "Team", "Cloud", "Enterprise", "免費", "NT$490", "NT$790", "NT$650,000",
                         *(f"AIOS {title}" for title in products.TITLES.values() if title != "Cloud")):
                self.assertIn(item, price_list)
            self.assertLess(page.index('id="pricing"'), page.index('id="about"'))
            self.assertIn('href="#pricing"', page.split("</header>", 1)[0])
            for anchor in ("pricing", "compare", "evolve", "bot", "office", "multi", "pqc", "new"):
                self.assertIn(f'id="{anchor}"', page)
            compare = page.split('id="compare"', 1)[1].split("</section>", 1)[0]
            for name in ("OpenFang", "OpenClaw", "OpenHands", "Letta", "0/27", "NT$490"):
                self.assertIn(name, compare)
            self.assertIn('href="#compare"', page.split("</header>", 1)[0])
            self.assertIn('href="#pqc"', page.split("</header>", 1)[0])
            for term in ("ML-DSA-65", "ML-KEM-768", "SKILL.pqsig", "aios identity --init"):
                self.assertIn(term, page)
            for src in ("img/office-3d.webp",):
                self.assertIn(f'src="{src}"', page)
                self.assertTrue((out / src).is_file(), src)
            links = Links()
            links.feed(page)
            for href in links.hrefs:
                if not href.startswith("#"):
                    self.assertTrue((out / href).is_file(), href)
            records = json.loads((out / "products.json").read_text(encoding="utf-8"))["products"]
            self.assertEqual([r["id"] for r in records], list(products.editions.EDITIONS))
            sums = (out / "downloads/SHA256SUMS.txt").read_text(encoding="utf-8")
            for record in records:
                archive = out / record["file"]
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), record["sha256"])
                self.assertIn(record["sha256"], sums)
                with zipfile.ZipFile(archive) as z:
                    self.assertIsNone(z.testzip())
                    z.extractall(out / "unpacked")
                bundle = out / "unpacked" / f'aios-{record["id"]}'
                result = subprocess.run([sys.executable, "start.py", "--help"], cwd=bundle,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
