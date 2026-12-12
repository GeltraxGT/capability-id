"""Static contract checks for the Slice C web demo (no browser needed)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
HTML = WEB / "index.html"
CSS = WEB / "capability.css"
JS = WEB / "capability.js"

REQUIRED_IDS = [
    "loading", "reset-btn", "flow-status",
    "step1", "step1-btn", "step1-output",
    "step2", "step2-btn", "tamper-btn", "step2-output",
    "step3", "step3-btn", "step3-output",
    "step4", "step4-btn", "widen-btn", "step4-output",
    "step5", "step5-btn", "step5-output",
    "step6", "step6-btn", "step6-output",
]

DOMAIN_TAGS = [
    "CapabilityID/v1/sig",
    "CapabilityID/v1/challenge",
    "CapabilityID/v1/token",
    "CapabilityID/v1/attenuate",
    "CapabilityID/v1/pop",
    "CapabilityID/v1/revoke",
]


class TestWebContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding="utf-8") if HTML.exists() else ""
        cls.css = CSS.read_text(encoding="utf-8") if CSS.exists() else ""
        cls.js = JS.read_text(encoding="utf-8") if JS.exists() else ""

    def test_files_exist(self):
        for path in (HTML, CSS, JS):
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertGreater(path.stat().st_size, 0, f"empty {path}")

    def test_no_external_resources(self):
        # No external src=/link href= (scripts, styles, images, fonts).
        # Anchor hrefs (footer repo link) are navigation, not resources.
        for name, text in (("html", self.html), ("css", self.css), ("js", self.js)):
            self.assertNotRegex(
                text, r"""(?:src|href)\s*=\s*["']https?://""",
                f"external resource reference in {name}",
            ) if name != "html" else None
        # HTML: only anchors may point at http(s); src/link must be relative.
        for tag in re.findall(r"<(?:script|link|img|iframe|source)[^>]*>", self.html):
            self.assertNotRegex(tag, r"""(?:src|href)\s*=\s*["'](?:https?:)?//""", tag)
        self.assertNotIn("@import", self.css)
        self.assertNotRegex(self.css, r"url\(\s*['\"]?https?://")
        self.assertNotRegex(self.js, r"""(?:fetch|import)\s*\(\s*['"]https?://""")

    def test_relative_paths_only(self):
        self.assertIn('href="capability.css"', self.html)
        self.assertIn('src="capability.js"', self.html)
        self.assertIn('href="../SPEC.md"', self.html)

    def test_required_ids(self):
        for element_id in REQUIRED_IDS:
            self.assertIn(f'id="{element_id}"', self.html, element_id)
            # Buttons/outputs wired up in JS (step sections need not be).
            if element_id.endswith(("-btn", "-output")) or element_id in (
                "loading", "flow-status",
            ):
                self.assertIn(element_id, self.js, f"{element_id} not referenced in JS")

    def test_domain_tags_in_js(self):
        for tag in DOMAIN_TAGS:
            self.assertIn(tag, self.js, tag)

    def test_accessibility_hooks(self):
        self.assertIn('aria-live="polite"', self.html)
        self.assertIn(":focus-visible", self.css)
        self.assertIn("<noscript>", self.html)
        # Status is not colour-only: text markers present.
        self.assertIn("✓", self.js)
        self.assertIn("✗", self.js)

    def test_reduced_motion(self):
        self.assertIn("@media (prefers-reduced-motion: reduce)", self.css)

    def test_honest_header(self):
        lowered = self.html.lower()
        self.assertIn("research toy", lowered)
        self.assertIn("not constant-time", lowered)
        self.assertIn("page memory", lowered)
        self.assertIn("no passwords", lowered)

    def test_crypto_shape(self):
        # Real BigInt secp256k1 + canonical JSON + pure-JS SHA-256, labelled.
        self.assertIn("stringifyCanonical", self.js)
        self.assertIn("getRandomValues", self.js)
        self.assertIn("sha256", self.js)
        self.assertNotIn("crypto.subtle", self.js.replace(
            "not crypto.subtle", "").replace("crypto.subtle\n * requires", ""))


if __name__ == "__main__":
    unittest.main()
