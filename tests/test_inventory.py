import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bresca_cipher import cli
from bresca_cipher.scan import InvalidSelection, scan

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "src/bresca_cipher/demo_data"


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def put(self, rel, content):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_sample_is_byte_reproducible(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["demo", "--format", "json"]), 0)
        self.assertEqual(out.getvalue(), (ROOT / "examples/sample.json").read_text())

    def test_multiline_alias_and_explicit_purpose(self):
        self.put("app.py", """from jwt import encode as sign
from hashlib import new as digest
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding as wrap
def make(c, k):
    sign(
        c, k, algorithm="ES256"
    )
    wrap(k, c)
    digest("SHA1", c)
""")
        rows = scan(self.root)["findings"]
        self.assertEqual([(r["line"], r["algorithm"]) for r in rows], [(5, "ES256"), (8, "AES-KWP"), (9, "SHA-1")])

    def test_omit_untrusted_values_and_alias_conflicts(self):
        secret = "PRIVATE_EXAMPLE_DO_NOT_EXPORT"
        self.put("a.py", f'''import jwt
import hashlib as h
def f(h):
    h.md5(b"{secret}")
    return jwt.encode({{"secret":"{secret}"}}, "{secret}", algorithm="{secret}")
''')
        rows = scan(self.root)["findings"]
        self.assertEqual([r["confidence"] for r in rows], ["medium"])
        self.assertNotIn(secret, json.dumps(rows))
        self.assertEqual(rows[0]["algorithm"], "unresolved")

    def test_header_precedence_and_dynamic_kwargs(self):
        self.put("a.py", """import jwt
jwt.encode(c, k, "RS256", {"alg":"ES256"})
jwt.encode(c, k, algorithm="PS256", headers={"kid":"dummy"})
jwt.encode(c, k, algorithm="RS256", headers=dynamic)
jwt.encode(c, k, algorithm="RS256", **options)
jwt.encode(c, k, "RS256", {"alg": "HS256", **options})
""")
        self.assertEqual([r["algorithm"] for r in scan(self.root)["findings"]],
                         ["ES256", "PS256", "unresolved", "unresolved", "unresolved"])

    def test_comments_strings_unrelated_functions_and_good_hash(self):
        self.put("file.py", '''import hashlib
# hashlib.md5(b"example")
"import jwt; jwt.encode(c, k, algorithm='RS256')"
hashlib.sha256(b"example")
other.sha1(b"example")
''')
        self.assertEqual(scan(self.root)["findings"], [])

    def test_config_anchoring_and_context(self):
        self.put("tests/test.conf", "# ssl_protocols TLSv1;\nssl_protocols TLSv1 TLSv1.2; # example\n")
        self.put("generated/vector.py", "import hashlib\nhashlib.md5(b'synthetic', usedforsecurity=False)\n")
        self.put("marker.py", "# @generated\nimport hashlib\nhashlib.sha1(b'demo')\n")
        self.put("x.conf", 'set $example "ssl_protocols TLSv1;";\nssl_protocols SECRET;\n')
        rows = scan(self.root)["findings"]
        self.assertEqual([r["context"] for r in rows], ["generated", "generated", "test"])
        self.assertIn("usedforsecurity=False", rows[0]["evidence"])
        self.assertIn("legacy protocol", rows[-1]["recommendation"])

    def test_symlinks_fifo_hardlinks_exclusions_and_unknown_extensions(self):
        sample = "import hashlib\nhashlib.md5(b'synthetic')\n"
        self.put(".hidden/hidden.py", sample)
        self.put("vendor/vendor.py", sample)
        self.put("doc.md", sample)
        self.put("good.py", sample)
        hard = self.put("hard.py", sample)
        os.link(hard, self.root / "hardlink.py")
        (self.root / "link.py").symlink_to(self.root / ".hidden/hidden.py")
        (self.root / "loop").symlink_to(self.root)
        os.mkfifo(self.root / "pipe.py")
        report = scan(self.root)
        self.assertEqual([r["path"] for r in report["findings"]], ["good.py"])
        self.assertEqual(report["coverage"]["skipped"], {"nonregular_or_linked":5, "unsupported_type":1})
        self.assertFalse(report["coverage"]["partial"])
        for entry in ("link.py", "loop/good.py", "pipe.py", ".hidden", "doc.md", "hardlink.py"):
            with self.subTest(entry=entry), self.assertRaises(InvalidSelection):
                scan(self.root / entry)

    def test_partial_status_and_sanitized_errors(self):
        self.put("bad.py", 'import PRIVATENAME @\n')
        (self.root / "binary.py").write_bytes(b"\xff")
        self.put("oversize.py", "a" * 262145)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["scan", str(self.root), "--format", "json"]), 3)
        self.assertEqual(json.loads(out.getvalue())["coverage"]["skipped"],
                         {"invalid_python":1, "size_limit":1, "unsupported_encoding":1})
        self.assertNotIn("PRIVATENAME", out.getvalue() + err.getvalue())
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["scan", str(self.root / "PRIVATENAME")]), 2)
        self.assertNotIn("PRIVATENAME", err.getvalue())

    def test_budgets_are_visible(self):
        self.put("a.py", "import hashlib\nhashlib.sha1(b'a')\n")
        self.put("b.py", "import hashlib\nhashlib.sha1(b'b')\n")
        for limit in ("MAX_ENTRIES", "MAX_FILES", "MAX_BYTES", "MAX_FINDINGS"):
            with self.subTest(limit=limit), patch("bresca_cipher.scan." + limit, 1):
                stats = scan(self.root)["coverage"]
                self.assertTrue(stats["partial"])
                self.assertEqual(stats["skipped"]["budget"], 1)

    def test_single_file_and_path_privacy(self):
        path = self.put("tenant-secret\nname.py", "import hashlib\nhashlib.sha1(b'example')\n")
        redacted = scan(path, redact=True)["findings"][0]["path"]
        self.assertRegex(redacted, r"^file-[0-9a-f]{16}$")
        self.assertEqual(redacted, scan(self.root, redact=True)["findings"][0]["path"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["scan", str(path)])
        self.assertNotIn("secret\nname", out.getvalue())

    def test_never_executes_selected_files(self):
        self.put("a.py", "raise RuntimeError('must never run')\nimport hashlib\nhashlib.sha1(b'data')\n")
        self.assertEqual(len(scan(self.root)["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
