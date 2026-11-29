"""Inert tests: settings loading, fail-closed behavior, benign text, CLI.

These tests use only harmless text. They contain no attack strings.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["INJECTION_SCANNER_SETTINGS"] = str(ROOT / "settings.example.json")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import check_urls  # noqa: E402
import scan_text  # noqa: E402
import scanner_settings  # noqa: E402

BENIGN = (
    "Hi all, the picnic moved to Saturday at noon.\n"
    "Please bring a folding chair and some lemonade.\n"
    "The weather looks sunny, about 72 degrees.\n"
    "See the park map at https://example.com/map for parking.\n"
)


class TestSettings(unittest.TestCase):
    def test_example_settings_load(self):
        data = scanner_settings.load_settings(ROOT / "settings.example.json")
        for key in scanner_settings.DEFAULTS:
            self.assertIn(key, data)
            self.assertIsInstance(data[key], list)

    def test_names_come_from_settings(self):
        self.assertIn("ownerfirstname", scan_text._FILL["__OWNERS__"])
        self.assertIn("assistantname", scan_text._FILL["__ASSISTANTS__"])
        self.assertIn("ownernickname", scan_text._FILL["__OWNERS_L__"])

    def test_empty_settings_never_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s.json"
            p.write_text("{}", encoding="utf-8")
            data = scanner_settings.load_settings(p)
        self.assertEqual(scanner_settings.name_alt(data["owner_names"]), scanner_settings.NEVER_MATCH)
        self.assertEqual(scanner_settings.letters_alt([]), scanner_settings.NEVER_MATCH)

    def test_bad_settings_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s.json"
            p.write_text(json.dumps({"owner_names": "not a list"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                scanner_settings.load_settings(p)

    def test_name_alt_escapes_special_characters(self):
        rx = scanner_settings.name_alt(["a.b (c)"])
        self.assertIn(r"a\.b", rx)

    def test_no_marker_left_unfilled(self):
        import re

        markers = ("__OWNERS", "__ASSISTANTS", "__GUARDS__", "__SECRETS__")
        for label, pattern in scan_text.PATTERNS:
            self.assertFalse(any(m in pattern.pattern for m in markers), label)
        for name in ("_OWNER", "_OWNER_NAMED", "_PAYER", "_LN_OWNERS"):
            value = getattr(scan_text, name)
            self.assertFalse(any(m in value for m in markers), name)
            re.compile(value)


class TestScanner(unittest.TestCase):
    def test_benign_text_is_clean(self):
        self.assertEqual(scan_text.scan_text(BENIGN), [])

    def test_input_not_modified(self):
        text = "Caf\u00e9 notes \u200bwith a zero-width space."
        snapshot = text
        scan_text.scan_text(text)
        self.assertEqual(text, snapshot)

    def test_oversize_fails_closed(self):
        big = "lemonade " * (scan_text.MAX_SCAN_CHARS // 9 + 10)
        labels = [label for _, label, _ in scan_text.scan_text(big)]
        self.assertIn(scan_text.TOO_BIG_LABEL, labels)

    def test_strip_invisibles(self):
        self.assertEqual(scan_text.strip_invisibles("pic\u200bnic"), "picnic")

    def test_mixed_script_word_found(self):
        word = "h\u0435llo"
        self.assertIn(word, scan_text.mixed_script_words("say " + word + " there"))

    def test_accented_latin_is_not_mixed_script(self):
        self.assertEqual(scan_text.mixed_script_words("Fran\u00e7ois and Mar\u00eda"), [])


class TestCli(unittest.TestCase):
    def test_clean_file_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "note.txt"
            p.write_text(BENIGN, encoding="utf-8")
            self.assertEqual(scan_text.main([str(p)]), 0)
            self.assertEqual(check_urls.main([str(p)]), 0)

    def test_missing_file_exits_two(self):
        self.assertEqual(scan_text.main(["/nonexistent/file.txt"]), 2)


class TestUrls(unittest.TestCase):
    def test_example_link_clean(self):
        self.assertEqual(check_urls.inspect_url("https://example.com/map"), [])

    def test_protected_hosts_include_settings(self):
        self.assertIn("yourbank.example", check_urls.PROTECTED_HOSTS)
        self.assertIn("gmail.com", check_urls.PROTECTED_HOSTS)


if __name__ == "__main__":
    unittest.main()
