import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from codex_registration import registration_block, sync_registration
from hostops import atomic


class CodexRegistrationTest(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = base / "HostOps test"
        self.root.mkdir()
        self.home = base / "Codex test"
        self.enterContext(patch.dict(os.environ, CODEX_HOME=str(self.home)))
        self.rules = self.home / "AGENTS.md"
        self.block = registration_block(self.root)[1]

    def test_opt_in_repair_and_uninstall_preserve_user_edits(self):
        sync_registration(self.root, atomic)
        self.assertFalse(self.home.exists())
        self.home.mkdir()
        original = "原有规则\r\n保留末尾空格  ".encode()
        self.rules.write_bytes(original)
        self.rules.chmod(0o640)
        sync_registration(self.root, atomic, opt_in=True)
        sync_registration(self.root, atomic, opt_in=True)
        self.assertEqual(self.rules.read_bytes(), original + self.block)
        self.assertEqual(self.rules.stat().st_mode & 0o777, 0o640)
        self.rules.write_bytes(original)
        sync_registration(self.root, atomic)
        self.assertEqual(self.rules.read_bytes(), original + self.block)
        suffix = b"\n# Added later\n"
        self.rules.write_bytes(self.rules.read_bytes() + suffix)
        sync_registration(self.root, atomic, remove=True)
        self.assertEqual(self.rules.read_bytes(), original + suffix)
        sync_registration(self.root, atomic)
        self.assertEqual(self.rules.read_bytes(), original + suffix)

    def test_override_and_multiple_installations(self):
        override = self.home / "AGENTS.override.md"
        self.home.mkdir()
        override.write_bytes(b"  \n")
        sync_registration(self.root, atomic, opt_in=True)
        self.assertEqual(self.rules.read_bytes(), self.block)
        override.write_bytes(b"custom")
        sync_registration(self.root, atomic)
        self.assertEqual(self.rules.read_bytes(), b"")
        other = self.root.parent / "second"
        other.mkdir()
        sync_registration(other, atomic, opt_in=True)
        sync_registration(self.root, atomic, remove=True)
        self.assertEqual(override.read_bytes(), b"custom" + registration_block(other)[1])
        with patch.dict(os.environ, CODEX_HOME=str(other)):
            sync_registration(other, atomic, remove=True)
        self.assertEqual(override.read_bytes(), b"custom")

    def test_conflict_and_symlink_preserve_contents(self):
        sync_registration(self.root, atomic, opt_in=True)
        edited = self.block.replace(b"install.json", b"custom.json")
        self.rules.write_bytes(edited)
        with self.assertRaises(ValueError):
            sync_registration(self.root, atomic)
        self.assertEqual(self.rules.read_bytes(), edited)
        target = self.home / "custom"
        self.rules.rename(target)
        self.rules.symlink_to(target)
        with self.assertRaises(ValueError):
            sync_registration(self.root, atomic, remove=True)
        self.assertTrue(self.rules.is_symlink())
        self.assertEqual(target.read_bytes(), edited)
