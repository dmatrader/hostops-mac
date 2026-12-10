"""Build the Linux distribution from checkout files and verify the upgrade contract."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

import build


class LinuxBuildTests(unittest.TestCase):
    def test_linux_archive_is_reproducible_and_self_contained(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = build.build(Path(tmp), "linux")
            first = archive.read_bytes()
            self.assertEqual(first, build.build(Path(tmp), "linux").read_bytes())
            with ZipFile(archive) as z:
                self.assertEqual(z.read("platform"), b"linux")
                self.assertEqual(z.read("version").decode(), build.VERSION)
                self.assertEqual(z.read("__main__.py"), (build.HERE / "hostops.py").read_bytes())
                self.assertEqual(z.read("app/hostops_shared.py"), (build.MAC / "hostops_shared.py").read_bytes())
                launcher = hashlib.sha256(z.read("app/launcher")).hexdigest().encode()
                self.assertIn(b"/srv/hostops/ops/launchers/" + launcher + b".py", z.read("app/control"))
                self.assertNotIn(b"__HOSTOPS_LAUNCHER__", z.read("app/control"))
                self.assertIn("app/单机管理台_Linux版AI接手说明.md", z.namelist())
                for name in z.namelist():
                    self.assertNotIn("center", name)
                    self.assertFalse(name.endswith((".toml", ".sqlite", ".json", ".log", ".pem", ".key")))
