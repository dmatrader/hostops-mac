import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent_process_console as console


class ProfileTest(unittest.TestCase):
    def test_profile_must_match_the_configured_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.py"
            path.write_text("raise AssertionError('unexpected execution')")
            with patch.dict(os.environ, HOSTOPS_LOCAL_PROFILE=str(path),
                            HOSTOPS_PROFILE_SHA256=hashlib.sha256(b"reviewed").hexdigest()):
                with self.assertRaisesRegex(ValueError, "校验"):
                    console._load_local_profile()

    def test_profile_writable_by_other_users_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.py"
            path.write_bytes(b"pass")
            path.chmod(0o666)
            with patch.dict(os.environ, HOSTOPS_LOCAL_PROFILE=str(path),
                            HOSTOPS_PROFILE_SHA256=hashlib.sha256(path.read_bytes()).hexdigest()):
                with self.assertRaisesRegex(ValueError, "权限"):
                    console._load_local_profile()
