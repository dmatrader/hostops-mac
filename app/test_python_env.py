import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import agent_process_console as console


class PythonEnvTest(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        base = Path(temp).resolve()
        self.managed = base / "custom install" / "python"
        self.workspace = base / "workspace" / "venv"
        self.project = base / "project" / ".venv"
        self.system = base / "base" / "bin/python3"
        self.system.parent.mkdir(parents=True)
        self.system.touch()
        for prefix in (self.managed, self.workspace, self.project):
            (prefix / "bin").mkdir(parents=True)
            (prefix / "pyvenv.cfg").touch()
            (prefix / "bin/python").symlink_to(self.system)
        self.enterContext(patch.multiple(console, HOSTOPS_VENV=self.managed, VENV_DIR=self.workspace))

    def test_self_uses_running_prefix_even_with_inherited_activation(self):
        proc = Mock(pid=os.getpid())
        for prefix, expected in ((self.managed, "hostops_venv"), (self.workspace, "cursor_venv"),
                                 (self.project, "project_venv"), (self.system.parent.parent, "system")):
            with self.subTest(prefix=prefix), patch.multiple(sys, prefix=str(prefix),
                    base_prefix=str(self.system.parent.parent), executable=str(prefix / "bin/python")):
                self.assertEqual(console._process_python_env(proc, str(self.system))[0], expected)
        proc.environ.assert_not_called()

    def test_launcher_precedes_inherited_activation_and_shared_binary(self):
        proc = Mock(pid=os.getpid() + 1)
        for exe, expected in ((self.managed / "bin/python", "hostops_venv"),
                              (self.workspace / "bin/python", "cursor_venv"),
                              (self.project / "bin/python", "project_venv"), (self.system, "system")):
            with self.subTest(exe=exe):
                proc.environ.return_value = {"VIRTUAL_ENV": str(self.workspace),
                                             "__PYVENV_LAUNCHER__": str(exe)}
                self.assertEqual(console._process_python_env(proc, str(self.system))[0], expected)
                proc.environ.return_value = {}
                self.assertEqual(console._process_python_env(proc, str(exe))[0], expected)
