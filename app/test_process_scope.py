"""Process-page filtering must not turn a script name into an ownership rule."""
import unittest
from unittest.mock import Mock, patch

import psutil

import agent_process_console as console


class ProcessScopeTest(unittest.TestCase):
    def setUp(self):
        self.bin = "/Applications/Codex.app/Contents/Resources/cua_node/bin/"
        self.proc = Mock(pid=200, info={"name": "node"})
        self.proc.exe.return_value = self.bin + "node"
        self.parent = self.proc.parent.return_value
        self.parent.exe.return_value = self.bin + "node_repl"
        self.kernel = "/tmp/.tmpXYZ/kernel.js"
        self.worker = "/tmp/.tmpXYZ/trusted-worker.js"
        self.proc.cmdline.return_value = [self.bin + "node", "--experimental-vm-modules", self.kernel]

    def test_only_process_default_excludes_confirmed_helper(self):
        with patch.object(psutil, "process_iter", return_value=[self.proc]), \
                patch.object(console, "_proc_info", return_value={"pid": 200, "cwd": str(console.BASE_DIR)}), \
                patch.object(console, "_display_ports", return_value=[]):
            for flag, expected in (("0", []), ("1", [200])):
                with console.app.test_request_context("/api/processes?all=" + flag):
                    self.assertEqual([r["pid"] for r in console.api_processes().get_json()], expected)

    def test_worker_direct_and_via_matching_kernel(self):
        argv = ["node", self.worker]
        self.assertTrue(console._is_codex_repl_helper(self.proc, argv))
        self.parent.exe.return_value = self.bin + "node"
        self.parent.cmdline.return_value = ["node", self.kernel]
        self.parent.parent.return_value.exe.return_value = self.bin + "node_repl"
        self.assertTrue(console._is_codex_repl_helper(self.proc, argv))
        self.parent.cmdline.return_value = ["node", "/project/kernel.js"]
        self.assertFalse(console._is_codex_repl_helper(self.proc, argv))

    def test_keep_business_scripts_and_uncertain_processes(self):
        for args in (["node", "/project/kernel.js"], ["node", "/tmp/.tmpXYZ/server.js"],
                     ["node", "app.js", self.worker], ["node", "--require", self.kernel, "app.js"]):
            self.assertFalse(console._is_codex_repl_helper(self.proc, args))
        self.proc.exe.return_value = "/usr/local/bin/node"
        self.assertFalse(console._is_codex_repl_helper(self.proc, ["node", self.kernel]))
        self.proc.exe.return_value = self.bin + "node"
        self.parent.exe.return_value = "/project/node_repl"
        self.assertFalse(console._is_codex_repl_helper(self.proc, ["node", self.kernel]))
        self.proc.parent.side_effect = psutil.AccessDenied(200)
        self.assertFalse(console._is_codex_repl_helper(self.proc, ["node", self.kernel]))
