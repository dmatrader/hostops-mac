"""Process-page filtering must not turn a script name into an ownership rule."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil

import agent_process_console as console


class ProcessScopeTest(unittest.TestCase):
    def setUp(self):
        self.bin = "/Applications/Codex.app/Contents/Resources/cua_node/bin/"
        self.proc = MagicMock(pid=200, info={"name": "node"})
        self.proc.ppid.return_value = 100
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

    def test_default_process_scope_uses_entry_only_and_keeps_cwd_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            workspace = root / "my workspace"
            workspace.mkdir()
            script = workspace / "collector.py"
            other = root / "outside.py"
            server = workspace / "server.js"
            for path in (script, other, server):
                path.touch()
            link = workspace / "link.py"
            link.symlink_to(other)
            with patch.object(console, "DEFAULT_SCOPE_ROOTS", (workspace,)), \
                    patch.object(psutil, "process_iter", return_value=[self.proc]), \
                    patch.object(console, "_display_ports", return_value=[]), \
                    patch.object(console, "_process_resource_usage", return_value={}), \
                    patch.object(console, "_format_cmdline_display", return_value=("test", "")):
                self.proc.create_time.return_value = 1234567890.25
                self.proc.exe.return_value = str(workspace / "venv/bin/python")
                self.proc.name.return_value = "Python"
                self.proc.info["name"] = "Python"
                def rows(argv, cwd="/", all_flag=0):
                    self.proc.cmdline.return_value = list(map(str, argv))
                    self.proc.cwd.return_value = str(cwd)
                    with console.app.test_request_context(f"/api/processes?all={all_flag}"):
                        return console.api_processes().get_json()

                launch = ["python", "-u", script, "collect"]
                row, = rows(launch)
                self.assertEqual((row["pid"], row["started"], row["program_path"]),
                                 (200, 1234567890.25, str(script)))
                self.assertEqual(row["display_name"], script.name)
                self.assertTrue(row["is_collector"])
                self.assertEqual(row["ppid"], 100)
                self.proc.ppid.side_effect = psutil.AccessDenied(200)
                self.assertIsNone(rows(launch)[0]["ppid"])
                self.proc.ppid.side_effect = None
                self.assertTrue(rows(launch, all_flag=1)[0]["is_collector"])
                dashboard, = rows(["python", script, "--port", "8766"], workspace)
                self.assertEqual(dashboard["display_name"], row["display_name"])
                self.assertFalse(dashboard["is_collector"])
                self.assertTrue(rows(["python", "-X", "dev", script.relative_to(root),
                                      "collect", "--once"], root)[0]["is_collector"])
                for args in ([], ["--name", "collect"], ["serve", "collect"],
                             ["collect-only"], ["collect --once"]):
                    with self.subTest(args=args):
                        self.assertFalse(rows(["python", script, *args])[0]["is_collector"])
                self.assertFalse(rows(["python", "-m", "example", "collect"], workspace)[0]["is_collector"])
                self.assertTrue(rows(["python", other], workspace))
                self.assertTrue(rows(["python", "-X", "dev", script.relative_to(root)], root))
                self.assertFalse(console._row_in_default_scope(row))  # 端口及 Web 页仍按 cwd
                for argv in (["python", other, script], ["python", link, script],
                             ["python", "-B", "-u", "-c", str(script)],
                             ["python", "-m", "example", script], ["python", "-", script],
                             ["python", "-X", script, other], ["python", workspace / "missing.py"]):
                    with self.subTest(argv=argv):
                        self.assertFalse(rows(argv))
                        self.assertTrue(rows(argv, all_flag=1))
                self.proc.info["name"] = "node"
                self.assertTrue(rows(["node", "--require", other, server]))
                self.assertTrue(rows(["node", "--require", other, server, "collect"])[0]["is_collector"])
                for argv in (["node", "--require", server, other], ["node", "-p", server],
                             ["node", "--eval=code", server], ["node", other, server]):
                    self.assertFalse(rows(argv))

    def test_module_display_ignores_numeric_arguments_and_preserves_asgi_target(self):
        runtime = "/opt/python/Contents/MacOS/Python"
        entry = console._process_entry([runtime, "-B", "-m", "app.services.jobs.consumer", "50"], "/")
        self.assertEqual(entry.display_name, "jobs.consumer")
        self.assertIsNone(entry.script)
        self.assertFalse(entry.is_collector)
        server = console._process_entry([runtime, "-m", "uvicorn", "app.main:app", "--port", "8766"], "/")
        self.assertEqual(server.display_name, "app.main:app")
        self.assertIsNone(console._process_entry([runtime, "-c", "pass", "-m", "jobs"], "/").display_name)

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
