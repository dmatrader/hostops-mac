"""Browser login and isolation on two real loopback ports, no installed services."""
import secrets
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.serving import make_server

import agent_process_console as console
from console_auth import ConsoleAuth

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "requires Playwright Chromium")
class BrowserSessionTest(unittest.TestCase):
    def serve(self, app):
        server = make_server("127.0.0.1", 0, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_restore_and_isolation(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        received = []

        def peer(environ, respond):
            received.append((environ.get("HTTP_AUTHORIZATION"), environ.get("HTTP_COOKIE")))
            respond("200 OK", [("Content-Type", "text/html")])
            return [b"peer"]

        other = f"http://127.0.0.1:{self.serve(peer)}/"
        port = self.serve(console.app)
        base = f"http://127.0.0.1:{port}/"
        self.enterContext(patch.object(console, "PORT", port))
        self.enterContext(patch.dict(console.app.view_functions, api_programs=lambda: []))

        def fresh():
            return ConsoleAuth(root / "auth", port=port, allow_local_password=True)

        auth = fresh()
        self.enterContext(patch.object(console, "console_auth", auth))
        auth.provision(first_login=True)
        password = secrets.token_urlsafe(20)
        runner = self.enterContext(sync_playwright())

        def start():
            context = runner.chromium.launch_persistent_context(str(root / "browser"), headless=True)
            page = context.new_page()
            page.set_default_timeout(5000)
            page.goto(base)
            return page

        def login(page, value):
            page.locator("#password").fill(value)
            page.locator("#loginForm button").click()

        page = start()
        try:
            login(page, auth.password_path.read_text())
            page.locator("#newPassword").fill(password)
            page.locator("#confirm").fill(password)
            page.locator("#setup button").click()
            login(page, password)
            page.locator("#panel-programs").wait_for()
            self.assertFalse(page.context.cookies())
            self.assertTrue(page.evaluate("""async url=>{
                try { await hostopsSession.send(url); return false; } catch { return true; }
            }""", other))
            page.goto(other)
            self.assertTrue(received)
            self.assertTrue(all(pair == (None, None) for pair in received))
        finally:
            page.context.close()

        with patch.object(console, "console_auth", fresh()):
            page = start()
            try:
                page.locator("#panel-programs").wait_for()
                self.assertEqual(page.evaluate("async()=> (await hostopsSession.send('/api/programs')).status"), 200)
                page.locator("button", has_text="退出").click()
                page.locator("#password").wait_for()
                page.reload()
                page.locator("#password").wait_for()
                login(page, password)
                page.locator("#panel-programs").wait_for()
                auth.provision(rotate=True, password=password)
                page.reload()
                page.locator("#password").wait_for()
            finally:
                page.context.close()
