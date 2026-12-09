"""Browser regression for the process list. No live control requests."""
import unittest

import agent_process_console as console

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "requires Playwright Chromium")
class ProcessTreeTest(unittest.TestCase):
    def test_fold_refresh_and_pid_reuse(self):
        def process(pid, parent, started, **extra):
            return dict(pid=pid, ppid=parent, started=started, kind="python",
                        program="task.py", cmdline="python task.py", **extra)

        rows = [process(11, 10, 3), process(12, 11, 4), process(10, 1, 1),
                process(13, 1, 2, is_collector=True), process(14, 999, 2)]
        with sync_playwright() as runner:
            browser = runner.chromium.launch()
            page = browser.new_page()
            page.set_default_timeout(3000)
            writes = []

            def respond(route):
                req = route.request
                if req.method != "GET":
                    writes.append(req.url)
                if req.url.endswith("/"):
                    route.fulfill(content_type="text/html", body=console.index())
                else:
                    route.fulfill(json=rows if "/api/processes" in req.url else [])

            page.route("**/*", respond)
            page.goto("http://127.0.0.1:18767/")
            page.locator("button[data-tab=processes]").click()
            page.locator("#procBody .process-toggle").wait_for()

            def visible():
                return page.locator("#procBody tr td:first-child").all_text_contents()

            def toggle(pid):
                page.locator(f'#procBody tr[data-key^="{pid}:"] .process-toggle').click()

            self.assertEqual(visible(), ["10", "13", "14"])
            self.assertEqual(page.locator("#procBody .process-role").inner_text(), "采集器")
            toggle(10)
            self.assertEqual(visible(), ["10", "11", "13", "14"])
            toggle(11)
            rows.append(process(15, 10, 5))
            page.evaluate("refreshProcesses()")
            self.assertEqual(visible(), ["10", "11", "12", "15", "13", "14"])
            toggle(10)
            self.assertEqual(visible(), ["10", "13", "14"])
            toggle(10)
            self.assertIn("12", visible())
            rows[2]["started"] = 2
            page.evaluate("refreshProcesses()")
            self.assertEqual(visible(), ["10", "13", "14"])
            rows[2]["started"] = 6
            page.evaluate("refreshProcesses()")
            self.assertIn("11", visible())  # Newer PID cannot own an older child.
            self.assertIn("15", visible())
            self.assertFalse(writes)
            browser.close()
