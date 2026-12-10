"""The overview must wait for diagnostics without delaying or repeating the service scan."""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

from linux.vpsops import ShortCache, VpsOpsApplication, overview_diagnostics


class OverviewTests(unittest.TestCase):
    def test_service_list_available_while_diagnostics_pending(self):
        app = VpsOpsApplication.__new__(VpsOpsApplication)
        app.cache = ShortCache()
        app.config = SimpleNamespace(public_origin="https://example.invalid")
        app.client = Mock()
        app.sampler = Mock()
        app.sampler.host.return_value = {}
        app.sampler.enrich_services.side_effect = lambda statuses, details: list(statuses)
        app.client.status.return_value = []
        app.client.details.return_value = {}
        app.client.history.return_value = []
        app.client.failed_units.return_value = {"count": 0, "units": []}
        waiting = threading.Event()
        resume = threading.Event()

        def host_diagnostics():
            waiting.set()
            if not resume.wait(5):
                raise TimeoutError("test did not release diagnostics")
            return {"command": "overview-context", "data": {"ports": []}, "warnings": []}

        app.client.overview_context.side_effect = host_diagnostics
        with ThreadPoolExecutor(max_workers=2) as executor:
            result = executor.submit(app.overview)
            try:
                self.assertTrue(waiting.wait(3))
                self.assertEqual(executor.submit(app.services).result(timeout=1), [])
                self.assertFalse(result.done())
            finally:
                resume.set()
            self.assertEqual(result.result(timeout=2)["service_total"], 0)
        app.client.status.assert_called_once_with()
        app.client.doctor.assert_not_called()

    def test_host_and_service_warnings_use_same_rows(self):
        context = {"warnings": ["host"], "data": {"ports": [
            {"service": "api", "listening": False, "bind": "127.0.0.1", "port": 8000}
        ]}}
        row = dict(id="api", active=True, enabled=False, autostart=True, runtime_expected_state="active",
                   systemd={"query_ok": True}, health={"configured": True}, healthy=False)
        warnings = overview_diagnostics(context, [row])["warnings"]
        self.assertEqual(len(warnings), 4)
        self.assertEqual(context["warnings"], ["host"])
