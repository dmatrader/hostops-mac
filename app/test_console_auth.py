import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import agent_process_console as console
from console_auth import ConsoleAuth


class ConsoleLoginTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.auth = ConsoleAuth(Path(root.name) / "private")
        self.auth.provision()
        self.enterContext(patch.object(console, "console_auth", self.auth))
        self.client = console.app.test_client()

    def login(self, client):
        password = self.auth.password_path.read_text()
        response = client.post("/api/login", json={"password": password})
        self.assertEqual(response.status_code, 200)
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", response.headers["Set-Cookie"])
        return client.get_cookie(console.AUTH_COOKIE).value

    def assert_private_meta(self, client, expected: bool):
        result = client.get("/api/meta").get_json()
        self.assertEqual("pid" in result, expected)
        if not expected:
            self.assertEqual(client.get("/api/autostart").status_code, 401)

    def test_local_session_expiry_matches_cookie_and_login_bookmark(self):
        local = ConsoleAuth(self.auth.directory, allow_local_password=True)
        with patch.object(console, "console_auth", local):
            with patch("console_auth.time.monotonic", return_value=100):
                token = self.login(self.client)
            self.assertEqual(self.client.get_cookie(console.AUTH_COOKIE).max_age, 604800)
            with patch("console_auth.time.monotonic", return_value=604899):
                self.assertTrue(local.authenticated(token))
                self.assertEqual(self.client.get("/login").location, "/")
            with patch("console_auth.time.monotonic", return_value=604900):
                self.assertFalse(local.authenticated(token))
                self.assertEqual(self.client.get("/login").status_code, 200)
            local.provision(rotate=True, first_login=True)
            self.login(self.client)
            self.assertEqual(self.client.get_cookie(console.AUTH_COOKIE).max_age, 43200)
            self.assertEqual(self.client.get("/api/programs").status_code, 403)
        self.assertEqual(self.auth.session_lifetime(setup=False), 43200)

    def test_unissued_cookie_and_wrong_password_do_not_authenticate(self):
        self.client.set_cookie(console.AUTH_COOKIE, "unissued-cookie")
        self.assert_private_meta(self.client, False)
        self.assertEqual(self.client.post("/api/login", json={"password": "incorrect"}).status_code, 401)
        self.assert_private_meta(self.client, False)

    def test_logout_revokes_replayed_cookie_without_ending_other_session(self):
        copied_token = self.login(self.client)
        other = console.app.test_client()
        self.assertNotEqual(self.login(other), copied_token)
        self.assert_private_meta(self.client, True)
        self.assertEqual(self.client.post("/api/logout").status_code, 200)
        self.client.set_cookie(console.AUTH_COOKIE, copied_token)
        self.assert_private_meta(self.client, False)
        self.assert_private_meta(other, True)

    def test_relogin_expiration_and_rotation_revoke_old_tokens(self):
        token = self.login(self.client)
        self.assertNotEqual(token, self.login(self.client))
        self.assertFalse(self.auth.authenticated(token))
        with patch("console_auth.time.monotonic", return_value=float("inf")):
            self.assert_private_meta(self.client, False)
        self.login(self.client)
        old = self.auth.password_path.read_text()
        ConsoleAuth(self.auth.directory).provision(rotate=True)
        self.assert_private_meta(self.client, False)
        self.assertEqual(self.client.post("/api/login", json={"password": old}).status_code, 401)
        token = self.login(self.client)
        with patch.object(console, "console_auth", ConsoleAuth(self.auth.directory)):
            self.client.set_cookie(console.AUTH_COOKIE, token)
            self.assert_private_meta(self.client, False)

    def test_unsafe_missing_password_fails_closed(self):
        self.login(self.client)
        self.auth.password_path.chmod(0o644)
        self.assert_private_meta(self.client, False)
        self.assertEqual(self.client.post("/api/login", json={"password": "wrong"}).status_code, 503)
        self.auth.password_path.unlink()
        self.assertEqual(self.client.post("/api/login", json={"password": "wrong"}).status_code, 503)
        target = self.auth.directory / "outside"
        target.write_text("unchanged")
        self.auth.password_path.symlink_to(target)
        with self.assertRaises(OSError):
            self.auth.provision()
        self.assertEqual(target.read_text(), "unchanged")

    def test_custom_rotation_is_local_and_revokes_sessions_even_when_password_reused(self):
        local = ConsoleAuth(self.auth.directory, allow_local_password=True)
        operator = ConsoleAuth(self.auth.directory, allow_local_password=True)
        original = self.auth.password_path.read_text()
        first = "aB3!x"
        with patch.object(console, "console_auth", local):
            self.login(self.client)
            operator.provision(rotate=True, password=first)
            self.assert_private_meta(self.client, False)
            self.assertEqual(self.client.post("/api/login", json={"password": original}).status_code, 401)
            operator.provision()
            self.assertEqual(local.password_path.read_text(), first)
            self.assertEqual(stat.S_IMODE(local.password_path.stat().st_mode), 0o600)
            self.login(self.client)
            self.assert_private_meta(self.client, True)
            operator.provision(rotate=True, password="x" * 42)
            operator.provision(rotate=True, password=first)
            self.assert_private_meta(self.client, False)
        self.assertEqual(self.client.post("/api/login", json={"password": first}).status_code, 503)
        operator.provision(rotate=True)
        self.assertEqual(len(self.auth.password_path.read_bytes()), 43)
        self.login(self.client)

    def test_invalid_or_nonlocal_custom_reset_preserves_existing_password(self):
        local = ConsoleAuth(self.auth.directory, allow_local_password=True)
        original = self.auth.password_path.read_bytes()
        for value in ("", "1234", "12345 ", "12345\n", "x" * 43, "密码123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                local.provision(rotate=True, password=value)
            self.assertEqual(self.auth.password_path.read_bytes(), original)
        with self.assertRaises((PermissionError, ValueError)):
            self.auth.provision(rotate=True, password="aB3!x")
        self.assertEqual(self.auth.password_path.read_bytes(), original)

    def test_concurrent_initialization_keeps_one_private_complete_password(self):
        self.auth.password_path.unlink()
        def initialize(_):
            auth = ConsoleAuth(self.auth.directory)
            auth.provision()
            return auth.password_path.read_text()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = set(pool.map(initialize, range(12)))
        self.assertEqual(len(results), 1)
        self.assertEqual(len(results.pop()), 43)
        for path, mode in ((self.auth.directory, 0o700), (self.auth.password_path, 0o600)):
            self.assertEqual(path.stat().st_uid, os.getuid())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)

    def test_cross_origin_login_is_rejected(self):
        response = self.client.post("/api/login", json={"password": self.auth.password_path.read_text()},
                                    headers={"Origin": "http://other.invalid"})
        self.assertEqual(response.status_code, 403)
        self.assert_private_meta(self.client, False)


class FirstPasswordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.auth = ConsoleAuth(Path(tmp.name) / "auth", allow_local_password=True)
        self.auth.provision(first_login=True)
        self.enterContext(patch.object(console, "console_auth", self.auth))
        self.temp_password = self.auth.password_path.read_text()
        self.new_password = "demo-acceptance-123"

    def limited(self):
        client = console.app.test_client()
        login = client.post("/api/login", json={"password": self.temp_password})
        self.assertTrue(login.json["password_change_required"])
        return client

    def test_all_management_routes_are_guarded(self):
        client = self.limited()
        self.assertIn("设置管理台密码", client.get("/").get_data(as_text=True))
        self.assertNotIn("pid", client.get("/api/meta").json)
        for rule in console.app.url_map.iter_rules():
            if not rule.rule.startswith("/api/") or rule.rule in {
                "/api/login", "/api/logout", "/api/first-password", "/api/meta"
            }:
                continue
            import re
            path = re.sub(r"<[^>]+>", "123", rule.rule)
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                with self.subTest(path=path, method=method):
                    response = client.open(path, method=method)
                    self.assertEqual(response.status_code, 403)
                    self.assertTrue(response.json["password_change_required"])

    def test_change_revokes_all_prior_sessions_and_survives_restart(self):
        first, second = self.limited(), self.limited()
        for value in ("bad", "abc def12345678"):
            self.assertEqual(first.post("/api/first-password", json={"password":value,"confirm":value}).status_code,400)
        data = {"password":self.new_password,"confirm":self.new_password}
        self.assertEqual(first.post("/api/first-password", json=data, headers={"Origin":"http://other.invalid"}).status_code,403)
        self.assertEqual(first.post("/api/first-password", json=data).status_code,200)
        self.assertEqual(second.get("/api/autostart").status_code,401)
        self.assertEqual(second.post("/api/first-password", json=data).status_code,401)
        self.assertEqual(first.post("/api/login", json={"password":self.temp_password}).status_code,401)
        fresh = ConsoleAuth(self.auth.directory, allow_local_password=True)
        fresh.provision(first_login=True)
        self.assertTrue(fresh.authenticated(fresh.login(self.new_password,None)))

    def test_racing_changes_have_a_single_winner(self):
        tokens = [self.auth.login(self.temp_password,None) for _ in range(2)]
        def change(i):
            try:
                self.auth.finish_first_login(tokens[i], self.new_password+str(i))
                return i
            except PermissionError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            winners = [i for i in pool.map(change,range(2)) if i is not None]
        self.assertEqual(len(winners),1)
        self.assertEqual(self.auth.password_path.read_text(),self.new_password+str(winners[0]))

    def test_legacy_random_credential_does_not_enter_setup(self):
        self.auth.provision(rotate=True)
        original = self.auth.password_path.read_bytes()
        self.auth.provision(first_login=True)
        self.assertEqual(original,self.auth.password_path.read_bytes())
        self.assertTrue(self.auth.authenticated(self.auth.login(original.decode(),None)))
