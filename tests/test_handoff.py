"""Offline protocol tests. No account, Telegram session or live server required."""

import json
import time
import unittest
from unittest.mock import Mock, patch

import httpx

from keshly_scanner import auth, pair, service


class Handoff(unittest.TestCase):
    def setUp(self):
        self.runtime = Mock()
        self.runtime.connected.return_value = False
        self.runtime.account.return_value = "a•••@example.org"
        self.runtime.import_session.side_effect = self.activate
        self.runtime.disconnect.side_effect = self.clear
        self.secret = "X" * 48
        self.server = service.Service(self.runtime, self.secret)
        self.headers = b"Bearer " + self.secret.encode()
        self.code = "ABCD2345ABCD2345"

    def activate(self, value):
        self.assertEqual(value, {"fixture": "sample"})
        self.runtime.connected.return_value = True

    def clear(self):
        self.runtime.connected.return_value = False

    def request(self, method, path, data=b""):
        return self.server.dispatch(method, path, self.headers, data)

    def session(self, consent=True):
        key = self.request("GET", "/status")[1]["key"]
        box = pair.envelope(key, {"fixture": "sample"})
        return json.dumps({"consent": consent, "box": box}).encode()

    def test_no_guest_calls(self):
        for method, route in [
            ("GET", "/status"),
            ("POST", "/scan"),
            ("POST", "/session"),
            ("DELETE", "/session"),
        ]:
            for token in [b"", b"Bearer bogus"]:
                self.assertEqual(
                    self.server.dispatch(method, route, token, b"example"), (401, {})
                )
        self.assertEqual(self.runtime.method_calls, [])
        self.assertEqual(self.request("POST", "/scan", b"data")[0], 409)
        self.runtime.analyze.assert_not_called()

    def test_enrollment_revoke_and_replay(self):
        data = self.session()
        self.assertNotIn(b"sample", data)
        self.assertEqual(self.request("POST", "/session", self.session(False))[0], 403)
        self.assertEqual(
            self.request("POST", "/session", data), (200, {"connected": True})
        )
        self.assertEqual(self.request("POST", "/session", data)[0], 423)
        self.assertEqual(
            self.request("GET", "/status")[1]["account"], "a•••@example.org"
        )
        self.assertEqual(self.request("POST", "/responses", b"data")[0], 404)
        self.runtime.analyze.return_value = {"draft": True}
        self.assertEqual(self.request("POST", "/scan", b"data"), (200, {"draft": True}))
        self.assertEqual(
            self.request("DELETE", "/session")[1], {"connected": False, "revoked": True}
        )
        self.assertEqual(self.request("POST", "/session", data)[0], 400)
        self.assertEqual(self.request("POST", "/scan", b"data")[0], 409)
        self.runtime.analyze.assert_called_once()

    def test_expired_and_malformed_boxes(self):
        then = time.time() - 150
        with patch.object(pair.time, "time", return_value=then):
            expired = self.session()
        self.assertEqual(self.request("POST", "/session", expired)[0], 403)
        for body in [b"?", b'{"consent":true,"box":"bad"}', b'{"profile":"raw"}']:
            self.assertEqual(self.request("POST", "/session", body)[1], {})
        self.runtime.import_session.assert_not_called()

    def test_limit_and_failed_revoke(self):
        self.request("POST", "/session", self.session())
        self.runtime.analyze.side_effect = auth.UsageLimitError("demo")
        self.assertEqual(
            self.request("POST", "/scan", b"file"), (429, {"limited": True})
        )
        self.runtime.disconnect.side_effect = auth.ScannerError("private")
        self.assertEqual(
            self.request("DELETE", "/session")[1],
            {"connected": False, "revoked": False},
        )
        self.assertFalse(self.request("GET", "/status")[1]["connected"])

    def test_requires_authenticated_consent_before_login(self):
        with patch.object(auth, "login") as login:
            with self.assertRaises(auth.ScannerError):
                pair.pair("https://example.org", self.code, consent=False)
            with self.assertRaises(auth.ScannerError):
                pair.pair("https://example.org", "short", consent=True)
            for url in [
                "http://example.org",
                "https://example.org/page",
                "https://name@example.org",
                "https://example.org?x=1",
            ]:
                with self.assertRaises(ValueError):
                    pair.pair(url, self.code, consent=True)
            login.assert_not_called()

    def test_complete_sealed_transfer(self):
        client = httpx.Client

        def responder(req):
            self.assertEqual(req.url.host, "example.org")
            self.assertNotIn(self.code, str(req.url))
            self.assertNotIn(b"sample", req.content)
            packet = json.loads(req.content)
            self.assertEqual(packet["code"], self.code)
            if req.url.path.endswith("pair-info"):
                return httpx.Response(
                    200, json={"key": self.request("GET", "/status")[1]["key"]}
                )
            self.assertEqual(req.url.path, "/api/scanner/connect")
            status, body = self.request(
                "POST",
                "/session",
                json.dumps({"box": packet["box"], "consent": True}).encode(),
            )
            return httpx.Response(status, json=body)

        def mock(**kwargs):
            self.assertFalse(kwargs["trust_env"])
            self.assertFalse(kwargs["follow_redirects"])
            return client(transport=httpx.MockTransport(responder), **kwargs)

        profile = {"fixture": "sample"}
        with (
            patch.object(httpx, "Client", side_effect=mock),
            patch.object(auth, "login", return_value=profile),
        ):
            pair.pair("https://example.org", self.code, consent=True)
        self.assertFalse(profile)
        self.assertTrue(self.request("GET", "/status")[1]["connected"])
