"""Offline protocol tests. No account, Telegram session or live server required."""

import json
import os
import time
import unittest
from unittest.mock import Mock, patch

import httpx

from keshly_scanner import auth, health, pair, service

TRANSCRIPT = {"text": "Кофе 150, такси 500", "today": "2026-01-02"}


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
            ("POST", "/dictate"),
            ("POST", "/session"),
            ("DELETE", "/session"),
        ]:
            for token in [b"", b"Bearer bogus"]:
                self.assertEqual(self.server.dispatch(method, route, token, b"example"), (401, {}))
        self.assertEqual(self.runtime.method_calls, [])
        self.assertEqual(self.request("POST", "/scan", b"data")[0], 409)
        self.runtime.analyze.assert_not_called()
        self.assertEqual(self.request("POST", "/dictate", json.dumps(TRANSCRIPT).encode())[0], 409)
        self.runtime.dictate.assert_not_called()

    def test_owner_dictation_and_exact_envelope(self):
        self.assertIs(self.request("GET", "/status")[1]["dictation"], True)
        self.request("POST", "/session", self.session())
        for extra in ("instructions", "api_key", "category", "file", "model", "audio"):
            packet = json.dumps(TRANSCRIPT | {extra: "untrusted"}).encode()
            self.assertEqual(self.request("POST", "/dictate", packet), (400, {}))
        for data in (b"{}", b"not-json", b"\x80", b'"command"'):
            self.assertEqual(self.request("POST", "/dictate", data), (400, {}))
        self.assertEqual(self.request("POST", "/dictate", b"x" * 40961), (413, {}))
        self.runtime.dictate.assert_not_called()
        payload = json.dumps(TRANSCRIPT).encode()
        draft = {"expenses": [], "warning": "Расходы не найдены."}
        self.runtime.dictate.return_value = draft
        self.assertEqual(self.request("POST", "/dictate", payload), (200, draft))
        self.runtime.dictate.assert_called_once_with(TRANSCRIPT["text"], TRANSCRIPT["today"])
        self.runtime.analyze.assert_not_called()

    def test_dictation_limit_concurrency_and_revoke(self):
        self.request("POST", "/session", self.session())
        payload = json.dumps(TRANSCRIPT).encode()
        with self.server.busy:
            self.assertEqual(self.request("POST", "/dictate", payload), (503, {}))
        self.runtime.dictate.side_effect = auth.UsageLimitError("private")
        self.assertEqual(self.request("POST", "/dictate", payload), (429, {"limited": True}))
        self.runtime.dictate.side_effect = auth.ScannerError("private")
        self.assertEqual(self.request("POST", "/dictate", payload), (422, {}))

        def revoked(*_):
            self.request("DELETE", "/session")
            return {"expenses": [], "warning": "private"}

        self.runtime.dictate.side_effect = revoked
        self.assertEqual(self.request("POST", "/dictate", payload), (409, {}))

    def test_restricted_socket_names_shared_with_health_probe(self):
        with patch.dict(os.environ, SCANNER_SECRET=self.secret):
            os.environ.pop("SCANNER_SOCKET_NAME", None)
            self.assertEqual(service.socket_path().as_posix(), "/run/scanner/scanner.sock")
            for name in ("scanner.sock", "scanner-v2.sock"):
                os.environ["SCANNER_SOCKET_NAME"] = name
                self.assertEqual(service.socket_path().as_posix(), "/run/scanner/" + name)
                with (
                    patch.object(httpx, "HTTPTransport") as transport,
                    patch.object(httpx, "Client") as client,
                ):
                    client.return_value.__enter__.return_value.get.return_value = httpx.Response(
                        200, json={"connected": False}
                    )
                    self.assertTrue(health.healthy())
                    transport.assert_called_once_with(
                        uds=str(service.socket_path()), trust_env=False
                    )
            for name in ("", "test.sock", "../scanner.sock", "/tmp/scanner.sock"):
                os.environ["SCANNER_SOCKET_NAME"] = name
                with self.assertRaises(ValueError):
                    service.socket_path()
                self.assertFalse(health.healthy())

    def test_enrollment_revoke_and_replay(self):
        data = self.session()
        self.assertNotIn(b"sample", data)
        self.assertEqual(self.request("POST", "/session", self.session(False))[0], 403)
        self.assertEqual(self.request("POST", "/session", data), (200, {"connected": True}))
        self.assertEqual(self.request("POST", "/session", data)[0], 423)
        self.assertEqual(self.request("GET", "/status")[1]["account"], "a•••@example.org")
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
        self.assertEqual(self.request("POST", "/scan", b"file"), (429, {"limited": True}))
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

    def test_missing_tls_dependency_cannot_start_login(self):
        with (
            patch.object(httpx, "Client", side_effect=FileNotFoundError("private path")),
            patch.object(auth, "login") as login,
            self.assertRaisesRegex(auth.ScannerError, "Не найден файл") as error,
        ):
            pair.pair("https://example.org", self.code, consent=True)
        self.assertNotIn("private path", str(error.exception))
        login.assert_not_called()

    def test_failure_reasons_are_actionable_without_sensitive_data(self):
        for status, message in [
            (403, "Код неверный"),
            (429, "Слишком много"),
            (503, "временно недоступен"),
            (400, "HTTP 400"),
            (200, "ключ подключения"),
        ]:
            with (
                self.subTest(status=status),
                patch.object(httpx, "Client") as client,
                patch.object(auth, "login") as login,
            ):
                handle = client.return_value.__enter__.return_value
                handle.post.return_value = httpx.Response(
                    status,
                    json={"detail": self.code},
                    request=httpx.Request("POST", "https://example.org"),
                )
                with self.assertRaisesRegex(auth.ScannerError, message) as failure:
                    pair.pair("https://example.org", self.code, consent=True)
                self.assertNotIn(self.code, str(failure.exception))
                login.assert_not_called()

    def test_windows_offline_startup_checks_tls(self):
        from keshly_scanner.windows import check

        with patch.object(httpx, "Client") as client:
            self.assertEqual(check("https://example.org", online=False), 0)
            with patch("ssl.create_default_context", side_effect=FileNotFoundError()):
                self.assertEqual(check("https://example.org", online=False), 12)
            client.assert_not_called()

    def test_complete_sealed_transfer(self):
        client = httpx.Client

        def responder(req):
            self.assertEqual(req.url.host, "example.org")
            self.assertNotIn(self.code, str(req.url))
            self.assertNotIn(b"sample", req.content)
            packet = json.loads(req.content)
            self.assertEqual(packet["code"], self.code)
            if req.url.path.endswith("pair-info"):
                return httpx.Response(200, json={"key": self.request("GET", "/status")[1]["key"]})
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
