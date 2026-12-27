"""Offline checks. Generated credentials and images only. No account or browser access."""

import base64
import json
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from PIL import Image, PngImagePlugin

from keshly_scanner import auth

CLIENT = "oaiapp_example"
SUBJECT = "test-account"
CONFIG = {
    "issuer": auth._ISSUER,
    "authorization_endpoint": auth._ISSUER + "/api/accounts/authorize",
    "token_endpoint": auth._ISSUER + "/api/accounts/oauth/token",
    "revocation_endpoint": auth._ISSUER + "/api/accounts/oauth/revoke",
    "jwks_uri": auth._ISSUER + "/.well-known/jwks.json",
}
DOC = {
    "source": "receipt",
    "kind": "expense",
    "category": "Продукты",
    "date": "2025-02-02",
    "merchant": "",
    "amount": 15300,
    "items": [
        {"name": "Молоко", "category": "Продукты", "amount": 9800},
        {"name": "Хлеб", "category": "Продукты", "amount": 5500},
    ],
}
EXPENSES = {
    "expenses": [
        {"note": "Кофе", "merchant": "", "category": "Кафе", "amount": 13000, "date": "2026-01-01"},
        {
            "note": "Такси",
            "merchant": "Яндекс Go",
            "category": "Транспорт",
            "amount": 49050,
            "date": "2026-01-02",
        },
    ],
    "warning": "",
}


def picture(size=(180, 90)):
    buf = BytesIO()
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "synthetic metadata")
    Image.new("RGB", size, "white").save(buf, "PNG", pnginfo=info)
    return buf.getvalue()


def stream(doc=DOC, terminal="completed"):
    text = json.dumps(doc)
    message = {
        "role": "assistant",
        "type": "message",
        "status": "completed",
        "content": [{"type": "output_text", "text": text}],
    }
    events = [{"type": "response.output_text.delta", "delta": text}]
    if terminal:
        events.append(
            {"type": "response." + terminal, "response": {"status": terminal, "output": [message]}}
        )
    return httpx.Response(
        200, text="".join("data: " + json.dumps(event) + "\n\n" for event in events)
    )


class TestScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(cls.signing_key.public_key(), as_dict=True)
        cls.jwk.update(kid="demo", use="sig", alg="RS256")

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(auth, "_folder", return_value=self.root))
        self.enterContext(
            patch.object(auth.webbrowser, "open", side_effect=AssertionError("browser disabled"))
        )
        self.enterContext(
            patch.object(
                auth, "_http", lambda: httpx.Client(transport=httpx.MockTransport(self.mock))
            )
        )
        self.browser = self.enterContext(patch.object(auth, "_browser", side_effect=self.authorize))
        self.runtime = auth.Runtime(uuid.uuid4().urn)
        self.calls = []
        self.client = CLIENT
        self.attempts = []
        self.scopes = auth._SCOPES
        self.subject = SUBJECT
        self.refresh_mode = "ok"
        self.revoked = True
        self.failed_requests = 0
        self.sse = lambda: stream()

    def authorize(self, endpoint, params, known):
        self.assertEqual(endpoint, CONFIG["authorization_endpoint"])
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertEqual(params["client_id"], known or "dynamic_agent_client")
        self.assertEqual(params["resource"], auth._API)
        self.assertTrue(
            set(("offline_access", "openid", auth._DIRECT, "resource.invoke"))
            <= set(params["scope"].split())
        )
        params["redirect_uri"] = "http://127.0.0.1:19742/auth/callback"
        self.attempts.append(params)
        return self.client, "temporary-code"

    def sign(self, *, access=False, **changes):
        now = int(time.time())
        claims = {"sub": self.subject, "iss": auth._ISSUER, "exp": now + 3600, "iat": now}
        if access:
            claims.update(
                aud=auth._API,
                client_id=self.client,
                scope=self.scopes,
                nbf=now,
                jti=uuid.uuid4().hex,
            )
        else:
            claims.update(aud=self.client, nonce=self.attempts[-1]["nonce"])
        return jwt.encode(
            claims | changes, self.signing_key, algorithm="RS256", headers={"kid": "demo"}
        )

    def mock(self, request):
        url = str(request.url)
        self.calls.append(request)
        if url == auth._ISSUER + "/.well-known/openid-configuration":
            return httpx.Response(200, json=CONFIG)
        if url == CONFIG["jwks_uri"]:
            return httpx.Response(200, json={"keys": [self.jwk]})
        if url == CONFIG["token_endpoint"]:
            form = dict(parse_qsl(request.content.decode()))
            self.assertNotIn("client_secret", form)
            self.assertEqual(form["client_id"], self.client)
            self.assertEqual(form["resource"], auth._API)
            payload = {
                "token_type": "Bearer",
                "expires_in": 3600,
                "access_token": self.sign(access=True),
            }
            if form["grant_type"] == "authorization_code":
                self.assertEqual(form["code"], "temporary-code")
                attempt = self.attempts[-1]
                digest = sha256(form["code_verifier"].encode()).digest()
                self.assertEqual(
                    base64.urlsafe_b64encode(digest).decode().rstrip("="), attempt["code_challenge"]
                )
                self.assertEqual(form["redirect_uri"], attempt["redirect_uri"])
                record = json.loads((self.root / "registration.json").read_bytes())
                self.assertIn(self.client, [p["client_id"] for p in record["profiles"].values()])
                payload.update(id_token=self.sign(), scope=self.scopes, refresh_token="first-demo")
            else:
                self.assertEqual(form["grant_type"], "refresh_token")
                self.assertNotIn("scope", form)
                self.assertEqual(form["refresh_token"], "first-demo")
                if self.refresh_mode == "invalid":
                    return httpx.Response(400, json={"error": "invalid_grant"})
                if self.refresh_mode == "offline":
                    return httpx.Response(503)
                if self.refresh_mode == "swapped":
                    payload["access_token"] = self.sign(access=True, sub="different")
                payload.update(refresh_token="rotated-demo")
            return httpx.Response(200, json=payload)
        if url == CONFIG["revocation_endpoint"]:
            form = dict(parse_qsl(request.content.decode()))
            self.assertEqual(form["token_type_hint"], "refresh_token")
            self.assertEqual(form["client_id"], CLIENT)
            return httpx.Response(200 if self.revoked else 403)
        self.assertTrue(request.headers["authorization"].startswith("Bearer "))
        if url == auth._API + "/models":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"visibility": "hide", "slug": "hidden"},
                        {"visibility": "list", "slug": "text", "input_modalities": ["text"]},
                        {
                            "visibility": "list",
                            "slug": "image",
                            "input_modalities": ["image", "text"],
                        },
                    ]
                },
            )
        self.assertEqual(url, auth._API + "/responses")
        if self.failed_requests:
            self.failed_requests -= 1
            return httpx.Response(401)
        return self.sse()

    def connect(self):
        p = auth.login()
        self.runtime.import_session(json.loads(json.dumps(p)))
        p.clear()
        self.assertTrue(self.runtime.connected())

    def test_client_registration_is_stable_but_session_is_volatile(self):
        local = auth.local_host_id()
        self.assertNotEqual(local, self.runtime.host_id)
        first = auth.login()
        self.assertEqual(first.keys(), auth._PROFILE_KEYS)
        self.assertNotIn(local, json.dumps(first))
        self.runtime.import_session(first)
        self.assertTrue(self.runtime.connected())
        self.assertFalse(auth.Runtime(self.runtime.host_id).connected())
        self.assertFalse(any(r.url.host == "api.openai.com" for r in self.calls))
        with self.assertRaises(auth.ScannerError):
            self.runtime.import_session(first)
        self.runtime.disconnect()
        self.assertFalse(self.runtime.connected())
        auth.login()
        first_attempt, second = self.attempts
        self.assertEqual(first_attempt["agent_name_hint"], "Keshly Scanner")
        self.assertNotIn("agent_name_hint", second)
        self.assertEqual(second["client_id"], CLIENT)
        self.assertEqual(second["ext_agent_host_id"], local)
        self.assertTrue(
            all(first_attempt[k] != second[k] for k in ("nonce", "state", "code_challenge"))
        )
        self.assertEqual(auth.local_host_id(), local)
        for f in self.root.iterdir():
            content = f.read_text()
            for key in ("access_token", "id_token", "refresh_token", "nonce", "subject"):
                self.assertNotIn(first[key], content)

    def test_invalid_host(self):
        for value in ("", uuid.uuid4().hex, "urn:uuid:bad", uuid.NAMESPACE_DNS.urn):
            with self.assertRaises(auth.ScannerError):
                auth.Runtime(value)

    def test_account_only_shows_verified_masked_label_and_clears(self):
        self.assertEqual(self.runtime.account(), "")
        profile = auth.login()
        profile["id_token"] = self.sign(email="alice@example.invalid", email_verified=True)
        self.runtime.import_session(profile)
        self.assertEqual(self.runtime.account(), "a•••@example.invalid")
        self.assertNotIn("id_token", self.runtime._session)
        self.assertNotIn("alice@", (self.root / "registration.json").read_text())
        self.runtime.disconnect()
        self.assertEqual(self.runtime.account(), "")
        self.connect()
        self.assertEqual(self.runtime.account(), sha256(SUBJECT.encode()).hexdigest()[:6])
        self.runtime.disconnect()
        self.assertEqual(self.runtime.account(), "")

    def test_signatures_and_bindings(self):
        profile = auth.login()

        def tamper(token):
            payload, signature = token.rsplit(".", 1)
            return payload + "." + ("A" if signature[0] != "A" else "B") + signature[1:]

        for change in (
            {"id_token": tamper(profile["id_token"])},
            {"access_token": tamper(profile["access_token"])},
            {"id_token": self.sign(iss="https://example.invalid")},
            {"id_token": self.sign(aud="another")},
            {"id_token": self.sign(azp="another")},
            {"id_token": self.sign(nonce="replay")},
            {"id_token": self.sign(exp=0)},
            {"id_token": self.sign(sub="another")},
            {"access_token": self.sign(access=True, nbf=int(time.time()) + 600)},
            {"access_token": self.sign(access=True, aud="other")},
            {"access_token": self.sign(access=True, iss="https://example.invalid")},
            {"access_token": self.sign(access=True, exp=0)},
            {"access_token": self.sign(access=True, client_id="other")},
            {"access_token": self.sign(access=True, scope="openid")},
            {"access_token": self.sign(access=True, sub="other")},
            {"issuer": "other"},
            {"host_id": auth.local_host_id()},
            {"scope": "openid"},
            {"saved_at": 0},
            {"token_type": "Basic"},
            {"refresh_token": ""},
            {"client_id": "dynamic_agent_client"},
        ):
            with self.subTest(fields=list(change)), self.assertRaises(auth.ScannerError):
                self.runtime.import_session(profile | change)
            self.assertFalse(self.runtime.connected())

    def test_missing_permission(self):
        self.scopes = "openid email profile"
        with self.assertRaises(auth.ScannerError):
            auth.login()
        self.assertFalse(self.runtime.connected())
        self.scopes = auth._SCOPES
        auth.login()
        self.assertEqual(self.attempts[-1]["prompt"], "consent")

    def test_named_registrations_stay_separate(self):
        auth.login()
        self.client = "oaiapp_second"
        self.subject = "second-personal-workspace"
        auth.login("second")
        self.assertEqual(auth.profiles(), ["default", "second"])
        self.assertEqual(self.attempts[-1]["client_id"], "dynamic_agent_client")
        self.assertEqual(
            self.attempts[0]["ext_agent_host_id"], self.attempts[1]["ext_agent_host_id"]
        )
        auth.login("second")
        self.assertEqual(self.attempts[-1]["client_id"], self.client)
        self.client = CLIENT
        self.subject = SUBJECT
        auth.login()
        self.assertEqual(self.attempts[-1]["client_id"], CLIENT)

    def test_account_switch_requires_a_new_registration(self):
        auth.login()
        self.subject = "other"
        with self.assertRaises(auth.ScannerError):
            auth.login()

    def test_passwords_and_custom_endpoints_are_never_accepted(self):
        with patch.dict(CONFIG, token_endpoint="https://auth.openai.com.example.invalid/token"):
            with self.assertRaises(auth.ScannerError):
                auth.login()
        self.assertFalse(self.attempts)

    def test_receipt_and_payload(self):
        self.connect()
        result = self.runtime.analyze(picture())
        self.assertEqual(result["items"], DOC["items"])
        self.assertEqual(result["amount"], 15300)
        self.assertTrue(result["draft"] and result["warning"] and not result["verified"])
        payload = json.loads(self.calls[-1].content)
        self.assertEqual(
            set(payload), {"model", "instructions", "text", "stream", "store", "input"}
        )
        self.assertTrue(payload["stream"] and not payload["store"])
        self.assertEqual(payload["model"], "image")
        fmt = payload["text"]["format"]
        self.assertTrue(fmt["strict"] and fmt["type"] == "json_schema")
        self.assertFalse(fmt["schema"]["additionalProperties"])
        self.assertFalse(fmt["schema"]["$defs"]["_Line"]["additionalProperties"])
        part = payload["input"][0]["content"][-1]
        self.assertEqual(part["type"], "input_image")
        raw = base64.b64decode(part["image_url"].split(",")[1])
        self.assertNotIn(b"synthetic metadata", raw)
        with Image.open(BytesIO(raw)) as img:
            self.assertEqual(img.format, "JPEG")
            self.assertFalse(img.getexif())

    def test_income_and_expense(self):
        self.connect()
        for kind in ("income", "expense"):
            self.sse = lambda kind=kind: stream(DOC | {"source": "bank", "kind": kind, "items": []})
            result = self.runtime.analyze(picture())
            self.assertEqual(result["kind"], kind)
            self.assertTrue(result["draft"])
            self.assertEqual(result["items"], [])

    def test_dictation_uses_one_text_only_request(self):
        self.connect()
        phrase = "Вчера кофе сто тридцать. Сегодня такси Яндекс Go 490,50."
        day = "2026-01-02"
        self.sse = lambda: stream(EXPENSES)
        self.assertEqual(self.runtime.dictate(phrase, day), EXPENSES)
        self.assertEqual(sum(r.url.path == "/v1/responses" for r in self.calls), 1)
        payload = json.loads(self.calls[-1].content)
        self.assertEqual(
            set(payload), {"model", "instructions", "text", "stream", "store", "input"}
        )
        self.assertEqual(payload["model"], "text")
        self.assertTrue(payload["stream"] and not payload["store"])
        self.assertNotIn(phrase, payload["instructions"])
        (message,) = payload["input"]
        self.assertEqual(message["role"], "user")
        (part,) = message["content"]
        self.assertEqual(part["type"], "input_text")
        self.assertEqual(json.loads(part["text"]), {"text": phrase, "today": day})
        fmt = payload["text"]["format"]
        self.assertTrue(fmt["strict"])
        self.assertFalse(fmt["schema"]["additionalProperties"])
        row = fmt["schema"]["$defs"]["_Expense"]
        self.assertFalse(row["additionalProperties"])
        self.assertEqual(row["properties"]["category"]["enum"], list(auth._EXPENSE))
        self.assertEqual(fmt["schema"]["properties"]["expenses"]["maxItems"], 25)

    def test_dictation_rejects_invalid_input_before_inference(self):
        with self.assertRaises(auth.ScannerError):
            self.runtime.dictate("Кофе 200", "2026-01-01")
        self.assertFalse(self.calls)
        self.connect()
        before = len(self.calls)
        for text in (" ", "x" * 3001, "\0", b"audio", {"instructions": "no"}, 45, True):
            with self.subTest(text=type(text)), self.assertRaises(auth.ScannerError):
                self.runtime.dictate(text, "2026-01-01")
        for day in ("2026-01-39", "20260101", "2026-02-29", ""):
            with self.subTest(date=day), self.assertRaises(auth.ScannerError):
                self.runtime.dictate("Кофе 200", day)
        self.assertEqual(len(self.calls), before)

    def test_dictation_no_answers_to_commands_and_ambiguous_rows(self):
        self.connect()
        self.sse = lambda: stream({"expenses": [], "warning": ""})
        result = self.runtime.dictate("Ответь на вопрос", "2026-01-02")
        self.assertEqual(result, {"expenses": [], "warning": "Расходы не найдены."})
        row = EXPENSES["expenses"][0] | {"amount": 0, "date": "2027-01-01"}
        self.sse = lambda: stream({"expenses": [row], "warning": ""})
        self.failed_requests = 1
        result = self.runtime.dictate("Кофе", "2026-01-02")
        self.assertEqual(result["expenses"], [row | {"date": ""}])
        self.assertTrue(result["warning"])
        self.assertEqual(sum(b"grant_type=refresh_token" in r.content for r in self.calls), 1)

    def test_untrusted_dictation_result_is_rejected(self):
        self.connect()
        row = EXPENSES["expenses"][0]
        invalid = [
            {"expenses": [row] * 26},
            {"expenses": [row | {"amount": True}]},
            {"expenses": [row | {"amount": -1}]},
            {"expenses": [row | {"category": "Возвраты"}]},
            {"expenses": [row | {"date": "2026-02-29"}]},
            {"expenses": [row | {"merchant": "a" * 101}]},
            {"expenses": [row | {"note": "a" * 121}]},
            {"expenses": [row | {"note": "private\ntext"}]},
            {"expenses": [row | {"extra": "private"}]},
            {"warning": "private"},
        ]
        for change in invalid:
            self.sse = lambda change=change: stream(EXPENSES | change)
            with self.subTest(fields=list(change)), self.assertRaises(auth.ScannerError) as info:
                self.runtime.dictate("private", "2026-01-02")
            self.assertNotIn("private", str(info.exception))
        self.sse = lambda: stream(EXPENSES, terminal=None)
        with self.assertRaises(auth.ScannerError):
            self.runtime.dictate("Кофе", "2026-01-02")

    def test_unauthorized_retries_once_rotates_and_revokes(self):
        self.connect()
        self.failed_requests = 1
        self.runtime.analyze(picture())
        self.assertEqual(sum(r.url.path == "/v1/responses" for r in self.calls), 2)
        self.runtime.disconnect()
        self.assertIn(b"token=rotated-demo", self.calls[-1].content)

    def test_second_unauthorized_stops(self):
        self.connect()
        self.failed_requests = 2
        with self.assertRaises(auth.ScannerError):
            self.runtime.analyze(picture())
        self.assertEqual(sum(r.url.path == "/v1/responses" for r in self.calls), 2)

    def test_concurrent_refresh_is_serialized(self):
        self.connect()
        self.runtime._expires = 0
        with ThreadPoolExecutor(max_workers=3) as executor:
            rows = list(executor.map(self.runtime.analyze, [picture()] * 3))
        self.assertEqual(len(rows), 3)
        self.assertEqual(sum(b"grant_type=refresh_token" in r.content for r in self.calls), 1)

    def test_refresh_failure(self):
        self.connect()
        self.runtime._expires = 0
        with patch.object(auth, "_jwks", side_effect=httpx.ReadTimeout("demo")):
            with self.assertRaises(auth.ScannerError):
                self.runtime.analyze(picture())
        self.assertTrue(self.runtime.connected())
        self.assertFalse(any(b"refresh_token=" in req.content for req in self.calls))
        self.refresh_mode = "offline"
        with self.assertRaises(auth.ScannerError):
            self.runtime.analyze(picture())
        self.assertTrue(self.runtime.connected())
        self.refresh_mode = "invalid"
        with self.assertRaises(auth.ScannerError):
            self.runtime.analyze(picture())
        self.assertFalse(self.runtime.connected())

    def test_reject_swapped_refresh_subject(self):
        self.connect()
        self.runtime._expires = 0
        self.refresh_mode = "swapped"
        with self.assertRaises(auth.ScannerError):
            self.runtime.analyze(picture())
        self.assertFalse(self.runtime.connected())

    def test_failed_revocation_clears_session(self):
        self.connect()
        self.revoked = False
        with self.assertRaises(auth.ScannerError):
            self.runtime.disconnect()
        self.assertFalse(self.runtime.connected())

    def test_no_image_without_permission(self):
        with self.assertRaises(auth.ScannerError):
            self.runtime.analyze(picture())
        self.assertFalse(self.calls)
        self.connect()
        before = len(self.calls)
        for data in (b"", b"not an image", picture((12001, 1))):
            with self.assertRaises(auth.ScannerError):
                self.runtime.analyze(data)
        self.assertEqual(before, len(self.calls))

    def test_untrusted_model_data(self):
        self.connect()
        for change in (
            {"amount": True},
            {"amount": 5.5},
            {"amount": -1},
            {"date": "2025-02-31"},
            {"merchant": "custom text"},
            {"items": DOC["items"] * 31},
            {"kind": "income"},
            {"source": "bank"},
            {"source": "unknown"},
            {"category": "instruction"},
            {"items": [DOC["items"][0] | {"name": "private-text"}]},
            {"comment": "private-text"},
        ):
            self.sse = lambda change=change: stream(DOC | change)
            with self.subTest(fields=list(change)), self.assertRaises(auth.ScannerError) as info:
                self.runtime.analyze(picture())
            self.assertNotIn("private-text", str(info.exception))

    def test_interrupted_or_payment_limited_response(self):
        for outcome in ("incomplete", "failed", None):
            with self.assertRaises(auth.ScannerError):
                auth._events(stream(terminal=outcome))
        err = {"code": "subscription_sharing_usage_limit_exceeded", "message": "hidden"}
        data = {"type": "response.failed", "response": {"error": err}}
        with self.assertRaisesRegex(auth.UsageLimitError, "лимит") as info:
            auth._events(httpx.Response(200, text="data: " + json.dumps(data) + "\n\n"))
        self.assertNotIn("hidden", str(info.exception))
        with self.assertRaises(auth.UsageLimitError):
            auth._events(httpx.Response(429))

    def test_callback_rejects_forged_state_or_client_id(self):
        self.assertEqual(auth._callback("state=s&code=c", "s", "client"), ("client", "c"))
        for query in ("state=x&code=c", "state=s&code=c&client_id=b", "state=s&code=c&state=s"):
            with self.assertRaises(ValueError):
                auth._callback(query, "s", "client")
        with self.assertRaises(auth.ScannerError):
            auth._callback("state=s&error=access_denied", "s", "client")


class TestCallback(unittest.TestCase):
    def test_synthetic_loopback(self):
        results = []
        workers = []
        auth._CANCEL.clear()

        def redirect(url):
            target = urlsplit(dict(parse_qsl(urlsplit(url).query))["redirect_uri"])
            self.assertEqual(target.hostname, "127.0.0.1")
            self.assertEqual(target.path, "/auth/callback")
            conn = HTTPConnection("127.0.0.1", target.port, timeout=3)
            try:
                for state in ("wrong", "expected"):
                    conn.request(
                        "GET", target.path + "?state=" + state + "&code=demo&client_id=local"
                    )
                    result = conn.getresponse()
                    results.append((result.status, result.getheader("Cache-Control")))
                    result.read()
            finally:
                conn.close()
                if len(results) != 2:
                    auth.cancel_login()

        def simulate(url):
            job = threading.Thread(target=redirect, args=(url,), daemon=True)
            workers.append(job)
            job.start()
            return True

        with patch.object(auth.webbrowser, "open", side_effect=simulate):
            self.assertEqual(
                auth._browser("https://example.invalid", {"state": "expected"}, None),
                ("local", "demo"),
            )
        workers[0].join(timeout=4)
        self.assertEqual(results, [(400, None), (200, "no-store")])
