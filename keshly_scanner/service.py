"""Single-owner Unix socket service. No TCP listener, request logs or on-disk tokens."""

import base64
import hmac
import json
import os
import re
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn

if os.name == "posix":
    from socketserver import UnixStreamServer
else:
    UnixStreamServer = object  # Protocol tests also run on Windows.

from nacl.public import PrivateKey, SealedBox

from . import socket_path
from .auth import DictationInput, Runtime, ScannerError, UsageLimitError

LIMIT = 10 * 1024 * 1024
DICTATION_LIMIT = 40 * 1024  # Includes JSON escaping of up to 3000 Unicode characters.


class Service:
    def __init__(self, runtime, secret):
        if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", secret):
            raise ValueError("Set an independent SCANNER_SECRET (at least 32 random bytes).")
        self.expected = f"Bearer {secret}".encode()
        self.runtime = runtime
        self.guard = threading.RLock()
        self.key = PrivateKey.generate()
        self.allowed = False
        self.generation = 0
        self.busy = threading.Lock()

    def dispatch(self, method, path, bearer, data):
        if not hmac.compare_digest(bearer, self.expected):
            return 401, {}
        if method == "POST" and path in ("/scan", "/dictate"):
            return self.scan(data, dictation=path == "/dictate")
        with self.guard:
            if (method, path) == ("GET", "/status"):
                public = base64.b64encode(bytes(self.key.public_key)).decode()
                active = self.allowed and self.runtime.connected()
                return 200, {
                    "connected": active,
                    "dictation": True,
                    "key": public,
                    "account": self.runtime.account() if active else "",
                }
            if (method, path) == ("POST", "/session"):
                return self.accept(data)
            if (method, path) == ("DELETE", "/session"):
                self.allowed = False
                self.generation += 1
                self.key = PrivateKey.generate()
                try:
                    self.runtime.disconnect()
                    revoked = True
                except ScannerError:
                    revoked = False
                return 200, {"connected": False, "revoked": revoked}
        return 404, {}

    def accept(self, data):
        if self.runtime.connected():
            return 423, {}
        profile = None
        try:
            packet = json.loads(data)
            if set(packet) != {"box", "consent"} or packet["consent"] is not True:
                return 403, {}
            encoded = packet["box"]
            if not isinstance(encoded, str) or len(encoded) > 32768:
                return 400, {}
            raw = SealedBox(self.key).decrypt(base64.b64decode(encoded, validate=True))
            self.key = PrivateKey.generate()
            payload = json.loads(raw)
            if set(payload) != {"profile", "at", "purpose"} or payload["purpose"] != "scanner-v1":
                return 400, {}
            if type(payload["at"]) is not int or not -30 <= time.time() - payload["at"] < 120:
                return 403, {}
            profile = payload["profile"]
            if not isinstance(profile, dict):
                return 400, {}
            self.runtime.import_session(profile)
            self.generation += 1
            self.allowed = True
            return 200, {"connected": True}
        except Exception:
            return 400, {}
        finally:
            if isinstance(profile, dict):
                profile.clear()

    def scan(self, data, *, dictation=False):
        if not 0 < len(data) <= (DICTATION_LIMIT if dictation else LIMIT):
            return 413, {}
        if not self.busy.acquire(blocking=False):
            return 503, {}
        try:
            with self.guard:
                if not self.allowed or not self.runtime.connected():
                    return 409, {}
                version = self.generation
            try:
                if dictation:
                    try:
                        packet = DictationInput.model_validate_json(data)
                    except ValueError:
                        return 400, {}
                    result = self.runtime.dictate(packet.text, packet.today)
                else:
                    result = self.runtime.analyze(data)
            except UsageLimitError:
                return 429, {"limited": True}
            except ScannerError:
                return (422 if self.runtime.connected() else 409), {}
            with self.guard:
                if self.generation != version or not self.allowed:
                    return 409, {}
                return 200, result
        finally:
            self.busy.release()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *args):
        pass

    def answer(self, status, body):
        data = json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code, *args):
        self.answer(code, {})

    def handle_request(self):
        service = self.server.service
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not hmac.compare_digest(headers[0].encode(), service.expected):
            return self.answer(401, {})
        sizes = self.headers.get_all("Content-Length", ["0"])
        if (
            len(sizes) != 1
            or self.headers.get("Transfer-Encoding") is not None
            or not re.fullmatch("[0-9]{1,8}", sizes[0])
        ):
            return self.answer(400, {})
        length = int(sizes[0])
        maximum = {"/scan": LIMIT, "/dictate": DICTATION_LIMIT}.get(self.path, 33792)
        if length > maximum:
            return self.answer(413, {})
        data = self.rfile.read(length)
        if len(data) != length:
            return self.answer(400, {})
        try:
            result = service.dispatch(self.command, self.path, headers[0].encode(), data)
        except Exception:
            result = (500, {})
        self.answer(*result)

    do_GET = do_DELETE = do_POST = handle_request


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def handle_error(self, *args):
        pass


def run():
    if os.name != "posix":
        raise RuntimeError("The service needs Unix sockets. Use scan or pair on Windows.")
    os.umask(0o077)
    runtime = Runtime(os.environ["SCANNER_HOST_ID"])
    service = Service(runtime, os.environ["SCANNER_SECRET"])
    path = socket_path()
    folder = path.parent.stat()
    if folder.st_uid != os.getuid() or stat.S_IMODE(folder.st_mode) != 0o700:
        raise RuntimeError("Use a private socket directory owned by the service user (0700).")
    if path.is_socket():
        path.unlink()
    with Server(str(path), Handler) as server:
        server.service = service
        server.serve_forever()


if __name__ == "__main__":
    run()
