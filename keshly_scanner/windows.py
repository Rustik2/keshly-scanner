"""Windows entry point. The connection check never obtains an authorization code."""

import ctypes
import ssl
import sys

import certifi

from . import auth
from .window import launch


def check(server, *, online):
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            return 10
        if not context.get_ca_certs():
            return 11
    except Exception:
        return 12
    if not online:
        return 0
    try:
        with auth._http() as client:
            # An empty code must be rejected. This never initiates a sign-in.
            response = client.post(server + "/api/scanner/pair-info", json={"code": ""})
            if response.status_code != 403 or "detail" not in response.json():
                return 20
    except Exception:
        return 21
    try:
        with auth._http() as client:
            if not auth._jwks(client, auth._metadata(client)):
                return 30
    except Exception:
        return 31
    return 0


def main(server):
    if sys.argv[1:] in (["--check-tls"], ["--check"]):
        return check(server, online=sys.argv[1] == "--check")
    try:
        launch(server)
    except (auth.ScannerError, OSError):
        ctypes.windll.user32.MessageBoxW(
            0,
            "Не удалось открыть окно. Проверьте браузер и повторите попытку.",
            "Keshly Scanner",
            16,
        )
        return 1
    return 0
