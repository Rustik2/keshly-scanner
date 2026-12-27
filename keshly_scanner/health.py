"""Exit code only. Never print the status or credentials."""

import os
import sys

import httpx

from . import socket_path


def healthy():
    try:
        transport = httpx.HTTPTransport(uds=str(socket_path()), trust_env=False)
        with httpx.Client(transport=transport, trust_env=False, timeout=4) as client:
            reply = client.get(
                "http://scanner/status",
                headers={"Authorization": "Bearer " + os.environ["SCANNER_SECRET"]},
            )
            return reply.status_code == 200 and type(reply.json()["connected"]) is bool
    except Exception:
        return False


if __name__ == "__main__":
    sys.exit(0 if healthy() else 1)
