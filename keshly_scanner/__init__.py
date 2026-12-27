"""Single-user purchase scanner."""

import os
from pathlib import Path


def socket_path() -> Path:
    """Only the two private sockets used during an upgrade are valid."""
    name = os.environ.get("SCANNER_SOCKET_NAME", "scanner.sock")
    if name not in ("scanner.sock", "scanner-v2.sock"):
        raise ValueError("Invalid SCANNER_SOCKET_NAME")
    return Path("/run/scanner") / name
