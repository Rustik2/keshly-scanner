"""Build a personal, single-server Windows launcher. Never commit its output."""

import argparse
import os
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

from keshly_scanner.pair import origin


def build():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=origin, help="Your personal HTTPS origin")
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Run this build on Windows.")
    destination = args.dist.resolve()
    root = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="build-keshly-") as tmp:
        entry = Path(tmp, "launch.py")
        entry.write_text(
            f"from keshly_scanner.windows import main\nraise SystemExit(main({args.server!r}))\n",
            encoding="utf8",
        )
        command = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--log-level",
            "WARN",
            "--windowed",
            "--onefile",
            "--noupx",
            "--noconfirm",
            "--name",
            "KeshlyScanner",
            "--paths",
            str(root),
            "--distpath",
            str(destination),
            "--workpath",
            tmp,
            "--specpath",
            tmp,
        ]
        # This Python distribution consults a distrust list next to ssl.py when
        # creating *any* TLS context. Include it unchanged if present.
        extra = Path(ssl.__file__).with_name("codex-rejected-cas.pem")
        if extra.is_file():
            command.extend(["--add-data", f"{extra}{os.pathsep}."])
        subprocess.run([*command, str(entry)], check=True)
    subprocess.run([str(destination / "KeshlyScanner.exe"), "--check-tls"], check=True)


if __name__ == "__main__":
    build()
