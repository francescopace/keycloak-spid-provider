"""Verify that the wrapper rejects a bad distribution before unpacking it."""

import os
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


class BadDistribution(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"This is not the pinned Maven distribution.")


with tempfile.TemporaryDirectory() as home, HTTPServer(("127.0.0.1", 0), BadDistribution) as server:
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        env = {k: os.environ[k] for k in ("PATH", "JAVA_HOME") if k in os.environ}
        env.update(HOME=home, MAVEN_USER_HOME=home, MVNW_REPOURL=f"http://127.0.0.1:{server.server_port}")
        run = subprocess.run(
            ["./mvnw", "--version"],
            cwd=Path(__file__).resolve().parents[1],
            env=env,
            capture_output=True,
            check=False,
            timeout=30,
        )
        if run.returncode == 0 or b"Failed to validate Maven distribution SHA-256" not in run.stderr:
            raise SystemExit("Expected the wrapper to reject a mismatched SHA-256 checksum")
    finally:
        server.shutdown()
print("OK  Maven distribution checksum enforced")
