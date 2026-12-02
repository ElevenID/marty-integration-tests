"""Fetch the digest-pinned OIDF runner images before starting the disposable stack."""

import subprocess
import sys
import time
from pathlib import Path

from docker_context import docker_command


def main() -> int:
    overlay = Path(__file__).resolve().parents[1] / "conformance" / "oidf-runner-prebuilt.compose.yml"
    command = docker_command(["compose", "--file", str(overlay), "pull", "--policy", "missing"])
    for delay in (2, 4, 0):
        result = subprocess.run(command, stderr=subprocess.PIPE, text=True, check=False)
        if result.returncode == 0:
            return 0
        print(result.stderr, file=sys.stderr)
        if not delay or "TLS handshake timeout" not in result.stderr:
            return result.returncode
        time.sleep(delay)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
