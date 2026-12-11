"""Fetch the digest-pinned OIDF runner images before starting the disposable stack."""

import subprocess
import sys
import time
from pathlib import Path

from docker_context import DOCKER_HUB_TOKEN_UNAVAILABLE, docker_command


def main() -> int:
    overlay = Path(__file__).resolve().parents[1] / "conformance" / "oidf-runner-prebuilt.compose.yml"
    command = docker_command(["compose", "--file", str(overlay), "pull", "--policy", "missing"])
    for delay in (15, 45, None):
        result = subprocess.run(command, stderr=subprocess.PIPE, text=True, check=False)
        if result.returncode == 0:
            return 0
        print(result.stderr, file=sys.stderr)
        if delay is None or not (
            "TLS handshake timeout" in result.stderr or DOCKER_HUB_TOKEN_UNAVAILABLE.search(result.stderr)
        ):
            break
        time.sleep(delay)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
