import subprocess

import pytest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import pull_oidf_runner_images as pull


@pytest.mark.parametrize(
    ("errors", "expected_delays", "code"),
    [
        ([""], [], 0),
        (["TLS handshake timeout", ""], [2], 0),
        (["TLS handshake timeout"] * 3, [2, 4], 1),
        (["manifest unknown"], [], 1),
    ],
)
def test_pull_retries_only_transient_tls_failures(monkeypatch, errors, expected_delays, code):
    results = iter(errors)
    delays = []

    def run(command, **kwargs):
        assert command[-3:] == ["pull", "--policy", "missing"]
        assert command[-4].endswith("oidf-runner-prebuilt.compose.yml")
        message = next(results)
        return subprocess.CompletedProcess(command, int(bool(message)), stderr=message)

    monkeypatch.setattr(pull, "docker_command", lambda args: ["docker", *args])
    monkeypatch.setattr(pull.subprocess, "run", run)
    monkeypatch.setattr(pull.time, "sleep", delays.append)
    assert pull.main() == code
    assert delays == expected_delays
    assert next(results, None) is None
