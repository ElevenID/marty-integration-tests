import subprocess
from pathlib import Path

import pytest


TOKEN_ERROR = (
    'failed to authorize: failed to fetch oauth token: unexpected status from POST request '
    'to https://auth.docker.io/token: '
)


@pytest.mark.parametrize(
    ("errors", "expected_delays", "code"),
    [
        ([""], [], 0),
        (["TLS handshake timeout", ""], [15], 0),
        (["TLS handshake timeout"] * 3, [15, 45], 1),
        ([TOKEN_ERROR + "504 Gateway Timeout", TOKEN_ERROR + "500 Internal Server Error", ""], [15, 45], 0),
        ([TOKEN_ERROR + "504 Gateway Timeout"] * 3, [15, 45], 1),
        ([TOKEN_ERROR + "401 Unauthorized"], [], 1),
        (["manifest unknown"], [], 1),
    ],
)
def test_pull_retries_only_transient_registry_failures(
    monkeypatch: pytest.MonkeyPatch, errors: list[str], expected_delays: list[int], code: int
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import pull_oidf_runner_images as pull

    results = iter(errors)
    delays = []

    def run(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        assert options == {"stderr": subprocess.PIPE, "text": True, "check": False}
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
