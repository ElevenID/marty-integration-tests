"""Tests for the separate EUDI reference Compose launcher."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("eudi_reference_compose", ROOT / "scripts" / "eudi_reference_compose.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load EUDI reference Compose launcher")
launcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(launcher)


def test_launcher_requires_an_exact_marty_project() -> None:
    with pytest.raises(SystemExit, match="MARTY_CONFORMANCE_PROJECT"):
        launcher.main(["--", "ps"])


def test_launcher_rejects_an_unscoped_eudi_project() -> None:
    with pytest.raises(SystemExit, match="eudi-reference"):
        launcher.main(["--marty-project", "marty-conformance-run1", "--project", "default", "--", "ps"])


def test_launcher_rejects_a_nonconformance_marty_project() -> None:
    with pytest.raises(SystemExit, match="isolated marty-conformance"):
        launcher.main(["--marty-project", "production", "--", "ps"])


def test_launcher_rejects_generated_material_on_a_remote_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EUDI_TEST_MATERIAL_MODE", "generated")
    monkeypatch.setattr(launcher, "docker_endpoint_is_local", lambda: False)
    with pytest.raises(SystemExit, match="remote Docker context"):
        launcher.main(["--marty-project", "marty-conformance-run1", "--", "ps"])


def test_launcher_uses_only_the_existing_marty_tls_bridge(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict]] = []
    monkeypatch.setattr(launcher, "docker_endpoint_is_local", lambda: True)

    monkeypatch.setattr(
        launcher,
        "docker_command",
        lambda arguments: ["docker", "--context", "conformance-vm", *arguments],
    )

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(launcher.subprocess, "run", fake_run)
    assert (
        launcher.main(
            [
                "--marty-project",
                "marty-conformance-run1",
                "--project",
                "eudi-reference-run1",
                "--",
                "up",
                "--detach",
            ]
        )
        == 0
    )

    assert calls[0][0] == [
        "docker",
        "--context",
        "conformance-vm",
        "network",
        "inspect",
        "marty-conformance-run1_oidf-runner",
    ]
    assert calls[1][0][:8] == [
        "docker",
        "--context",
        "conformance-vm",
        "compose",
        "--project-name",
        "eudi-reference-run1",
        "--file",
        str(launcher.COMPOSE),
    ]
    assert calls[1][1]["env"]["OIDF_MARTY_BRIDGE_NETWORK"] == "marty-conformance-run1_oidf-runner"


def test_launcher_requires_explicit_roots_for_remote_external_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launcher, "docker_endpoint_is_local", lambda: False)

    with pytest.raises(SystemExit, match="EUDI_CONFORMANCE_CONFIG_ROOT"):
        launcher.main(["--marty-project", "marty-conformance-run1", "--", "ps"])

@pytest.mark.parametrize("operation", ["prepare-verifier", "down"])
def test_private_startup_and_local_cleanup_do_not_require_marty_bridge(monkeypatch, operation):
    calls = []
    monkeypatch.setattr(launcher, "docker_endpoint_is_local", lambda: True)
    monkeypatch.setattr(launcher, "docker_command", lambda arguments: ["docker", *arguments])

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(launcher.subprocess, "run", fake_run)
    assert launcher.main(["--marty-project", "marty-conformance-run1", "--", operation]) == 0
    assert len(calls) == 1 and calls[0][1] == "compose"
    if operation == "prepare-verifier":
        assert calls[0][-3:] == ["up", "--detach", "eudi-verifier-tls"]
    else:
        assert calls[0][-1:] == ["down"]


def test_remote_verifier_preparation_is_refused(monkeypatch):
    monkeypatch.setattr(launcher, "docker_endpoint_is_local", lambda: False)
    with pytest.raises(SystemExit, match="requires local Docker"):
        launcher.main(["--marty-project", "marty-conformance-run1", "--", "prepare-verifier"])
