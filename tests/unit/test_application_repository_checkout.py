from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "resolve_application_repository", ROOT / "scripts/resolve_application_repository.py"
)
assert SPEC is not None
assert SPEC.loader is not None
resolver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(resolver)


def repository(name: str) -> dict[str, object]:
    return {"id": 1140864197, "full_name": name, "owner": {"login": "ElevenID"}, "archived": False}


@pytest.mark.parametrize("name", ["ElevenID/marty-ui", "ElevenID/application"])
def test_resolve_current_checkout_name(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    api = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(repository(name))))
    monkeypatch.setattr(resolver.subprocess, "run", api)
    assert resolver.resolve_application_repository() == name
    assert api.call_args.args == (["gh", "api", "--hostname", "github.com", "repositories/1140864197"],)


@pytest.mark.parametrize(
    "changes",
    [
        {"id": 999},
        {"owner": {"login": "unapproved"}},
        {"full_name": "ElevenID/replacement"},
        {"archived": True},
        {"archived": None},
    ],
)
def test_refuse_unapproved_checkout_identity(monkeypatch: pytest.MonkeyPatch, changes: dict[str, object]) -> None:
    payload = repository("ElevenID/application") | changes
    monkeypatch.setattr(
        resolver.subprocess, "run", Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(payload)))
    )
    with pytest.raises(ValueError, match="application repository"):
        resolver.resolve_application_repository()


@pytest.mark.parametrize(
    ("name", "ref"),
    [
        ("official-interoperability.yml", "3ff1328d163f2dca38e369f17bda77b6334808eb"),
        ("public-tenant-boundary.yml", "3ff1328d163f2dca38e369f17bda77b6334808eb"),
        ("release.yml", "${{ env.PRODUCT_GATE_SHA }}"),
    ],
)
def test_pinned_checkout_uses_resolved_repository(name: str, ref: str) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
    steps = next(
        job["steps"]
        for job in workflow["jobs"].values()
        if any(step.get("id") == "application-checkout" for step in job.get("steps", []))
    )
    select = next(step for step in steps if step.get("id") == "application-checkout")
    checkout = next(step for step in steps if step.get("with", {}).get("ref") == ref)
    assert steps.index(select) < steps.index(checkout)
    assert select.get("if") == checkout.get("if")
    assert "python scripts/resolve_application_repository.py" in select["run"]
    assert checkout["with"]["repository"] == "${{ steps.application-checkout.outputs.repository }}"
    if name == "release.yml":
        lineage = next(
            step for step in steps if step.get("name") == "Authenticate the exact product gate source on protected main"
        )
        assert lineage["env"]["APPLICATION_REPOSITORY"] == checkout["with"]["repository"]
        assert "repos/$APPLICATION_REPOSITORY/branches/main" in lineage["run"]
        assert "select(.protected == true)" in lineage["run"]
        assert "merge-base --is-ancestor" in lineage["run"]
