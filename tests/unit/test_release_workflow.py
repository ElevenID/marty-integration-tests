from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_release_checksum_does_not_include_its_incomplete_output() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "find . -type f ! -name SHA256SUMS" in workflow
    assert "> ../SHA256SUMS" in workflow
    assert "mv ../SHA256SUMS SHA256SUMS" in workflow
    assert "--bundle SHA256SUMS.sigstore.json SHA256SUMS" in workflow
    assert "xargs -0 sha256sum > SHA256SUMS" not in workflow


def test_release_is_created_once_without_upsert_or_draft_adoption() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    assert "Reject any existing release" in workflow
    assert "python scripts/check_release_absent.py" in workflow
    assert "--actions-write-token" in workflow
    assert "softprops/action-gh-release" not in workflow
    assert "gh release edit" not in workflow
    assert 'gh release create "$GITHUB_REF_NAME" --verify-tag --target "$GITHUB_SHA"' in workflow
    assert "--generate-notes --latest release-assets/*" in workflow


def test_release_lineage_is_checked_before_install_and_rechecked_immediately_before_publish() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    command = (
        'python scripts/check_release_lineage.py --repository "$GITHUB_REPOSITORY" '
        '--tag "$GITHUB_REF_NAME" --expected-commit "$GITHUB_SHA"'
    )

    assert workflow.count(command) == 4
    first_gate = workflow.index("- name: Bind release tag to protected main")
    dependency_install = workflow.index("- name: Install uv without a tag-scoped dependency cache")
    attestation = workflow.index("- uses: actions/attest-build-provenance@")
    final_gate = workflow.index("- name: Revalidate release tag lineage before publication")
    publication = workflow.index("- name: Publish complete immutable release")

    assert first_gate < dependency_install
    assert attestation < final_gate < publication
    assert workflow[final_gate:publication].rstrip().endswith(command)
    assert workflow[publication:].index("python scripts/check_release_absent.py") < workflow[publication:].index(
        "gh release create"
    )


def test_all_official_lanes_and_release_environment_remain_required() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = workflow["jobs"]
    assert jobs["verify-source"]["permissions"] == {"contents": "write"}
    assert jobs["verify-source"]["environment"] == "release"
    assert jobs["official-interoperability"]["needs"] == "verify-source"
    assert jobs["official-interoperability"]["with"]["lane"] == "all"
    assert jobs["official-interoperability"]["with"]["collect_only"] is True
    assert jobs["official-interoperability"]["uses"] == "./.github/workflows/official-interoperability.yml"
    gate = jobs["released-official-gate"]
    assert gate["needs"] == ["verify-source", "official-interoperability"]
    assert gate["permissions"] == {"contents": "read", "actions": "read", "attestations": "read"}
    assert jobs["release"]["needs"] == ["verify-source", "official-interoperability", "released-official-gate"]
    assert jobs["release"]["environment"] == "release"
    assert workflow["concurrency"]["cancel-in-progress"] is False
    for name in ("verify-source", "release"):
        checkout = next(s for s in jobs[name]["steps"] if s.get("uses", "").startswith("actions/checkout@"))
        assert checkout["with"]["persist-credentials"] is False


def test_released_gate_authenticates_same_run_and_signs_its_receipt() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    gate = workflow["jobs"]["released-official-gate"]
    steps = gate["steps"]
    source = next(s for s in steps if s.get("name") == "Authenticate the exact product gate source on protected main")
    assert "merge-base --is-ancestor" in source["run"]
    assert "select(.protected == true) | .commit.sha" in source["run"]
    stack = next(s for s in steps if s.get("name") == "Verify the reviewed signed stack release")
    assert "official_stack_release.py materialize" in stack["run"]
    build = next(s for s in steps if s.get("name") == "Build the locked public-dependency product gate")
    assert "cargo build --locked" in build["run"]
    download = next(s for s in steps if s.get("name") == "Download all seven original same-run summaries")
    assert 'official-${lane}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}' in download["run"]
    qualify = next(s for s in steps if s.get("name") == "Qualify unchanged official results and automated verifier evidence")
    assert "--prepare-released" in qualify["run"] and "--automated-released" in qualify["run"]
    assert '"$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"' in qualify["run"]
    assert "official-release-gate.json" in qualify["run"]
    release = workflow["jobs"]["release"]["steps"]
    receipt = next(s for s in release if s.get("with", {}).get("name", "").startswith("official-released-gate-"))
    sign = next(i for i, s in enumerate(release) if s.get("name") == "Sign and checksum release artifacts")
    assert release.index(receipt) < sign


def test_owned_fixture_workflow_is_main_only_and_uses_release_environment() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release-preflight.yml").read_text())
    job = workflow["jobs"]["release-lookup-probe"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert job["environment"] == "release"
    assert job["permissions"] == {"contents": "write"}
    assert job["timeout-minutes"] == 10
    script = next(s["run"] for s in job["steps"] if "probe_release_lookup.py" in s.get("run", ""))
    assert '--fixture-tag "$FIXTURE_TAG"' in script
    assert not any("gh release create" in s.get("run", "") for s in job["steps"])


def test_release_caller_can_delegate_every_permission_requested_by_official_suite() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    reusable = yaml.safe_load((ROOT / ".github/workflows/official-interoperability.yml").read_text())
    caller = workflow["jobs"]["official-interoperability"]["permissions"]
    levels = {"none": 0, "read": 1, "write": 2}
    for scope, level in reusable["permissions"].items():
        assert levels[caller.get(scope, "none")] >= levels[level], f"caller cannot delegate {scope}: {level}"
    assert caller["actions"] == "read"
