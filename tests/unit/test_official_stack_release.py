from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("official_stack_release", ROOT / "scripts" / "official_stack_release.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load official stack release helper")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def write_pin(path: Path, *, digest: str = "sha256:" + "a" * 64) -> dict[str, str]:
    value = {
        "schema": release.PIN_SCHEMA,
        "state": "ready",
        "repository": release.REPOSITORY,
        "release_tag": "v1.2.3",
        "manifest_asset": release.ASSET,
        "manifest_sha256": digest,
        "marty_commit": "b" * 40,
        "marty_checkout_commit": "b" * 40,
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    return value


def stack_bytes() -> bytes:
    def wheel_component(name: str, repository: str, asset: str) -> dict[str, object]:
        return {
            "name": name,
            "repository": repository,
            "commit": "b" * 40,
            "artifacts": [
                {
                    "type": "python",
                    "uri": f"https://github.com/{repository}/releases/download/v0.1.0/{asset}.whl",
                    "digest": "sha256:" + "d" * 64,
                }
            ],
        }

    return (
        json.dumps(
            {
                "schema": "marty.stack/v1",
                "release": "marty-ui@1.2.3",
                "components": [
                    {
                        "name": "marty-ui",
                        "repository": "ElevenID/marty-ui",
                        "commit": "b" * 40,
                        "artifacts": [
                            {
                                "type": "oci",
                                "uri": "ghcr.io/elevenid/marty-ui-oss/ui",
                                "digest": "sha256:" + "c" * 64,
                            },
                            {
                                "type": "oci",
                                "uri": "ghcr.io/elevenid/marty-ui-oss/services",
                                "digest": "sha256:" + "c" * 64,
                            },
                            {
                                "type": "oci",
                                "uri": "ghcr.io/elevenid/marty-ui-oss/migrations",
                                "digest": "sha256:" + "c" * 64,
                            },
                        ],
                    },
                    wheel_component("marty-core-python", "ElevenID/marty-core", "marty_rs"),
                    wheel_component(
                        "marty-verification-python",
                        "ElevenID/marty-core",
                        "marty_verification_py",
                    ),
                    wheel_component("marty-iso18013-python", "ElevenID/marty-core", "marty_iso18013"),
                    wheel_component("marty-common", "ElevenID/Marty", "marty_common"),
                ],
            },
            sort_keys=True,
        )
        + "\n"
    ).encode()


def candidate_manifest(tmp_path: Path) -> Path:
    value = json.loads(stack_bytes())
    for name in ("openbao-didcomm", "keycloak"):
        value["components"][0]["artifacts"].append({
            "type": "oci", "uri": f"ghcr.io/elevenid/marty-ui-oss/{name}",
            "digest": "sha256:" + "e" * 64,
        })
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def candidate_arguments(manifest: Path, output: Path) -> dict:
    return {"tag": "v1.2.3", "source_sha": "b" * 40,
            "manifest_sha256": release.file_sha256(manifest), "output_dir": output}


def test_candidate_binds_signed_producer_and_preserves_unpublished_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = candidate_manifest(tmp_path)
    output = tmp_path / "stack"
    calls = []
    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    monkeypatch.setattr(release.subprocess, "run", lambda command, **kwargs: calls.append((command, kwargs)))
    metadata = release.materialize_candidate(manifest, **candidate_arguments(manifest, output))
    assert calls == [([
        "gh", "attestation", "verify", str(manifest), "--repo", "ElevenID/marty-ui",
        "--signer-workflow", "ElevenID/marty-ui/.github/workflows/cd.yml",
        "--source-digest", "b" * 40, "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners",
    ], {"check": True})]
    assert (output / "stack-manifest.json").read_bytes() == manifest.read_bytes()
    assert (output / "SHA256SUMS").read_text().split()[0] == release.file_sha256(manifest)[7:]
    assert metadata["manifest_path"] == str((output / "stack-manifest.json").resolve())
    assert metadata["qualification_context"] == "PRE_PUBLICATION_CANDIDATE"
    assert metadata["published_release"] is False
    assert len(metadata["images"]) == 5


@pytest.mark.parametrize(("field", "value"), [
    ("tag", "latest"), ("tag", "v1.2.4"),
    ("source_sha", "main"), ("source_sha", "a" * 40),
    ("manifest_sha256", "sha256:" + "f" * 64),
])
def test_candidate_rejects_wrong_independent_identity_before_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: str,
) -> None:
    manifest = candidate_manifest(tmp_path)
    arguments = candidate_arguments(manifest, tmp_path / "stack")
    arguments[field] = value
    monkeypatch.setattr(release, "require_gh", lambda: pytest.fail("must reject before attestation"))
    with pytest.raises(ValueError, match="candidate requires|expected|digest mismatch"):
        release.materialize_candidate(manifest, **arguments)
    assert not arguments["output_dir"].exists()


def test_renamed_candidate_matches_both_manifest_and_workflow_signer(tmp_path, monkeypatch):
    renamed = "ElevenID/application"
    manifest = candidate_manifest(tmp_path)
    calls = []
    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    monkeypatch.setattr(release.subprocess, "run", lambda command, **kwargs: calls.append(command))
    output = tmp_path / "stack"
    with pytest.raises(ValueError, match="component from ElevenID/application"):
        release.materialize_candidate(
            manifest, **candidate_arguments(manifest, output), producer_repository=renamed,
        )
    assert calls == []
    value = json.loads(manifest.read_bytes())
    value["components"][0]["repository"] = renamed
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported candidate producer"):
        release.materialize_candidate(
            manifest, **candidate_arguments(manifest, output), producer_repository="outside/application",
        )
    assert calls == []
    result = release.materialize_candidate(
        manifest, **candidate_arguments(manifest, output), producer_repository=renamed,
    )
    assert result["repository"] == renamed
    assert result["stack_release"] == "marty-ui@1.2.3"
    assert f"{renamed}/.github/workflows/cd.yml" in calls[0]
    assert calls[0][calls[0].index("--repo") + 1] == renamed


def test_candidate_rejects_historical_stack_without_kms_roles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = tmp_path / "candidate.json"
    manifest.write_bytes(stack_bytes())
    monkeypatch.setattr(release, "require_gh", lambda: pytest.fail("must reject missing KMS roles"))
    with pytest.raises(ValueError, match="expected exactly one image.*openbao-didcomm"):
        release.materialize_candidate(manifest, **candidate_arguments(manifest, tmp_path / "stack"))


def test_candidate_attestation_failure_cannot_emit_materialized_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = candidate_manifest(tmp_path)
    output = tmp_path / "stack"
    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    def reject(command: list[str], *, check: bool) -> None:
        assert check
        raise subprocess.CalledProcessError(1, command)
    monkeypatch.setattr(release.subprocess, "run", reject)
    with pytest.raises(subprocess.CalledProcessError):
        release.materialize_candidate(manifest, **candidate_arguments(manifest, output))
    assert not output.exists()


def test_candidate_rejects_changed_subject_during_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = candidate_manifest(tmp_path)
    output = tmp_path / "stack"
    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    def replace_subject(_command: list[str], *, check: bool) -> None:
        assert check
        manifest.write_bytes(manifest.read_bytes() + b" ")
    monkeypatch.setattr(release.subprocess, "run", replace_subject)
    with pytest.raises(ValueError, match="digest mismatch"):
        release.materialize_candidate(manifest, **candidate_arguments(manifest, output))
    assert not output.exists()


def test_privileged_workflow_uses_only_repository_reviewed_pin(tmp_path: Path) -> None:
    write_pin_path = tmp_path / "pin.json"
    write_pin(write_pin_path)
    pin = release.load_pin(write_pin_path)
    assert release.resolve_pin(pin) == pin


def test_awaiting_release_pin_cannot_execute_without_reviewed_digest(tmp_path: Path) -> None:
    path = tmp_path / "pin.json"
    value = write_pin(path)
    value.update({"state": "awaiting_release", "manifest_sha256": None})
    path.write_text(json.dumps(value), encoding="utf-8")
    pin = release.load_pin(path)
    with pytest.raises(ValueError, match="awaiting the signed v1.2.3 release"):
        release.resolve_pin(pin)


def test_stack_manifest_records_exact_commit_and_digest_image(tmp_path: Path) -> None:
    content = stack_bytes()
    manifest = tmp_path / "stack-manifest.json"
    manifest.write_bytes(content)
    pin_path = tmp_path / "pin.json"
    pin = write_pin(pin_path, digest=f"sha256:{sha256(content).hexdigest()}")
    metadata = release.validate_stack_manifest(manifest, pin)
    assert metadata["marty_commit"] == "b" * 40
    assert metadata["images"][0]["reference"].endswith("@sha256:" + "c" * 64)


def test_stack_manifest_rejects_commit_outside_reviewed_pin(tmp_path: Path) -> None:
    content = stack_bytes()
    manifest = tmp_path / "stack-manifest.json"
    manifest.write_bytes(content)
    pin_path = tmp_path / "pin.json"
    pin = write_pin(pin_path, digest=f"sha256:{sha256(content).hexdigest()}")
    pin["marty_commit"] = "c" * 40
    with pytest.raises(ValueError, match="expected"):
        release.validate_stack_manifest(manifest, pin)


def test_stack_manifest_rejects_stack_that_cannot_render_required_python_inputs(tmp_path: Path) -> None:
    value = json.loads(stack_bytes())
    value["components"] = [
        component for component in value["components"] if component["name"] != "marty-verification-python"
    ]
    manifest = tmp_path / "stack-manifest.json"
    manifest.write_text(json.dumps(value), encoding="utf-8")
    pin = write_pin(tmp_path / "pin.json", digest=release.file_sha256(manifest))
    with pytest.raises(ValueError, match="cannot render.*marty-verification-python"):
        release.validate_stack_manifest(manifest, pin)


@pytest.mark.parametrize(
    "workflow",
    ["official-interoperability.yml", "public-tenant-boundary.yml"],
)
def test_privileged_workflow_checkout_is_the_literal_reviewed_commit(workflow: str) -> None:
    pin = release.load_pin()
    content = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
    assert f"ref: {pin['marty_checkout_commit']}" in content
    assert "steps.stack.outputs.marty_commit" not in content
    assert "steps.stack.outputs.marty_checkout_commit" not in content


def test_stack_manifest_rejects_mutable_oci_uri(tmp_path: Path) -> None:
    value = json.loads(stack_bytes())
    value["components"][0]["artifacts"][0]["uri"] += ":latest"
    manifest = tmp_path / "stack-manifest.json"
    manifest.write_text(json.dumps(value), encoding="utf-8")
    pin = write_pin(tmp_path / "pin.json", digest=release.file_sha256(manifest))
    with pytest.raises(ValueError, match="immutable registry path"):
        release.validate_stack_manifest(manifest, pin)


@pytest.mark.parametrize(("producer", "repository"), [
    ("ElevenID/marty-ui", "ElevenID/marty-ui"),
    ("ElevenID/application", "ElevenID/application"),
    ("ElevenID/marty-ui", "ElevenID/application"),
])
def test_download_checks_reviewed_digest_and_signer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, producer: str, repository: str,
) -> None:
    stack = json.loads(stack_bytes())
    stack["components"][0]["repository"] = producer
    content = json.dumps(stack).encode()
    pin_path = tmp_path / "pin.json"
    pin = write_pin(pin_path, digest=f"sha256:{sha256(content).hexdigest()}")
    pin["repository"] = producer
    pin_path.write_text(json.dumps(pin), encoding="utf-8")
    reviewed = release.resolve_pin(release.load_pin(pin_path))
    output = tmp_path / "download"
    calls: list[list[str]] = []

    def fake_run(command: list[str], *, check: bool, cwd: str | None = None) -> object:
        assert check
        calls.append(command)
        if command[1:3] == ["release", "download"]:
            assert command[command.index("--repo") + 1] == repository
            if "SHA256SUMS" in command:
                (output / "SHA256SUMS").write_text(
                    f"{sha256(content).hexdigest()}  stack-manifest.json\n", encoding="utf-8"
                )
            else:
                (output / "stack-manifest.json").write_bytes(content)
        if command[1:3] == ["attestation", "download"]:
            assert cwd is not None
            assert command[command.index("--repo") + 1] == repository
            separator = "-" if sys.platform == "win32" else ":"
            (Path(cwd) / f"sha256{separator}{sha256(content).hexdigest()}.jsonl").touch()
        if command[1:3] == ["attestation", "verify"]:
            assert command[command.index("--repo") + 1] == producer
            assert command[command.index("--signer-workflow") + 1] == f"{producer}/.github/workflows/cd.yml"
            assert command[command.index("--source-digest") + 1] == pin["marty_commit"]
            if producer != repository:
                assert Path(command[command.index("--bundle") + 1]).is_file()
            else:
                assert "--bundle" not in command
        return object()

    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    monkeypatch.setattr(release, "resolve_application_repository", lambda: repository)
    monkeypatch.setattr(release.subprocess, "run", fake_run)
    manifest = release.download_and_attest(reviewed, output)
    assert release.validate_stack_manifest(manifest, reviewed)["repository"] == producer
    expected = [["release", "download"], ["attestation", "verify"], ["release", "download"]]
    if producer != repository:
        expected.insert(1, ["attestation", "download"])
    assert [call[1:3] for call in calls] == expected


def test_bad_download_is_deleted_and_never_attested(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pin = write_pin(tmp_path / "pin.json")
    output = tmp_path / "download"
    calls: list[list[str]] = []

    def fake_run(command: list[str], *, check: bool) -> object:
        assert check
        calls.append(command)
        output.mkdir(parents=True, exist_ok=True)
        (output / "stack-manifest.json").write_text("tampered", encoding="utf-8")
        return object()

    monkeypatch.setattr(release, "require_gh", lambda: "gh")
    monkeypatch.setattr(release, "resolve_application_repository", lambda: "ElevenID/marty-ui")
    monkeypatch.setattr(release.subprocess, "run", fake_run)
    with pytest.raises(ValueError, match="expected"):
        release.download_and_attest(pin, output)
    assert len(calls) == 1
    assert not (output / "stack-manifest.json").exists()


def test_current_reviewed_stack_checkout_matches_manifest_provenance() -> None:
    # A future approved history rewrite must qualify distinct commits explicitly.
    pin = release.load_pin()
    assert pin["repository"] == "ElevenID/marty-ui"
    assert pin["marty_checkout_commit"] == pin["marty_commit"]


def image_acquisition_metadata() -> dict:
    return {
        "schema": release.MATERIAL_SCHEMA,
        "images": [
            {"repository": release.REPOSITORY, "reference": f"ghcr.io/elevenid/{name}@sha256:{hexdigest}"}
            for name, hexdigest in (("services", "a" * 64), ("migrations", "b" * 64))
        ],
    }


def test_attested_stack_images_overlap_and_keep_verify_before_pull(monkeypatch: pytest.MonkeyPatch) -> None:
    from threading import Barrier

    metadata = image_acquisition_metadata()
    both_attestations = Barrier(2)
    calls = {item["reference"]: [] for item in metadata["images"]}

    def run(command: list[str], *, check: bool, **kwargs) -> subprocess.CompletedProcess:
        assert check
        if command[0] == "gh":
            reference = command[3].removeprefix("oci://")
            assert command == ["gh", "attestation", "verify", f"oci://{reference}", "--repo", release.REPOSITORY]
            calls[reference].append("verify")
            both_attestations.wait(timeout=10)
            assert kwargs == {"stderr": subprocess.PIPE, "text": True, "timeout": 90}
            return subprocess.CompletedProcess(command, 0, stderr="")
        reference = command[2]
        assert command == ["docker", "pull", reference]
        calls[reference].append("pull")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(release.subprocess, "run", run)
    release.pull_attested_images(metadata)
    assert all(steps == ["verify", "pull"] for steps in calls.values())


def test_attestation_failure_prevents_the_matching_image_pull(monkeypatch: pytest.MonkeyPatch) -> None:
    metadata = image_acquisition_metadata()
    refused = metadata["images"][0]["reference"]
    pulled = []
    rejected = []

    def run(command: list[str], *, check: bool, **kwargs) -> subprocess.CompletedProcess:
        assert check
        if command[0] == "gh" and command[3] == f"oci://{refused}":
            rejected.append(command)
            raise subprocess.CalledProcessError(1, command, stderr="Error: signature verification failed\n")
        if command[0] == "docker":
            pulled.append(command[2])
        return subprocess.CompletedProcess(command, 0, stderr="")

    monkeypatch.setattr(release.subprocess, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        release.pull_attested_images(metadata)
    assert refused not in pulled
    assert len(rejected) == 1


@pytest.mark.parametrize("failures", [1, 3])
def test_only_verifier_initialization_can_retry(monkeypatch: pytest.MonkeyPatch, failures: int) -> None:
    metadata = image_acquisition_metadata()
    metadata["images"] = metadata["images"][:1]
    reference = metadata["images"][0]["reference"]
    verify = ["gh", "attestation", "verify", f"oci://{reference}", "--repo", release.REPOSITORY]
    pull = ["docker", "pull", reference]
    commands = []
    delays = []

    def run(command: list[str], *, check: bool, **kwargs) -> subprocess.CompletedProcess:
        commands.append(command)
        assert check
        if command == verify and len(commands) <= failures:
            raise subprocess.CalledProcessError(
                1, command, stderr=release.PUBLIC_VERIFIER_UNAVAILABLE + "\n",
            )
        return subprocess.CompletedProcess(command, 0, stderr="")

    monkeypatch.setattr(release.subprocess, "run", run)
    monkeypatch.setattr(release.time, "sleep", delays.append)
    if failures == 3:
        with pytest.raises(subprocess.CalledProcessError):
            release.pull_attested_images(metadata)
        assert commands == [verify, verify, verify]
        assert delays == [1, 2]
    else:
        release.pull_attested_images(metadata)
        assert commands == [verify, verify, pull]
        assert delays == [1]


def test_malformed_image_is_rejected_before_any_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    metadata = image_acquisition_metadata()
    metadata["images"][-1]["reference"] = "ghcr.io/elevenid/migrations:latest"
    monkeypatch.setattr(release.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("unexpected external call"))
    with pytest.raises(ValueError, match="digest-pinned"):
        release.pull_attested_images(metadata)


@pytest.mark.parametrize("filename", ["official-interoperability.yml", "public-tenant-boundary.yml"])
def test_official_workflows_acquire_digests_before_consumer_setup(filename: str) -> None:
    workflow = (ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
    command = "python scripts/official_stack_release.py pull-attested-images --metadata work/stack/stack-metadata.json"
    assert workflow.count(command) == 1
    assert workflow.index(command) < workflow.index("python scripts/render_stack_env.py")
