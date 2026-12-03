from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "credentials_verifier_artifact",
    ROOT / "scripts" / "credentials_verifier_artifact.py",
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load credentials verifier artifact helper")
artifact = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(artifact)


def valid_pin() -> dict[str, object]:
    return {
        "schema": artifact.PIN_SCHEMA,
        "state": "ready",
        "repository": artifact.EXPECTED_REPOSITORY,
        "release_tag": "v1.2.3",
        "version": "1.2.3",
        "commit": "a" * 40,
        "source_ref": "refs/heads/main",
        "image": {
            "uri": artifact.EXPECTED_IMAGE_URI,
            "digest": "sha256:" + "b" * 64,
        },
        "sbom": {
            "asset": "marty-credentials-verification.spdx.json",
            "digest": "sha256:" + "c" * 64,
        },
    }


def valid_rust_pin() -> dict[str, object]:
    return {
        "schema": artifact.RUST_PIN_SCHEMA,
        "state": "ready",
        "repository": artifact.RUST_REPOSITORY,
        "release_tag": "v1.2.3",
        "version": "1.2.3",
        "commit": "a" * 40,
        "source_ref": "refs/tags/v1.2.3",
        "image": {
            "uri": artifact.RUST_IMAGE_URI,
            "digest": "sha256:" + "b" * 64,
        },
        "sbom": {
            "asset": "marty-ui-services-sbom.cdx.json",
            "digest": "sha256:" + "c" * 64,
        },
    }


def valid_candidate_pin() -> dict[str, object]:
    commit = "a" * 40
    return {
        "schema": artifact.CANDIDATE_PIN_SCHEMA,
        "state": "candidate",
        "repository": artifact.RUST_REPOSITORY,
        "version": f"0.0.0-candidate.{commit[:12]}",
        "commit": commit,
        "source_ref": "refs/heads/main",
        "run": {
            "repository": artifact.RUST_REPOSITORY,
            "workflow": artifact.CANDIDATE_BUILD_WORKFLOW,
            "id": "123456789",
            "attempt": 1,
        },
        "archive": {
            "asset": "marty-ui-services.oci.tar",
            "digest": "sha256:" + "d" * 64,
        },
        "image": {
            "uri": artifact.RUST_IMAGE_URI,
            "digest": "sha256:" + "b" * 64,
            "config_digest": "sha256:" + "e" * 64,
            "archive_tag": "candidate-" + commit,
        },
        "sbom": {
            "asset": "marty-ui-services-sbom.cdx.json",
            "digest": "sha256:" + "c" * 64,
        },
        "metadata": {
            "asset": "marty-ui-services-build-metadata.json",
            "digest": "sha256:" + "1" * 64,
        },
        "provenance": {
            "asset": "marty-ui-services-provenance.json",
            "digest": "sha256:" + "f" * 64,
        },
    }


def valid_transaction_pin() -> dict[str, object]:
    return {
        "schema": artifact.TRANSACTION_PIN_SCHEMA,
        "state": "transaction",
        "repository": artifact.RUST_REPOSITORY,
        "transaction_id": "1" * 64,
        "version": "1.2.4",
        "commit": "a" * 40,
        "source_ref": "refs/heads/main",
        "image": {
            "uri": artifact.RUST_IMAGE_URI,
            "digest": "sha256:" + "b" * 64,
        },
        "sbom": {
            "asset": "marty-ui-services-sbom.cdx.json",
            "digest": "sha256:" + "c" * 64,
        },
    }


def known_ineligible_failure() -> dict[str, object]:
    return {
        "id": artifact.KNOWN_INELIGIBLE_FAILURE_ID,
        "message": artifact.KNOWN_INELIGIBLE_FAILURE_MESSAGE,
    }


def write_pin(path: Path, value: dict[str, object] | None = None) -> Path:
    path.write_text(json.dumps(value or valid_pin()), encoding="utf-8")
    return path


def valid_sbom() -> dict[str, object]:
    return {
        "spdxVersion": "SPDX-2.3",
        "name": artifact.EXPECTED_IMAGE_URI,
        "packages": [
            {
                "name": artifact.EXPECTED_IMAGE_URI,
                "versionInfo": "sha256:" + "b" * 64,
            },
            {"name": "marty-rs", "versionInfo": "0.1.46"},
            {"name": "marty-verification-py", "versionInfo": "0.1.46"},
        ],
    }


def valid_rust_sbom(pin: dict[str, object] | None = None) -> dict[str, object]:
    pin = pin or valid_rust_pin()
    root_ref = "urn:elevenid:services-image"
    component_ref = "pkg:cargo/marty-verification@1"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "syft", "version": "1.0"}]},
            "component": {
                "type": "container",
                "name": artifact.RUST_IMAGE_URI,
                "version": pin["image"]["digest"],  # type: ignore[index]
                "bom-ref": root_ref,
            },
            "properties": [
                {
                    "name": "syft:image:labels:org.opencontainers.image.source",
                    "value": f"https://github.com/{pin['repository']}",
                },
                {
                    "name": "syft:image:labels:org.opencontainers.image.revision",
                    "value": pin["commit"],
                },
                {
                    "name": "syft:image:labels:org.opencontainers.image.version",
                    "value": pin["version"],
                },
            ],
        },
        "components": [{"type": "library", "name": "marty-verification", "bom-ref": component_ref}],
        "dependencies": [{"ref": root_ref, "dependsOn": [component_ref]}],
    }


def test_repository_pin_is_ready_exact_and_immutable(tmp_path: Path) -> None:
    pin = artifact.load_pin(write_pin(tmp_path / "pin.json"))

    assert artifact.image_reference(pin) == (artifact.EXPECTED_IMAGE_URI + "@sha256:" + "b" * 64)
    assert pin["release_tag"] == "v1.2.3"
    assert pin["commit"] == "a" * 40


def test_default_pin_preserves_oracle_and_stale_rust_candidate_is_ineligible() -> None:
    oracle = artifact.load_pin()

    assert artifact.DEFAULT_PIN.name == "credentials-verifier-oracle.json"
    assert oracle["release_tag"] == "v0.1.71"
    assert oracle["commit"] == "94f19ad369e7e41883f2aa3d77656ce561bb6534"
    assert oracle["image"]["digest"] == ("sha256:fcec33e259c2d7856606f434e5c9830e392e820a548ab7a6ff4bd4afb3395b3b")

    with pytest.raises(ValueError, match="artifact pin must be ready"):
        artifact.load_pin(ROOT / "config" / "credentials-verifier-under-test.json")

    rejected = artifact.load_pin(
        ROOT / "config" / "credentials-verifier-under-test.json",
        expected_state="ineligible",
    )
    assert rejected["release_tag"] == "v1.1.208"
    assert rejected["commit"] == "7c8fa31500acd8f2ec589781232c444fe81dd22e"
    assert rejected["expected_failure"] == known_ineligible_failure()


def test_ineligible_pin_still_validates_every_immutable_coordinate(tmp_path: Path) -> None:
    pin = valid_rust_pin()
    pin["state"] = "ineligible"
    pin["expected_failure"] = known_ineligible_failure()
    pin["image"]["digest"] = "mutable"  # type: ignore[index]

    with pytest.raises(ValueError, match="image digest"):
        artifact.load_pin(
            write_pin(tmp_path / "rejected.json", pin),
            expected_state="ineligible",
        )


def test_workflow_runs_oracle_and_exact_known_negative_control() -> None:
    workflow = (ROOT / ".github" / "workflows" / "credentials-verifier-artifact.yml").read_text(encoding="utf-8")

    assert "pin: config/credentials-verifier-oracle.json" in workflow
    assert "pin: config/credentials-verifier-under-test.json" in workflow
    assert "state: ineligible" in workflow
    assert "mode: expected-failure" in workflow
    assert 'validate-pin --pin "$PIN_FILE" --state "$PIN_STATE"' in workflow
    assert "run-expected-failure" in workflow
    assert "compare-evidence" in workflow
    assert "fetch-depth: 0" in workflow
    assert workflow.count('--pin "$PIN_FILE"') == 4


def test_workflow_does_not_execute_a_pre_kms_published_transaction() -> None:
    workflow = (ROOT / ".github" / "workflows" / "credentials-verifier-artifact.yml").read_text(encoding="utf-8")
    assert "pin: config/credentials-verifier-released-transaction.json" not in workflow
    assert "mode: transaction" not in workflow
    assert "credentials_verifier_artifact.py run-transaction" not in workflow
    assert '--source-ref "${{ steps.artifact.outputs.source_ref }}"' in workflow
    comparison = workflow.split("  compare-language-neutral-evidence:", 1)[1].split("  candidate-containerd-load:", 1)[
        0
    ]
    assert "fetch-depth: 0" in comparison
    assert "compare-evidence" in comparison
    assert "credentials-verifier-comparison.json" in comparison
    assert "credentials-verifier-published-comparison.json" not in comparison


def test_workflow_runs_candidate_archive_load_on_pinned_containerd() -> None:
    workflow = (ROOT / ".github" / "workflows" / "credentials-verifier-artifact.yml").read_text(encoding="utf-8")

    assert "candidate-containerd-load:" in workflow
    assert "name: Candidate containerd load contract" in workflow
    assert 'RUN_CANDIDATE_DOCKER_TESTS: "true"' in workflow
    assert workflow.count("docker/setup-docker-action@3f1ab1ab0e29231562e4db4ca600c1a49653bac6") == 1
    assert "version: v29.7.2" in workflow
    assert '"containerd-snapshotter": true' in workflow
    assert "test_candidate_archive_real_containerd_rejects_preexisting_wrong_literal_tag" in workflow
    assert "test_candidate_archive_disposable_containerd_load_contract" in workflow


def test_sbom_is_bound_to_pinned_image_and_native_packages(tmp_path: Path) -> None:
    path = tmp_path / "verification.spdx.json"
    path.write_text(json.dumps(valid_sbom()), encoding="utf-8")

    value = artifact.validate_sbom(path, valid_pin())

    assert value["name"] == artifact.EXPECTED_IMAGE_URI


def test_rust_pin_and_cyclonedx_sbom_are_bound_to_canonical_services_image(tmp_path: Path) -> None:
    pin_path = write_pin(tmp_path / "rust-pin.json", valid_rust_pin())
    pin = artifact.load_pin(pin_path)
    sbom_path = tmp_path / "services.cdx.json"
    sbom_path.write_text(json.dumps(valid_rust_sbom()), encoding="utf-8")

    value = artifact.validate_sbom(sbom_path, pin)

    assert artifact.artifact_target(pin) is artifact.RUST_TARGET
    assert artifact.image_reference(pin) == artifact.RUST_IMAGE_URI + "@sha256:" + "b" * 64
    assert value["metadata"]["component"]["version"] == pin["image"]["digest"]


def test_transaction_pin_binds_unpublished_exact_digest_without_claiming_a_tag(tmp_path: Path) -> None:
    pin = artifact.load_pin(
        write_pin(tmp_path / "transaction.json", valid_transaction_pin()),
        expected_state="transaction",
    )

    assert "release_tag" not in pin
    assert artifact.image_reference(pin) == artifact.RUST_IMAGE_URI + "@sha256:" + "b" * 64
    assert artifact.evidence_subject(pin) == {
        "repository": artifact.RUST_REPOSITORY,
        "transaction_id": "1" * 64,
        "version": "1.2.4",
        "commit": "a" * 40,
        "source_ref": "refs/heads/main",
        "image_reference": artifact.RUST_IMAGE_URI + "@sha256:" + "b" * 64,
        "sbom_digest": "sha256:" + "c" * 64,
        "provenance_verified": True,
    }


def published_transaction_metadata(pin: dict[str, object]) -> tuple[dict, dict]:
    tag = {
        "tag": f"v{pin['version']}",
        "object": {"type": "commit", "sha": pin["commit"]},
        "message": (
            f"Release {pin['version']}\n\n"
            f"Release-Transaction: {pin['transaction_id']}\n"
            "Claim-Run: 12345\n"
            f"Source-SHA: {pin['commit']}\n"
        ),
    }
    release = {
        "id": 23456,
        "tag_name": tag["tag"],
        "draft": False,
        "prerelease": False,
        "published_at": "2026-09-04T23:00:00Z",
    }
    return tag, release


def test_static_published_pin_binds_the_qualified_v1_1_214_artifacts() -> None:
    pin = artifact.load_pin(
        ROOT / "config" / "credentials-verifier-released-transaction.json", expected_state="transaction"
    )
    assert pin["version"] == "1.1.214"
    assert pin["commit"] == "24f5d5dc0bb47d3dadb118b4dbe45191c5cf71b1"
    assert pin["transaction_id"] == "0c8e31ce15211327f2bc71ecbd53d5dc1f7911b85fba57632c26954841e09b4c"
    assert pin["image"]["digest"] == "sha256:27a5d3728ad6cf60d1402539fbcd1088f0958ef7e884c2dec6de1c4574238b80"
    assert pin["sbom"]["digest"] == "sha256:adf2edebd509411ab83dbe30d7c4e0a71cd7c84e05ca558bae90cbbf68039afe"
    assert pin["source_ref"] == "refs/heads/main"
    assert "release_tag" not in pin


@pytest.mark.parametrize("final_newline", [True, False])
def test_published_transaction_preserves_protected_main_provenance(final_newline: bool) -> None:
    pin = valid_transaction_pin()
    original = copy.deepcopy(pin)
    tag, release = published_transaction_metadata(pin)
    if not final_newline:
        tag["message"] = tag["message"].removesuffix("\n")
    artifact.validate_published_transaction_metadata(pin, tag, release)
    assert pin == original
    assert pin["source_ref"] == "refs/heads/main"
    assert "release_tag" not in pin


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda tag: tag.update(tag="v1.2.5"), "tag name changed"),
        (lambda tag: tag.update(object=None), "subject is missing"),
        (lambda tag: tag["object"].update(type="tag"), "identify a commit"),
        (lambda tag: tag["object"].update(sha="b" * 40), "commit changed"),
        (lambda tag: tag.update(message=None), "transaction binding"),
        (lambda tag: tag.update(message=tag["message"].replace("1" * 64, "2" * 64)), "transaction binding"),
        (lambda tag: tag.update(message=tag["message"].replace("a" * 40, "b" * 40)), "transaction binding"),
        (
            lambda tag: tag.update(message=tag["message"].replace("Claim-Run: 12345", "Claim-Run: 0")),
            "transaction binding",
        ),
        (lambda tag: tag.update(message=tag["message"].replace("Claim-Run: 12345\n", "")), "transaction binding"),
        (lambda tag: tag.update(message=tag["message"] + "Claim-Run: 54321\n"), "transaction binding"),
    ],
)
def test_published_transaction_rejects_changed_or_ambiguous_tag_binding(
    mutation: Callable[[dict], None], message: str
) -> None:
    pin = valid_transaction_pin()
    tag, release = published_transaction_metadata(pin)
    mutation(tag)
    with pytest.raises(ValueError, match=message):
        artifact.validate_published_transaction_metadata(pin, tag, release)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda release: release.update(tag_name="v1.2.5"), "release tag changed"),
        (lambda release: release.update(id=0), "release ID"),
        (lambda release: release.update(id=True), "release ID"),
        (lambda release: release.update(id="23456"), "release ID"),
        (lambda release: release.update(draft=True), "draft"),
        (lambda release: release.update(draft=0), "draft"),
        (lambda release: release.pop("draft"), "draft"),
        (lambda release: release.update(prerelease=True), "prerelease"),
        (lambda release: release.update(prerelease=0), "prerelease"),
        (lambda release: release.pop("prerelease"), "prerelease"),
        (lambda release: release.update(published_at=None), "timestamp is missing"),
        (lambda release: release.update(published_at="not-a-date"), "timestamp is invalid"),
        (lambda release: release.update(published_at="2026-09-04T23:00:00"), "timezone-aware"),
    ],
)
def test_published_transaction_rejects_incomplete_or_nonpublic_release(
    mutation: Callable[[dict], None], message: str
) -> None:
    pin = valid_transaction_pin()
    tag, release = published_transaction_metadata(pin)
    mutation(release)
    with pytest.raises(ValueError, match=message):
        artifact.validate_published_transaction_metadata(pin, tag, release)


@pytest.mark.parametrize("metadata", [None, [], "not-an-object"])
def test_published_transaction_rejects_nonobject_metadata(metadata: object) -> None:
    pin = valid_transaction_pin()
    tag, release = published_transaction_metadata(pin)
    with pytest.raises(ValueError, match="tag metadata must be an object"):
        artifact.validate_published_transaction_metadata(pin, metadata, release)
    with pytest.raises(ValueError, match="release metadata must be an object"):
        artifact.validate_published_transaction_metadata(pin, tag, metadata)


def test_published_transaction_validator_does_not_relax_pin_source_ref() -> None:
    pin = valid_transaction_pin()
    tag, release = published_transaction_metadata(pin)
    pin["source_ref"] = f"refs/tags/v{pin['version']}"
    with pytest.raises(ValueError, match="protected main"):
        artifact.validate_published_transaction_metadata(pin, tag, release)


def test_published_transaction_cli_validates_bounded_metadata_files(tmp_path: Path) -> None:
    pin = valid_transaction_pin()
    tag, release = published_transaction_metadata(pin)
    pin_path = write_pin(tmp_path / "pin.json", pin)
    tag_path = write_pin(tmp_path / "tag.json", tag)
    release_path = write_pin(tmp_path / "release.json", release)
    arguments = [
        "validate-published-transaction",
        "--pin",
        str(pin_path),
        "--tag-metadata",
        str(tag_path),
        "--release-metadata",
        str(release_path),
    ]
    assert artifact.main(arguments) == 0
    tag_path.write_bytes(b" " * (64 * 1024 + 1))
    with pytest.raises(ValueError, match="published tag metadata"):
        artifact.main(arguments)
    write_pin(tag_path, tag)
    release_path.write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match="published release metadata"):
        artifact.main(arguments)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda pin: pin.update(transaction_id="A" * 64), "transaction ID"),
        (lambda pin: pin.update(repository="ElevenID/website"), "repository does not match"),
        (lambda pin: pin.update(version="v1.2.4"), "stable SemVer"),
        (lambda pin: pin.update(source_ref="refs/tags/v1.2.4"), "protected main"),
        (lambda pin: pin.update(release_tag="v1.2.4"), "must not claim"),
        (lambda pin: pin.update(extra=True), "shape changed"),
    ],
)
def test_transaction_pin_rejects_mutable_or_ambiguous_identity(
    tmp_path: Path,
    mutation: Callable[[dict[str, object]], None],
    message: str,
) -> None:
    pin = valid_transaction_pin()
    mutation(pin)

    with pytest.raises(ValueError, match=message):
        artifact.load_pin(
            write_pin(tmp_path / "transaction.json", pin),
            expected_state="transaction",
        )


@pytest.mark.parametrize("repository", [None, "ElevenID/application"])
def test_create_transaction_pin_validates_and_hashes_exact_sbom_snapshot(
    tmp_path: Path, repository: str | None,
) -> None:
    sbom_path = tmp_path / "services.cdx.json"
    sbom_path.write_text(json.dumps(valid_rust_sbom(valid_transaction_pin())), encoding="utf-8")
    pin_path = tmp_path / "transaction.json"

    assert (
        artifact.main(
            [
                "create-transaction-pin",
                "--transaction-id",
                "1" * 64,
                "--version",
                "1.2.4",
                "--commit",
                "a" * 40,
                "--image-digest",
                "sha256:" + "b" * 64,
                "--sbom",
                str(sbom_path),
                "--pin",
                str(pin_path),
                *(["--repository", repository] if repository else []),
            ]
        )
        == 0
    )
    pin = artifact.load_pin(pin_path, expected_state="transaction")
    assert pin["repository"] == (repository or artifact.RUST_REPOSITORY)
    assert artifact.evidence_subject(pin)["repository"] == pin["repository"]
    assert pin["sbom"]["digest"] == artifact.file_digest(sbom_path)
    assert pin_path.read_bytes() == artifact.canonical_json(pin) + b"\n"

    invalid_sbom = valid_rust_sbom(valid_transaction_pin())
    invalid_sbom["metadata"]["component"]["version"] = "sha256:" + "0" * 64  # type: ignore[index]
    sbom_path.write_text(json.dumps(invalid_sbom), encoding="utf-8")
    with pytest.raises(ValueError, match="root is not bound"):
        artifact.create_transaction_pin(
            transaction_id="1" * 64,
            version="1.2.4",
            commit="a" * 40,
            image_digest="sha256:" + "b" * 64,
            sbom_path=sbom_path,
        )


def test_create_transaction_pin_is_idempotent_but_never_replaces_conflicting_identity(
    tmp_path: Path,
) -> None:
    sbom_path = tmp_path / "services.cdx.json"
    sbom_path.write_text(json.dumps(valid_rust_sbom(valid_transaction_pin())), encoding="utf-8")
    pin_path = tmp_path / "transaction.json"
    command = [
        "create-transaction-pin",
        "--transaction-id",
        "1" * 64,
        "--version",
        "1.2.4",
        "--commit",
        "a" * 40,
        "--image-digest",
        "sha256:" + "b" * 64,
        "--sbom",
        str(sbom_path),
        "--pin",
        str(pin_path),
    ]

    assert artifact.main(command) == 0
    original = pin_path.read_bytes()
    assert artifact.main(command) == 0
    assert pin_path.read_bytes() == original

    conflicting = copy.deepcopy(valid_transaction_pin())
    conflicting["transaction_id"] = "2" * 64
    pin_path.write_bytes(artifact.canonical_json(conflicting) + b"\n")
    before = pin_path.read_bytes()
    with pytest.raises(ValueError, match="conflicting content"):
        artifact.main(command)
    assert pin_path.read_bytes() == before


def test_failed_transaction_pin_creation_preserves_existing_destination(tmp_path: Path) -> None:
    pin_path = tmp_path / "transaction.json"
    existing = b'{"owner":"pre-existing"}\n'
    pin_path.write_bytes(existing)
    sbom_path = tmp_path / "services.cdx.json"
    invalid_sbom = valid_rust_sbom(valid_transaction_pin())
    invalid_sbom["metadata"]["component"]["version"] = "sha256:" + "0" * 64  # type: ignore[index]
    sbom_path.write_text(json.dumps(invalid_sbom), encoding="utf-8")

    with pytest.raises(ValueError, match="root is not bound"):
        artifact.main(
            [
                "create-transaction-pin",
                "--transaction-id",
                "1" * 64,
                "--version",
                "1.2.4",
                "--commit",
                "a" * 40,
                "--image-digest",
                "sha256:" + "b" * 64,
                "--sbom",
                str(sbom_path),
                "--pin",
                str(pin_path),
            ]
        )
    assert pin_path.read_bytes() == existing


def test_candidate_pin_is_non_release_and_runs_by_commit_bound_local_reference(tmp_path: Path) -> None:
    candidate = valid_candidate_pin()
    pin = artifact.load_pin(
        write_pin(tmp_path / "candidate.json", candidate),
        expected_state="candidate",
    )

    assert "release_tag" not in pin
    assert artifact.artifact_target(pin) is artifact.RUST_TARGET
    assert artifact.candidate_archive_reference(pin) == (
        artifact.CANDIDATE_LOCAL_IMAGE_REPOSITORY + ":candidate-" + "a" * 40
    )
    assert artifact.candidate_manifest_reference(pin) == (
        artifact.CANDIDATE_LOCAL_IMAGE_REPOSITORY + "@sha256:" + "b" * 64
    )
    assert artifact.image_reference(pin) == (artifact.CANDIDATE_LOCAL_IMAGE_REPOSITORY + ":verified-" + "a" * 40)
    assert artifact.evidence_subject(pin) == {
        "repository": artifact.RUST_REPOSITORY,
        "commit": "a" * 40,
        "source_ref": "refs/heads/main",
        "version": "0.0.0-candidate." + "a" * 12,
        "run": candidate["run"],
        "archive": candidate["archive"],
        "image": candidate["image"],
        "sbom": candidate["sbom"],
        "metadata": candidate["metadata"],
        "provenance": candidate["provenance"],
        "provenance_verified": True,
    }


def test_candidate_pin_rejects_oversized_regular_file_before_parse(tmp_path: Path) -> None:
    path = write_pin(tmp_path / "candidate.json", valid_candidate_pin())
    path.write_bytes(path.read_bytes() + b" " * (4 * 1024 * 1024))

    with pytest.raises(ValueError, match="artifact pin is too large"):
        artifact.load_pin(path, expected_state="candidate")


def test_pin_snapshot_rejects_unsupported_state_before_path_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "missing.json"
    original_lstat = Path.lstat

    def guarded_lstat(self: Path, *args: object, **kwargs: object) -> object:
        if self == path:
            pytest.fail("unsupported pin state touched the input path")
        return original_lstat(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "lstat", guarded_lstat)

    with pytest.raises(ValueError, match="unsupported artifact pin state"):
        artifact.load_pin_snapshot(path, expected_state="unsupported")


def test_candidate_pin_rejects_non_regular_input(tmp_path: Path) -> None:
    path = tmp_path / "candidate.json"
    path.mkdir()

    with pytest.raises(ValueError, match="artifact pin must be a regular file"):
        artifact.load_pin(path, expected_state="candidate")


def test_candidate_pin_remains_utf8_only(tmp_path: Path) -> None:
    path = tmp_path / "candidate.json"
    path.write_bytes(json.dumps(valid_candidate_pin()).encode("utf-16"))

    with pytest.raises(ValueError, match="artifact pin must be UTF-8 JSON"):
        artifact.load_pin(path, expected_state="candidate")


def test_candidate_pin_rejects_replacement_between_lstat_and_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_pin(tmp_path / "candidate.json", valid_candidate_pin())
    replacement = tmp_path / "replacement.json"
    replacement.write_bytes(path.read_bytes())
    original_open = Path.open
    replaced = False

    def replacing_open(self: Path, *args: object, **kwargs: object) -> object:
        nonlocal replaced
        if self == path and args and args[0] == "rb" and not replaced:
            replaced = True
            replacement.replace(path)
        return original_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", replacing_open)

    with pytest.raises(ValueError, match="artifact pin changed before it was read"):
        artifact.load_pin(path, expected_state="candidate")
    assert replaced


def test_candidate_pin_rejects_growth_during_bounded_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = write_pin(tmp_path / "candidate.json", valid_candidate_pin())
    original_open = Path.open
    grew = False

    class GrowingReader:
        def __init__(self, handle: object) -> None:
            self.handle = handle

        def __enter__(self) -> GrowingReader:
            return self

        def __exit__(self, *_args: object) -> None:
            self.handle.close()  # type: ignore[attr-defined]

        def fileno(self) -> int:
            return self.handle.fileno()  # type: ignore[attr-defined,no-any-return]

        def read(self, size: int = -1) -> bytes:
            nonlocal grew
            if not grew:
                grew = True
                with original_open(path, "ab") as writer:
                    writer.write(b" ")
            return self.handle.read(size)  # type: ignore[attr-defined,no-any-return]

    def growing_open(self: Path, *args: object, **kwargs: object) -> object:
        handle = original_open(self, *args, **kwargs)  # type: ignore[arg-type]
        if self == path and args and args[0] == "rb":
            return GrowingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", growing_open)

    with pytest.raises(ValueError, match="artifact pin changed while it was read"):
        artifact.load_pin(path, expected_state="candidate")
    assert grew


def test_candidate_pin_stages_exact_parsed_bytes_and_cleans_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "renamed-download.json"
    path.write_text(json.dumps(valid_candidate_pin(), indent=2) + "\n", encoding="utf-8")
    pin, raw = artifact.load_pin_snapshot(path, expected_state="candidate")
    path.write_text("{}", encoding="utf-8")
    staged_path: Path | None = None

    with artifact.stage_candidate_pin(pin, raw) as staged:
        staged_path = staged
        assert staged.name == "verification-candidate.json"
        assert staged.read_bytes() == raw

    assert staged_path is not None
    assert not staged_path.exists()


def test_candidate_pin_snapshot_cleans_after_exception(tmp_path: Path) -> None:
    path = write_pin(tmp_path / "candidate.json", valid_candidate_pin())
    pin, raw = artifact.load_pin_snapshot(path, expected_state="candidate")
    staged_path: Path | None = None

    def fail_inside_snapshot() -> None:
        nonlocal staged_path
        with artifact.stage_candidate_pin(pin, raw) as staged:
            staged_path = staged
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        fail_inside_snapshot()

    assert staged_path is not None
    assert not staged_path.exists()


def _descriptor(value: bytes, media_type: str, **extra: object) -> dict[str, object]:
    return {
        "mediaType": media_type,
        "digest": f"sha256:{hashlib.sha256(value).hexdigest()}",
        "size": len(value),
        **extra,
    }


def rewrite_tar_end(raw: bytes, *, eoa_blocks: int = 2, trailer: bytes = b"") -> bytes:
    zero_pair = bytes(artifact.TAR_BLOCK_BYTES * 2)
    offset = next(
        position
        for position in range(0, len(raw), artifact.TAR_BLOCK_BYTES)
        if raw[position : position + len(zero_pair)] == zero_pair
    )
    return raw[:offset] + bytes(artifact.TAR_BLOCK_BYTES * eoa_blocks) + trailer


def write_oci_archive(
    path: Path,
    pin: dict[str, object],
    *,
    revision: str | None = None,
    source_label: str | None = None,
    platform: dict[str, str] | None = None,
    corrupt_layer_digest: bool = False,
    config_media_type: str = "application/vnd.oci.image.config.v1+json",
    config_platform_qualifiers: dict[str, object] | None = None,
    manifest_payload_media_type: str | None = artifact.OCI_MANIFEST,
    omit_platform: bool = False,
    nested_index: bool = False,
    nested_index_schema_version: int = 2,
    nested_index_payload_media_type: str | None = artifact.OCI_INDEX,
    top_index_platform: dict[str, str] | None = None,
    index_payload_media_type: str | None = None,
    containerd_image_name: str | None = None,
    omit_containerd_image_name: bool = False,
    compressed_outer: bool = False,
    uncompressed_layer_override: bytes | None = None,
    outer_eoa_blocks: int = 2,
    outer_trailer: bytes = b"",
    layer_eoa_blocks: int = 2,
    layer_trailer: bytes = b"",
    directories: tuple[str, ...] = (),
    unreferenced_regular: bool = False,
) -> None:
    labels = {
        "org.opencontainers.image.source": source_label or f"https://github.com/{pin['repository']}",
        "org.opencontainers.image.revision": revision or str(pin["commit"]),
        "org.opencontainers.image.version": str(pin["version"]),
    }
    layer_tar = io.BytesIO()
    with tarfile.open(fileobj=layer_tar, mode="w") as layer_archive:
        layer_member = tarfile.TarInfo("candidate.txt")
        layer_content = b"candidate layer"
        layer_member.size = len(layer_content)
        layer_archive.addfile(layer_member, io.BytesIO(layer_content))
    uncompressed_layer = (
        uncompressed_layer_override
        if uncompressed_layer_override is not None
        else rewrite_tar_end(
            layer_tar.getvalue(),
            eoa_blocks=layer_eoa_blocks,
            trailer=layer_trailer,
        )
    )
    layer = gzip.compress(uncompressed_layer, mtime=0)
    config_value: dict[str, object] = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": [
                "SERVICE_NAME=verification",
                f"MARTY_RELEASE_VERSION={pin['version']}",
                f"MARTY_UI_SHA={pin['commit']}",
            ],
            "Labels": labels,
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{hashlib.sha256(uncompressed_layer).hexdigest()}"],
        },
    }
    config_value.update(config_platform_qualifiers or {})
    config = artifact.canonical_json(config_value)
    config_descriptor = _descriptor(config, config_media_type)
    layer_descriptor = _descriptor(layer, artifact.OCI_GZIP_LAYER)
    if corrupt_layer_digest:
        layer_descriptor["digest"] = "sha256:" + "9" * 64
    manifest_value: dict[str, object] = {
        "schemaVersion": 2,
        "config": config_descriptor,
        "layers": [layer_descriptor],
    }
    if manifest_payload_media_type is not None:
        manifest_value["mediaType"] = manifest_payload_media_type
    manifest = artifact.canonical_json(manifest_value)
    archive_annotations = {
        "org.opencontainers.image.ref.name": pin["image"]["archive_tag"],  # type: ignore[index]
    }
    if not omit_containerd_image_name:
        archive_annotations["io.containerd.image.name"] = containerd_image_name or artifact.candidate_archive_reference(
            pin
        )
    manifest_fields: dict[str, object] = {"annotations": archive_annotations}
    if not omit_platform:
        manifest_fields["platform"] = platform or {"architecture": "amd64", "os": "linux"}
    manifest_descriptor = _descriptor(manifest, artifact.OCI_MANIFEST, **manifest_fields)
    index_descriptor = manifest_descriptor
    nested_member: tuple[str, bytes] | None = None
    if nested_index:
        nested_value: dict[str, object] = {
            "schemaVersion": nested_index_schema_version,
            "manifests": [manifest_descriptor],
        }
        if nested_index_payload_media_type is not None:
            nested_value["mediaType"] = nested_index_payload_media_type
        nested = artifact.canonical_json(nested_value)
        nested_fields: dict[str, object] = {
            "annotations": archive_annotations,
        }
        if top_index_platform is not None:
            nested_fields["platform"] = top_index_platform
        index_descriptor = _descriptor(nested, artifact.OCI_INDEX, **nested_fields)
        nested_member = (
            f"blobs/sha256/{index_descriptor['digest'].split(':', 1)[1]}",
            nested,
        )
    index_value: dict[str, object] = {"schemaVersion": 2, "manifests": [index_descriptor]}
    if index_payload_media_type is not None:
        index_value["mediaType"] = index_payload_media_type
    index = artifact.canonical_json(index_value)
    layout = artifact.canonical_json({"imageLayoutVersion": "1.0.0"})
    members = {
        "oci-layout": layout,
        "index.json": index,
        f"blobs/sha256/{config_descriptor['digest'].split(':', 1)[1]}": config,
        f"blobs/sha256/{manifest_descriptor['digest'].split(':', 1)[1]}": manifest,
        f"blobs/sha256/{hashlib.sha256(layer).hexdigest()}": layer,
    }
    if nested_member is not None:
        members[nested_member[0]] = nested_member[1]
    if unreferenced_regular:
        members["unreferenced.txt"] = b"not reachable"
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w") as archive:
        for name in directories:
            member = tarfile.TarInfo(name)
            member.type = tarfile.DIRTYPE
            archive.addfile(member)
        for name, content in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    raw_archive = rewrite_tar_end(
        archive_buffer.getvalue(),
        eoa_blocks=outer_eoa_blocks,
        trailer=outer_trailer,
    )
    path.write_bytes(gzip.compress(raw_archive, mtime=0) if compressed_outer else raw_archive)
    pin["image"]["digest"] = manifest_descriptor["digest"]  # type: ignore[index]
    pin["image"]["config_digest"] = config_descriptor["digest"]  # type: ignore[index]


def write_candidate_bundle(
    tmp_path: Path, repository: str = artifact.RUST_REPOSITORY
) -> tuple[dict[str, object], dict[str, Path]]:
    pin = valid_candidate_pin()
    pin["repository"] = repository
    pin["run"]["repository"] = repository
    paths = {
        "archive": tmp_path / "marty-ui-services.oci.tar",
        "sbom": tmp_path / "marty-ui-services-sbom.cdx.json",
        "metadata": tmp_path / "marty-ui-services-build-metadata.json",
        "provenance": tmp_path / "marty-ui-services-provenance.json",
    }
    write_oci_archive(paths["archive"], pin)
    pin["archive"]["digest"] = artifact.file_digest(paths["archive"])  # type: ignore[index]
    sbom = valid_rust_sbom(pin)
    paths["sbom"].write_text(json.dumps(sbom), encoding="utf-8")
    pin["sbom"]["digest"] = artifact.file_digest(paths["sbom"])  # type: ignore[index]
    metadata = {
        "schema": artifact.CANDIDATE_METADATA_SCHEMA,
        "source": {
            "repository": pin["repository"],
            "commit": pin["commit"],
            "ref": pin["source_ref"],
        },
        "builder": pin["run"],
        "build": {
            "context": ".",
            "dockerfile": "services/Dockerfile",
            "dockerfile_digest": "sha256:" + "9" * 64,
            "platform": "linux/amd64",
            "version": pin["version"],
            "arguments": {
                "SERVICE_NAME": "verification",
                "MARTY_RELEASE_VERSION": pin["version"],
                "MARTY_UI_SHA": pin["commit"],
                **({"APPLICATION_SOURCE_REPOSITORY": repository}
                   if repository == artifact.APPLICATION_REPOSITORY else {}),
            },
        },
        "image": pin["image"],
    }
    paths["metadata"].write_text(json.dumps(metadata), encoding="utf-8")
    pin["metadata"]["digest"] = artifact.file_digest(paths["metadata"])  # type: ignore[index]
    provenance = {
        "schema": artifact.CANDIDATE_PROVENANCE_SCHEMA,
        "source": metadata["source"],
        "builder": pin["run"],
        "subjects": {
            "archive": pin["archive"],
            "image": pin["image"],
            "sbom": pin["sbom"],
            "metadata": pin["metadata"],
        },
    }
    paths["provenance"].write_text(json.dumps(provenance), encoding="utf-8")
    pin["provenance"]["digest"] = artifact.file_digest(paths["provenance"])  # type: ignore[index]
    return pin, paths


def valid_candidate_attestation(
    pin: dict[str, object],
    *,
    subject_name: str,
    subject_digest: str,
) -> list[dict[str, object]]:
    run = pin["run"]
    repository = pin["repository"]
    return [
        {
            "verificationResult": {
                "signature": {"certificate": {
                    "sourceRepositoryURI": f"https://github.com/{repository}",
                    "sourceRepositoryIdentifier": str(artifact.CANDIDATE_REPOSITORY_ID),
                }},
                "statement": {
                    "_type": artifact.IN_TOTO_STATEMENT_V1,
                    "predicateType": artifact.SLSA_PROVENANCE_V1,
                    "subject": [
                        {
                            "name": subject_name,
                            "digest": {"sha256": subject_digest.removeprefix("sha256:")},
                        }
                    ],
                    "predicate": {
                        "buildDefinition": {
                            "externalParameters": {
                                "workflow": {
                                    "ref": pin["source_ref"],
                                    "repository": f"https://github.com/{repository}",
                                    "path": artifact.CANDIDATE_BUILD_WORKFLOW,
                                }
                            },
                            "resolvedDependencies": [
                                {
                                    "uri": (f"git+https://github.com/{repository}@{pin['source_ref']}"),
                                    "digest": {"gitCommit": pin["commit"]},
                                }
                            ],
                        },
                        "runDetails": {
                            "builder": {
                                "id": (
                                    f"https://github.com/{repository}/"
                                    f"{artifact.CANDIDATE_BUILD_WORKFLOW}@{pin['source_ref']}"
                                )
                            },
                            "metadata": {
                                "invocationId": (
                                    f"https://github.com/{repository}/actions/runs/"
                                    f"{run['id']}/attempts/{run['attempt']}"  # type: ignore[index]
                                )
                            },
                        },
                    },
                }
            }
        }
    ]


def valid_candidate_run_record(pin: dict[str, object]) -> dict[str, object]:
    return {
        "id": int(pin["run"]["id"]),  # type: ignore[index]
        "workflow_id": artifact.CANDIDATE_BUILD_WORKFLOW_ID,
        "repository": {"id": artifact.CANDIDATE_REPOSITORY_ID, "full_name": pin["repository"]},
        "head_repository": {"id": artifact.CANDIDATE_REPOSITORY_ID},
        "status": "completed",
        "conclusion": "success",
        "head_sha": pin["commit"],
        "head_branch": "main",
        "event": "workflow_dispatch",
        "run_attempt": pin["run"]["attempt"],  # type: ignore[index]
        "path": artifact.CANDIDATE_BUILD_WORKFLOW,
    }


def valid_candidate_inspection(pin: dict[str, object]) -> dict[str, object]:
    return {
        "Id": pin["image"]["config_digest"],  # type: ignore[index]
        "Descriptor": {"digest": pin["image"]["digest"]},  # type: ignore[index]
        "Os": "linux",
        "Architecture": "amd64",
        "Config": {
            "Env": [
                "SERVICE_NAME=verification",
                f"MARTY_RELEASE_VERSION={pin['version']}",
                f"MARTY_UI_SHA={pin['commit']}",
            ],
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/ElevenID/marty-ui",
                "org.opencontainers.image.revision": pin["commit"],
                "org.opencontainers.image.version": pin["version"],
            },
        },
    }


def leaf_paths(value: object, path: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
    if isinstance(value, dict):
        return [nested for key, item in value.items() for nested in leaf_paths(item, (*path, key))]
    if isinstance(value, list):
        return [nested for index, item in enumerate(value) for nested in leaf_paths(item, (*path, index))]
    return [path]


def replace_path(value: object, path: tuple[object, ...], replacement: object) -> None:
    cursor = value
    for key in path[:-1]:
        cursor = cursor[key]  # type: ignore[index]
    cursor[path[-1]] = replacement  # type: ignore[index]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda value: value.update(release_tag="v1.2.3"), "must not reserve"),
        (lambda value: value.update(version="0.0.0-candidate.bbbbbbbbbbbb"), "must agree"),
        (lambda value: value.update(source_ref="refs/pull/1/head"), "protected main"),
        (lambda value: value["run"].update(workflow=".github/workflows/release.yml"), "workflow changed"),
        (lambda value: value["run"].update(id="0"), "run ID"),
        (lambda value: value["run"].update(attempt=0), "run attempt"),
        (lambda value: value["image"].update(config_digest="sha256:" + "E" * 64), "config digest"),
        (lambda value: value["archive"].update(asset="services.tar"), "archive asset"),
    ],
)
def test_candidate_pin_rejects_release_or_mutable_coordinates(
    tmp_path: Path,
    mutate: object,
    message: str,
) -> None:
    pin = valid_candidate_pin()
    mutate(pin)  # type: ignore[operator]

    with pytest.raises(ValueError, match=message):
        artifact.load_pin(
            write_pin(tmp_path / "candidate.json", pin),
            expected_state="candidate",
        )


def test_renamed_candidate_archive_rejects_historical_source_label(tmp_path):
    pin = valid_candidate_pin()
    pin["repository"] = artifact.APPLICATION_REPOSITORY
    pin["run"]["repository"] = artifact.APPLICATION_REPOSITORY
    archive = tmp_path / "candidate.tar"
    write_oci_archive(archive, pin, source_label=f"https://github.com/{artifact.RUST_REPOSITORY}")
    with pytest.raises(ValueError, match="candidate image source labels changed"):
        artifact.inspect_oci_archive(archive, pin)


@pytest.mark.parametrize("repository", artifact.APPLICATION_REPOSITORIES)
def test_candidate_inputs_bind_archive_sbom_and_provenance(tmp_path: Path, repository: str) -> None:
    pin, paths = write_candidate_bundle(tmp_path, repository)
    loaded = artifact.load_pin(
        write_pin(tmp_path / "candidate.json", pin),
        expected_state="candidate",
    )

    assert (
        artifact.validate_candidate_inputs(
            loaded,
            archive_path=paths["archive"],
            sbom_path=paths["sbom"],
            metadata_path=paths["metadata"],
            provenance_path=paths["provenance"],
        )["subjects"]
        == json.loads(paths["provenance"].read_text(encoding="utf-8"))["subjects"]
    )

    paths["archive"].write_bytes(b"changed")
    with pytest.raises(ValueError, match="archive digest changed"):
        artifact.validate_candidate_inputs(
            loaded,
            archive_path=paths["archive"],
            sbom_path=paths["sbom"],
            metadata_path=paths["metadata"],
            provenance_path=paths["provenance"],
        )


@pytest.mark.parametrize(
    ("archive_options", "message"),
    [
        ({"revision": "b" * 40}, "source labels changed"),
        ({"platform": {"architecture": "arm64", "os": "linux"}}, "platform changed"),
        ({"corrupt_layer_digest": True}, "archive member is missing"),
        ({"config_media_type": "application/json"}, "config media type changed"),
        ({"omit_platform": True}, "platform changed"),
        ({"index_payload_media_type": "application/json"}, "index media type changed"),
        ({"manifest_payload_media_type": "application/json"}, "manifest media type changed"),
        ({"nested_index": True, "nested_index_schema_version": 1}, "image index schema changed"),
        (
            {"nested_index": True, "nested_index_payload_media_type": "application/json"},
            "image index media type changed",
        ),
        (
            {"nested_index": True, "top_index_platform": {"architecture": "amd64", "os": "linux"}},
            "index descriptor platform changed",
        ),
        ({"nested_index": True, "omit_platform": True}, "platform changed"),
        ({"compressed_outer": True}, "not a readable OCI archive"),
    ],
)
def test_oci_archive_rejects_rebound_or_incomplete_images(
    tmp_path: Path,
    archive_options: dict[str, object],
    message: str,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, **archive_options)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match=message):
        artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize("nested_index", [False, True], ids=["direct", "nested-index"])
@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("variant", "v1"),
        ("variant", None),
        ("os.version", "6.8"),
        ("os.version", ""),
        ("os.features", ["sse4"]),
        ("os.features", []),
    ],
)
def test_oci_archive_rejects_every_config_platform_qualifier(
    tmp_path: Path,
    nested_index: bool,
    key: str,
    value: object,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(
        archive_path,
        pin,
        nested_index=nested_index,
        config_platform_qualifiers={key: value},
    )

    with pytest.raises(ValueError, match="config platform changed"):
        artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize("nested_index", [False, True], ids=["direct", "nested-index"])
def test_oci_archive_accepts_canonical_payload_and_unqualified_platform(
    tmp_path: Path,
    nested_index: bool,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, nested_index=nested_index)
    artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize(
    ("options"),
    [
        {"omit_containerd_image_name": True},
        {"containerd_image_name": "docker.io/elevenid/unrelated:candidate"},
    ],
)
def test_oci_archive_requires_exact_containerd_image_name(
    tmp_path: Path,
    options: dict[str, object],
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, **options)

    with pytest.raises(ValueError, match="OCI archive image name changed"):
        artifact.inspect_oci_archive(archive_path, pin)


def test_oci_archive_accepts_a_canonical_empty_filesystem_layer(tmp_path: Path) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(
        archive_path,
        pin,
        uncompressed_layer_override=bytes(artifact.TAR_BLOCK_BYTES * 2),
    )

    artifact.inspect_oci_archive(archive_path, pin)


def test_oci_archive_rejects_a_zero_byte_uncompressed_layer(tmp_path: Path) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, uncompressed_layer_override=b"")

    with pytest.raises(ValueError, match="missing the canonical tar end-of-archive"):
        artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize(
    ("archive_options", "message"),
    [
        ({"outer_eoa_blocks": 0}, "missing the canonical tar end-of-archive"),
        ({"outer_eoa_blocks": 1}, "missing the canonical tar end-of-archive"),
        ({"outer_trailer": b"x" + bytes(511)}, "non-zero data after its end-of-archive"),
        ({"layer_eoa_blocks": 0}, "missing the canonical tar end-of-archive"),
        ({"layer_eoa_blocks": 1}, "missing the canonical tar end-of-archive"),
        ({"layer_trailer": b"x" + bytes(511)}, "non-zero data after its end-of-archive"),
        ({"unreferenced_regular": True}, "unreferenced regular member"),
        ({"directories": ("unreferenced",)}, "unreferenced directory member"),
    ],
)
def test_oci_archive_rejects_noncanonical_ends_and_unreachable_members(
    tmp_path: Path,
    archive_options: dict[str, object],
    message: str,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, **archive_options)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match=message):
        artifact.inspect_oci_archive(archive_path, pin)


def test_oci_archive_accepts_only_reachable_buildx_directories(tmp_path: Path) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin, directories=("blobs", "blobs/sha256"))

    artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize(
    ("limit", "message"),
    [
        ("MAX_ARCHIVE_MEMBERS", "too many members"),
        ("MAX_ARCHIVE_REGULAR_MEMBERS", "too many regular members"),
        ("MAX_LAYERS", "too many layers"),
        ("MAX_COMPRESSED_LAYER_BYTES", "compressed layer is too large"),
        ("MAX_TOTAL_COMPRESSED_LAYER_BYTES", "aggregate compressed layers are too large"),
        ("MAX_EXPANDED_LAYER_BYTES", "expanded layer is too large"),
        ("MAX_TOTAL_EXPANDED_LAYER_BYTES", "aggregate expanded layers are too large"),
        ("MAX_LAYER_MEMBERS", "layer contains too many members"),
        ("MAX_TOTAL_LAYER_MEMBERS", "aggregate layer members are too large"),
    ],
)
def test_candidate_archive_resource_limits_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    message: str,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin)
    monkeypatch.setattr(artifact, limit, 0 if limit.endswith(("MEMBERS", "LAYERS")) else 1)

    with pytest.raises(ValueError, match=message):
        artifact.inspect_oci_archive(archive_path, pin)


def test_candidate_archive_size_fails_before_archive_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "candidate.oci.tar"
    archive_path.write_bytes(b"oversized")
    monkeypatch.setattr(artifact, "MAX_ARCHIVE_BYTES", 1)
    monkeypatch.setattr(
        artifact.tarfile,
        "open",
        lambda *_args, **_kwargs: pytest.fail("oversized archive was read"),
    )

    with pytest.raises(ValueError, match="archive is too large"):
        artifact.inspect_oci_archive(archive_path, valid_candidate_pin())


def test_candidate_archive_never_collects_tar_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(archive_path, pin)
    monkeypatch.setattr(
        tarfile.TarFile,
        "getmembers",
        lambda *_args, **_kwargs: pytest.fail("tar members were collected"),
    )

    artifact.inspect_oci_archive(archive_path, pin)


def special_tar_record(typeflag: bytes, size: int, payload: bytes = b"") -> bytes:
    member = tarfile.TarInfo("special-header")
    member.type = typeflag
    member.size = size
    header = member.tobuf(format=tarfile.GNU_FORMAT)
    padding = bytes((-len(payload)) % artifact.TAR_BLOCK_BYTES)
    return header + payload + padding


def special_tar_header(typeflag: bytes, size: int, payload: bytes = b"") -> bytes:
    return special_tar_record(typeflag, size, payload) + bytes(artifact.TAR_BLOCK_BYTES * 2)


def pax_record(key: bytes, value: bytes) -> bytes:
    body = key + b"=" + value + b"\n"
    length = len(body) + 2
    while True:
        record = str(length).encode("ascii") + b" " + body
        if len(record) == length:
            return record
        length = len(record)


def oversized_longname_record() -> bytes:
    payload = b"x" * (artifact.MAX_TAR_SPECIAL_HEADER_BYTES + 1)
    return special_tar_record(tarfile.GNUTYPE_LONGNAME, len(payload), payload)


def non_data_size_offset_bypass(typeflag: bytes = tarfile.DIRTYPE) -> bytes:
    hidden = oversized_longname_record()
    return special_tar_record(typeflag, len(hidden)) + hidden + bytes(artifact.TAR_BLOCK_BYTES * 2)


def pax_size_offset_bypass(*, global_header: bool) -> bytes:
    hidden = oversized_longname_record()
    payload = pax_record(b"size", str(len(hidden)).encode("ascii"))
    return (
        special_tar_record(
            tarfile.XGLTYPE if global_header else tarfile.XHDTYPE,
            len(payload),
            payload,
        )
        + special_tar_record(tarfile.DIRTYPE, 0)
        + hidden
        + bytes(artifact.TAR_BLOCK_BYTES * 2)
    )


def stacked_local_pax_size_offset_bypass() -> bytes:
    hidden = oversized_longname_record()
    outer = pax_record(b"size", b"0")
    inner = pax_record(b"size", str(len(hidden)).encode("ascii"))
    return (
        special_tar_record(tarfile.XHDTYPE, len(outer), outer)
        + special_tar_record(tarfile.XHDTYPE, len(inner), inner)
        + special_tar_record(tarfile.DIRTYPE, 0)
        + hidden
        + bytes(artifact.TAR_BLOCK_BYTES * 2)
    )


@pytest.mark.parametrize(
    "typeflag",
    [
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    ],
)
def test_tar_scan_rejects_oversized_special_headers_before_payload_read(typeflag: bytes) -> None:
    content = special_tar_header(typeflag, artifact.MAX_TAR_SPECIAL_HEADER_BYTES + 1)

    with pytest.raises(ValueError, match="special tar header is too large"):
        artifact._scan_tar_headers(
            io.BytesIO(content),
            stream_bytes=len(content),
            maximum_members=artifact.MAX_ARCHIVE_MEMBERS,
            label="test archive",
        )


@pytest.mark.parametrize(
    "typeflag",
    [
        tarfile.LNKTYPE,
        tarfile.SYMTYPE,
        tarfile.CHRTYPE,
        tarfile.BLKTYPE,
        tarfile.DIRTYPE,
        tarfile.FIFOTYPE,
    ],
)
def test_tar_scan_rejects_declared_payload_on_supported_non_data_member(
    typeflag: bytes,
) -> None:
    content = non_data_size_offset_bypass(typeflag)

    with pytest.raises(ValueError, match="non-data tar member declares a payload"):
        artifact._scan_tar_headers(
            io.BytesIO(content),
            stream_bytes=len(content),
            maximum_members=artifact.MAX_ARCHIVE_MEMBERS,
            label="test archive",
        )


@pytest.mark.parametrize(
    "content",
    [
        pax_size_offset_bypass(global_header=True),
        pax_size_offset_bypass(global_header=False),
        stacked_local_pax_size_offset_bypass(),
    ],
    ids=["global", "local", "stacked-local"],
)
def test_tar_scan_rejects_pax_size_offset_ambiguity(content: bytes) -> None:
    with pytest.raises(ValueError, match="unsupported PAX size metadata"):
        artifact._scan_tar_headers(
            io.BytesIO(content),
            stream_bytes=len(content),
            maximum_members=artifact.MAX_ARCHIVE_MEMBERS,
            label="test archive",
        )


def test_outer_archive_rejects_oversized_special_header_before_tarfile_iteration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "candidate.oci.tar"
    archive_path.write_bytes(special_tar_header(tarfile.XHDTYPE, artifact.MAX_TAR_SPECIAL_HEADER_BYTES + 1))
    monkeypatch.setattr(
        artifact.tarfile,
        "open",
        lambda *_args, **_kwargs: pytest.fail("outer tarfile iteration began before the raw scan"),
    )

    with pytest.raises(ValueError, match="special tar header is too large"):
        artifact.inspect_oci_archive(archive_path, valid_candidate_pin())


def test_outer_archive_rejects_non_data_size_offset_bypass_before_tarfile_iteration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "candidate.oci.tar"
    archive_path.write_bytes(non_data_size_offset_bypass())
    monkeypatch.setattr(
        artifact.tarfile,
        "open",
        lambda *_args, **_kwargs: pytest.fail("outer tarfile iteration began before the raw scan"),
    )

    with pytest.raises(ValueError, match="non-data tar member declares a payload"):
        artifact.inspect_oci_archive(archive_path, valid_candidate_pin())


def test_inner_layer_rejects_oversized_special_header_before_tarfile_iteration(tmp_path: Path) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(
        archive_path,
        pin,
        uncompressed_layer_override=special_tar_header(
            tarfile.GNUTYPE_LONGNAME,
            artifact.MAX_TAR_SPECIAL_HEADER_BYTES + 1,
        ),
    )

    with pytest.raises(ValueError, match="OCI layer special tar header is too large"):
        artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize(
    "layer",
    [
        pax_size_offset_bypass(global_header=True),
        stacked_local_pax_size_offset_bypass(),
    ],
    ids=["global-pax", "stacked-local-pax"],
)
def test_inner_layer_rejects_pax_size_offset_bypass(
    tmp_path: Path,
    layer: bytes,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    write_oci_archive(
        archive_path,
        pin,
        uncompressed_layer_override=layer,
    )

    with pytest.raises(ValueError, match="OCI layer contains unsupported PAX size"):
        artifact.inspect_oci_archive(archive_path, pin)


@pytest.mark.parametrize(
    ("exported", "message"),
    [
        (non_data_size_offset_bypass(), "non-data tar member declares a payload"),
        (stacked_local_pax_size_offset_bypass(), "unsupported PAX size metadata"),
    ],
    ids=["non-data", "stacked-local-pax"],
)
def test_exported_image_reinspection_rejects_tar_offset_bypass(
    monkeypatch: pytest.MonkeyPatch,
    exported: bytes,
    message: str,
) -> None:
    pin = valid_candidate_pin()
    inspected = valid_candidate_inspection(pin)
    inspected["Id"] = pin["image"]["digest"]  # type: ignore[index]

    def export(command: list[str], **_kwargs: object) -> str:
        Path(command[4]).write_bytes(exported)
        return ""

    monkeypatch.setattr(artifact, "_run", export)

    with pytest.raises(ValueError, match=message):
        artifact._exported_candidate_config_digest("candidate", pin, inspected)


@pytest.mark.parametrize("document_name", ["metadata", "provenance"])
def test_candidate_inputs_reject_every_metadata_and_provenance_leaf_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    document_name: str,
) -> None:
    original_pin, paths = write_candidate_bundle(tmp_path)
    original_document = json.loads(paths[document_name].read_text(encoding="utf-8"))
    monkeypatch.setattr(artifact, "inspect_oci_archive", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(artifact, "validate_sbom", lambda *_args, **_kwargs: {})

    for path in leaf_paths(original_document):
        pin = copy.deepcopy(original_pin)
        document = copy.deepcopy(original_document)
        replace_path(document, path, None)
        paths[document_name].write_text(json.dumps(document), encoding="utf-8")
        pin[document_name]["digest"] = artifact.file_digest(paths[document_name])  # type: ignore[index]
        with pytest.raises(ValueError, match=r".+"):
            artifact.validate_candidate_inputs(
                pin,
                archive_path=paths["archive"],
                sbom_path=paths["sbom"],
                metadata_path=paths["metadata"],
                provenance_path=paths["provenance"],
            )
        paths[document_name].write_text(json.dumps(original_document), encoding="utf-8")


def test_tar_scan_rejects_malformed_pax_metadata() -> None:
    payload = b"12 path=bad"
    content = special_tar_header(tarfile.XHDTYPE, len(payload), payload)

    with pytest.raises(ValueError, match="malformed PAX metadata"):
        artifact._scan_tar_headers(
            io.BytesIO(content),
            stream_bytes=len(content),
            maximum_members=artifact.MAX_ARCHIVE_MEMBERS,
            label="test archive",
        )


def test_tar_scan_accepts_bounded_real_pax_long_paths() -> None:
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w", format=tarfile.PAX_FORMAT) as archive:
        member = tarfile.TarInfo("nested/" + "a" * 150)
        member.size = 1
        archive.addfile(member, io.BytesIO(b"x"))

    artifact._scan_tar_headers(
        content,
        stream_bytes=len(content.getvalue()),
        maximum_members=artifact.MAX_LAYER_MEMBERS,
        label="test layer",
    )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda value: value.update(components=[]), "components are missing"),
        (lambda value: value["components"][0].update(type="unknown"), "component type changed"),
        (lambda value: value["components"][0].update(name=" "), "component name is missing"),
        (
            lambda value: value["components"].append(copy.deepcopy(value["components"][0])),
            "component reference is duplicated",
        ),
        (lambda value: value["metadata"].update(tools={"components": []}), "not generated by Syft"),
        (lambda value: value["metadata"]["component"].update(type="library"), "root is not a container"),
        (
            lambda value: value["metadata"]["component"].__setitem__("bom-ref", value["components"][0]["bom-ref"]),
            "root reference is duplicated",
        ),
        (lambda value: value.update(dependencies=[{"ref": "unknown", "dependsOn": []}]), "dependency reference"),
        (
            lambda value: value.update(
                dependencies=[
                    value["dependencies"][0],
                    copy.deepcopy(value["dependencies"][0]),
                ]
            ),
            "dependency reference",
        ),
        (
            lambda value: value.update(
                dependencies=[{"ref": value["dependencies"][0]["ref"], "dependsOn": ["unknown"]}]
            ),
            "dependency edge",
        ),
        (lambda value: value["metadata"]["component"].update(purl="pkg:generic/rebound"), "identity is contradictory"),
        (lambda value: value["metadata"].update(properties=[]), "image labels changed"),
        (
            lambda value: value["metadata"]["properties"].append(copy.deepcopy(value["metadata"]["properties"][0])),
            "property is duplicated",
        ),
        (lambda value: value["metadata"]["properties"][0].update(value="rebound"), "image labels changed"),
    ],
)
def test_candidate_sbom_rejects_semantic_mutations(
    tmp_path: Path,
    mutate: Callable[[dict[str, object]], object],
    message: str,
) -> None:
    pin = valid_candidate_pin()
    sbom = valid_rust_sbom(pin)
    mutate(sbom)
    path = tmp_path / "candidate.cdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        artifact.validate_sbom(path, pin)


@pytest.mark.parametrize(
    ("limit", "message"),
    [
        ("MAX_SBOM_TOP_LEVEL_KEYS", "top-level fields"),
        ("MAX_SBOM_COMPONENTS", "components are missing"),
        ("MAX_SBOM_DEPENDENCIES", "dependencies changed"),
        ("MAX_SBOM_PROPERTIES", "image labels are missing"),
        ("MAX_SBOM_SCANNER_COMPONENTS", "not generated by Syft"),
    ],
)
def test_candidate_sbom_collection_limits_are_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    message: str,
) -> None:
    pin = valid_candidate_pin()
    path = tmp_path / "candidate.cdx.json"
    path.write_text(json.dumps(valid_rust_sbom(pin)), encoding="utf-8")
    monkeypatch.setattr(artifact, limit, 0)

    with pytest.raises(ValueError, match=message):
        artifact.validate_sbom(path, pin)


def test_candidate_sbom_dependency_edges_accept_exact_and_reject_exact_plus_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    sbom = valid_rust_sbom(pin)
    path = tmp_path / "candidate.cdx.json"
    monkeypatch.setattr(artifact, "MAX_SBOM_DEPENDENCY_EDGES_PER_ENTRY", 1)
    path.write_text(json.dumps(sbom), encoding="utf-8")
    artifact.validate_sbom(path, pin)
    sbom["dependencies"][0]["dependsOn"].append(sbom["metadata"]["component"]["bom-ref"])  # type: ignore[index]
    path.write_text(json.dumps(sbom), encoding="utf-8")
    with pytest.raises(ValueError, match="fan-out is too large"):
        artifact.validate_sbom(path, pin)


def test_candidate_sbom_aggregate_edges_accept_exact_and_reject_exact_plus_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    sbom = valid_rust_sbom(pin)
    root = sbom["metadata"]["component"]["bom-ref"]  # type: ignore[index]
    component = sbom["components"][0]["bom-ref"]  # type: ignore[index]
    sbom["dependencies"] = [
        {"ref": root, "dependsOn": [component]},
        {"ref": component, "dependsOn": [root]},
    ]
    path = tmp_path / "candidate.cdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    monkeypatch.setattr(artifact, "MAX_TOTAL_SBOM_DEPENDENCY_EDGES", 2)
    artifact.validate_sbom(path, pin)
    monkeypatch.setattr(artifact, "MAX_TOTAL_SBOM_DEPENDENCY_EDGES", 1)
    with pytest.raises(ValueError, match="aggregate dependency edges"):
        artifact.validate_sbom(path, pin)


def test_candidate_sbom_rejects_duplicate_dependency_edges(tmp_path: Path) -> None:
    pin = valid_candidate_pin()
    sbom = valid_rust_sbom(pin)
    sbom["dependencies"][0]["dependsOn"] *= 2  # type: ignore[index]
    path = tmp_path / "candidate.cdx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")
    with pytest.raises(ValueError, match="dependency edge is duplicated"):
        artifact.validate_sbom(path, pin)


@pytest.mark.parametrize(
    ("input_name", "limit_name", "message"),
    [
        ("archive", "MAX_ARCHIVE_BYTES", "OCI archive is too large"),
        ("sbom", "MAX_SBOM_BYTES", "candidate SBOM is too large"),
        ("metadata", "MAX_CANDIDATE_METADATA_BYTES", "candidate metadata is too large"),
        ("provenance", "MAX_CANDIDATE_PROVENANCE_BYTES", "candidate provenance is too large"),
    ],
)
def test_candidate_inputs_preflight_every_file_before_any_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    input_name: str,
    limit_name: str,
    message: str,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    assert paths[input_name].stat().st_size > 1
    monkeypatch.setattr(artifact, limit_name, 1)
    monkeypatch.setattr(
        artifact,
        "_digest_bounded_regular_file",
        lambda *_args, **_kwargs: pytest.fail("candidate input was hashed before all preflights"),
    )

    with pytest.raises(ValueError, match=message):
        artifact.validate_candidate_inputs(
            pin,
            archive_path=paths["archive"],
            sbom_path=paths["sbom"],
            metadata_path=paths["metadata"],
            provenance_path=paths["provenance"],
        )


@pytest.mark.parametrize("input_name", ["archive", "sbom", "metadata", "provenance"])
def test_candidate_inputs_reject_non_regular_files_before_any_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    input_name: str,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    replacement = tmp_path / f"{input_name}-directory"
    replacement.mkdir()
    paths[input_name] = replacement
    monkeypatch.setattr(
        artifact,
        "_digest_bounded_regular_file",
        lambda *_args, **_kwargs: pytest.fail("non-regular candidate input was hashed"),
    )

    with pytest.raises(ValueError, match="must be a regular file"):
        artifact.validate_candidate_inputs(
            pin,
            archive_path=paths["archive"],
            sbom_path=paths["sbom"],
            metadata_path=paths["metadata"],
            provenance_path=paths["provenance"],
        )


def test_candidate_entrypoint_rejects_oversized_archive_before_any_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    archive_path.write_bytes(b"oversized")
    untouched = tmp_path / "untouched"
    untouched.write_bytes(b"")
    monkeypatch.setattr(artifact, "MAX_ARCHIVE_BYTES", 1)
    monkeypatch.setattr(
        artifact,
        "_digest_bounded_regular_file",
        lambda *_args, **_kwargs: pytest.fail("candidate input was hashed"),
    )
    monkeypatch.setattr(
        artifact,
        "inspect_oci_archive",
        lambda *_args, **_kwargs: pytest.fail("candidate archive was inspected"),
    )

    with pytest.raises(ValueError, match="archive is too large"):
        artifact.validate_candidate_inputs(
            pin,
            archive_path=archive_path,
            sbom_path=untouched,
            metadata_path=untouched,
            provenance_path=untouched,
        )


@pytest.mark.parametrize("mutation", ["replacement", "growth", "truncation"])
def test_candidate_archive_bounded_digest_rejects_file_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    archive_path = tmp_path / "candidate.oci.tar"
    archive_path.write_bytes(b"candidate archive snapshot")
    replacement = tmp_path / "replacement.oci.tar"
    replacement.write_bytes(archive_path.read_bytes())
    initial_size = archive_path.stat().st_size
    original_open = Path.open
    read_sizes: list[int] = []
    mutated = False

    class MutatingReader:
        def __init__(self, handle: object) -> None:
            self.handle = handle

        def __enter__(self) -> MutatingReader:
            return self

        def __exit__(self, *_args: object) -> None:
            self.handle.close()  # type: ignore[attr-defined]

        def fileno(self) -> int:
            return self.handle.fileno()  # type: ignore[attr-defined,no-any-return]

        def read(self, size: int = -1) -> bytes:
            nonlocal mutated
            read_sizes.append(size)
            if not mutated:
                mutated = True
                if mutation == "growth":
                    with original_open(archive_path, "ab") as writer:
                        writer.write(b"x" * 4096)
                else:
                    with original_open(archive_path, "r+b") as writer:
                        writer.truncate(0)
            return self.handle.read(size)  # type: ignore[attr-defined,no-any-return]

    def mutating_open(self: Path, *args: object, **kwargs: object) -> object:
        nonlocal mutated
        if self == archive_path and args and args[0] == "rb" and mutation == "replacement" and not mutated:
            mutated = True
            replacement.replace(archive_path)
        handle = original_open(self, *args, **kwargs)  # type: ignore[arg-type]
        if self == archive_path and args and args[0] == "rb" and mutation != "replacement":
            return MutatingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", mutating_open)

    timing = "before" if mutation == "replacement" else "while"
    with pytest.raises(ValueError, match=f"changed {timing} it was hashed"):
        artifact._digest_bounded_regular_file(
            archive_path,
            label="candidate archive",
            maximum_bytes=artifact.MAX_ARCHIVE_BYTES,
        )
    assert mutated
    if mutation == "growth":
        assert sum(read_sizes) == initial_size + 1


@pytest.mark.parametrize(("signer", "current"), [
    (artifact.RUST_REPOSITORY, artifact.RUST_REPOSITORY),
    (artifact.RUST_REPOSITORY, artifact.APPLICATION_REPOSITORY),
    (artifact.APPLICATION_REPOSITORY, artifact.APPLICATION_REPOSITORY),
])
def test_candidate_attestation_binds_exact_successful_producer_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    signer: str,
    current: str,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path, repository=signer)
    calls: list[list[str]] = []
    bundles: list[Path] = []
    run_record = valid_candidate_run_record(pin)
    run_record["repository"] = {"id": artifact.CANDIDATE_REPOSITORY_ID, "full_name": current}

    def run(command: list[str], *, cwd: Path | None = None, **_kwargs: object) -> str:
        calls.append(command)
        if command[1:3] == ["attestation", "download"]:
            assert cwd is not None
            assert command[4:] == ["--repo", current]
            digest = hashlib.sha256(Path(command[3]).read_bytes()).hexdigest()
            separator = "-" if os.name == "nt" else ":"
            bundle = cwd / f"sha256{separator}{digest}.jsonl"
            bundle.write_text("test bundle", encoding="utf-8")
            bundles.append(bundle)
            return ""
        if command[1:3] == ["attestation", "verify"]:
            label = "pin" if Path(command[3]) == pin_path else "archive"
            if signer != current:
                bundle = Path(command[command.index("--bundle") + 1])
                assert bundle == bundles[-1] and bundle.is_file()
            else:
                assert "--bundle" not in command
            return json.dumps(attestations[label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)

    assert artifact.verify_candidate_attestations(
        pin,
        pin_path,
        archive_path,
        pin_raw=pin_path.read_bytes(),
    ) == {
        "pin": attestations["pin"][0],
        "archive": attestations["archive"][0],
    }
    assert calls[0] == [
        "gh",
        "api",
        (
            f"repositories/{artifact.CANDIDATE_REPOSITORY_ID}/actions/runs/{pin['run']['id']}"  # type: ignore[index]
            f"/attempts/{pin['run']['attempt']}"  # type: ignore[index]
        ),
    ]
    verifications = [command for command in calls if command[1:3] == ["attestation", "verify"]]
    assert len(verifications) == 2
    assert len(bundles) == (0 if signer == current else 2)
    assert all(not bundle.exists() for bundle in bundles)
    for command in verifications:
        assert command[command.index("--signer-workflow") + 1] == f"github.com/{signer}/{artifact.CANDIDATE_BUILD_WORKFLOW}"
        assert command[command.index("--repo") + 1] == signer
        assert command[command.index("--signer-digest") + 1] == pin["commit"]
        assert "--deny-self-hosted-runners" in command


def test_candidate_attestation_rejects_semantically_equal_pin_snapshot_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path)
    original_raw = (json.dumps(pin, indent=2) + "\n").encode()
    replacement_raw = json.dumps(pin, separators=(",", ":"), sort_keys=True).encode()
    assert json.loads(original_raw) == json.loads(replacement_raw)
    assert original_raw != replacement_raw
    pin_path.write_bytes(replacement_raw)
    attestations["pin"] = valid_candidate_attestation(
        pin,
        subject_name=pin_path.name,
        subject_digest=f"sha256:{hashlib.sha256(replacement_raw).hexdigest()}",
    )
    run_record = valid_candidate_run_record(pin)
    calls: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> str:
        calls.append(command)
        if command[1:3] == ["attestation", "verify"]:
            label = "pin" if Path(command[3]) == pin_path else "archive"
            return json.dumps(attestations[label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)

    with pytest.raises(ValueError, match="does not match the validated snapshot"):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=original_raw,
        )
    assert calls == []


def test_candidate_attestation_rejects_missing_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, pin_path, archive_path, _attestations = write_candidate_attestation_subjects(tmp_path)
    def run(command: list[str], **_kwargs: object) -> str:
        return json.dumps(valid_candidate_run_record(pin)) if command[1] == "api" else "[]"

    monkeypatch.setattr(artifact, "_run", run)

    with pytest.raises(ValueError, match="returned no result"):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=pin_path.read_bytes(),
        )


def write_candidate_attestation_subjects(
    tmp_path: Path, *, repository: str = artifact.RUST_REPOSITORY,
) -> tuple[dict[str, object], Path, Path, dict[str, list[dict[str, object]]]]:
    pin = valid_candidate_pin()
    pin["repository"] = repository
    pin["run"]["repository"] = repository  # type: ignore[index]
    archive_path = tmp_path / "marty-ui-services.oci.tar"
    archive_path.write_bytes(b"candidate archive")
    pin["archive"]["digest"] = artifact.file_digest(archive_path)  # type: ignore[index]
    pin_path = write_pin(tmp_path / "verification-candidate.json", pin)
    attestations = {
        "pin": valid_candidate_attestation(
            pin,
            subject_name=pin_path.name,
            subject_digest=artifact.file_digest(pin_path),
        ),
        "archive": valid_candidate_attestation(
            pin,
            subject_name=str(pin["archive"]["asset"]),  # type: ignore[index]
            subject_digest=str(pin["archive"]["digest"]),  # type: ignore[index]
        ),
    }
    return pin, pin_path, archive_path, attestations


@pytest.mark.parametrize("label", ["pin", "archive"])
@pytest.mark.parametrize(
    "field",
    [
        "type",
        "missing-type",
        "predicate-type",
        "missing-predicate-type",
        "missing-subject",
        "empty-subject",
        "name",
        "digest",
        "algorithm",
        "extra-digest",
        "duplicate",
        "extra",
    ],
)
def test_candidate_attestation_rejects_wrong_statement_subject(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    field: str,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path)
    statement = attestations[label][0]["verificationResult"]["statement"]  # type: ignore[index]
    subject = statement["subject"][0]
    if field == "type":
        statement["_type"] = "https://in-toto.io/Statement/v0.1"
    elif field == "missing-type":
        statement.pop("_type")
    elif field == "predicate-type":
        statement["predicateType"] = "https://example.com/untrusted"
    elif field == "missing-predicate-type":
        statement.pop("predicateType")
    elif field == "missing-subject":
        statement.pop("subject")
    elif field == "empty-subject":
        statement["subject"] = []
    elif field == "name":
        subject["name"] = "wrong-name"
    elif field == "digest":
        subject["digest"]["sha256"] = "0" * 64
    elif field == "algorithm":
        subject["digest"] = {"sha512": "0" * 128}
    elif field == "extra-digest":
        subject["digest"]["sha512"] = "0" * 128
    elif field == "duplicate":
        statement["subject"].append(copy.deepcopy(subject))
    else:
        subject["extra"] = True
    run_record = valid_candidate_run_record(pin)

    def run(command: list[str], **_kwargs: object) -> str:
        if command[1:3] == ["attestation", "verify"]:
            command_label = "pin" if Path(command[3]) == pin_path else "archive"
            return json.dumps(attestations[command_label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)

    with pytest.raises(ValueError, match="exact attested subject"):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=pin_path.read_bytes(),
        )


@pytest.mark.parametrize("wrong_identity", ["certificate", "repository", "head_repository", "workflow_id"])
def test_renamed_candidate_attestation_rejects_foreign_identity(tmp_path, monkeypatch, wrong_identity):
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(
        tmp_path, repository=artifact.APPLICATION_REPOSITORY
    )
    run_record = valid_candidate_run_record(pin)
    if wrong_identity == "certificate":
        result = attestations["archive"][0]["verificationResult"]
        result["signature"]["certificate"]["sourceRepositoryIdentifier"] = "1459542519"
    elif wrong_identity == "workflow_id":
        run_record["workflow_id"] = artifact.CANDIDATE_BUILD_WORKFLOW_ID + 1
    else:
        run_record[wrong_identity] = {"id": 1459542519, "full_name": artifact.APPLICATION_REPOSITORY}

    def run(command, **_kwargs):
        if command[1:3] == ["attestation", "verify"]:
            label = "pin" if Path(command[3]) == pin_path else "archive"
            return json.dumps(attestations[label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)
    message = "exact attested subject" if wrong_identity == "certificate" else "repository or workflow identity"
    with pytest.raises(ValueError, match=message):
        artifact.verify_candidate_attestations(pin, pin_path, archive_path, pin_raw=pin_path.read_bytes())


def test_candidate_attestation_rejects_a_failed_producer_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path)
    run_record = {**valid_candidate_run_record(pin), "conclusion": "failure"}

    def run(command: list[str], **_kwargs: object) -> str:
        if command[1:3] == ["attestation", "verify"]:
            label = "pin" if Path(command[3]) == pin_path else "archive"
            return json.dumps(attestations[label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)

    with pytest.raises(ValueError, match="completed successfully"):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=pin_path.read_bytes(),
        )


def test_candidate_attestation_rejects_an_in_progress_same_run_consumer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path)
    run_record = {**valid_candidate_run_record(pin), "status": "in_progress", "conclusion": None}

    def run(command: list[str], **_kwargs: object) -> str:
        if command[1:3] == ["attestation", "verify"]:
            label = "pin" if Path(command[3]) == pin_path else "archive"
            return json.dumps(attestations[label])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)
    with pytest.raises(ValueError, match="completed successfully"):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=pin_path.read_bytes(),
        )


@pytest.mark.parametrize(
    "field",
    [
        "workflow.ref",
        "workflow.repository",
        "workflow.path",
        "dependency.uri",
        "dependency.digest",
        "builder.id",
        "metadata.invocationId",
        "duplicate",
        "run.status",
        "run.conclusion",
        "run.head_sha",
        "run.head_branch",
        "run.event",
        "run.run_attempt",
        "run.path",
    ],
)
def test_candidate_attestation_rejects_every_producer_binding_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
) -> None:
    pin, pin_path, archive_path, attestations = write_candidate_attestation_subjects(tmp_path)
    attestation = copy.deepcopy(attestations["pin"])
    run_record = valid_candidate_run_record(pin)
    if field == "duplicate":
        attestation.append(copy.deepcopy(attestation[0]))
    elif field.startswith("run."):
        run_record[field.removeprefix("run.")] = "mutated"
    else:
        predicate = attestation[0]["verificationResult"]["statement"]["predicate"]
        locations = {
            "workflow.ref": predicate["buildDefinition"]["externalParameters"]["workflow"],
            "workflow.repository": predicate["buildDefinition"]["externalParameters"]["workflow"],
            "workflow.path": predicate["buildDefinition"]["externalParameters"]["workflow"],
            "dependency.uri": predicate["buildDefinition"]["resolvedDependencies"][0],
            "dependency.digest": predicate["buildDefinition"]["resolvedDependencies"][0]["digest"],
            "builder.id": predicate["runDetails"]["builder"],
            "metadata.invocationId": predicate["runDetails"]["metadata"],
        }
        locations[field][field.rsplit(".", 1)[1]] = "mutated"

    def run(command: list[str], **_kwargs: object) -> str:
        if command[1:3] == ["attestation", "verify"]:
            return json.dumps(attestation if Path(command[3]) == pin_path else attestations["archive"])
        return json.dumps(run_record)

    monkeypatch.setattr(artifact, "_run", run)
    with pytest.raises(
        ValueError,
        match="exact attested subject and producer run|identity or conclusion changed|completed successfully",
    ):
        artifact.verify_candidate_attestations(
            pin,
            pin_path,
            archive_path,
            pin_raw=pin_path.read_bytes(),
        )


def test_run_candidate_is_one_fail_closed_validation_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    pin_path = write_pin(tmp_path / "candidate.json", pin)
    paths = {name: tmp_path / f"{name}.json" for name in ("archive", "sbom", "metadata", "provenance")}
    evidence = tmp_path / "evidence.json"
    calls: list[str] = []
    monkeypatch.setattr(
        artifact,
        "validate_candidate_inputs",
        lambda *_args, **_kwargs: calls.append("validate") or {},
    )
    monkeypatch.setattr(
        artifact,
        "verify_candidate_attestations",
        lambda *_args, **_kwargs: calls.append("attest") or {},
    )
    monkeypatch.setattr(
        artifact,
        "load_candidate_archive",
        lambda *_args, **_kwargs: calls.append("load") or artifact.image_reference(pin),
    )
    monkeypatch.setattr(
        artifact,
        "_remove_candidate_image",
        lambda reference: calls.append(f"remove:{reference}"),
    )

    @contextmanager
    def staged_archive(*_args: object, **_kwargs: object) -> object:
        calls.append("stage-archive")
        yield paths["archive"]

    @contextmanager
    def staged_pin(*_args: object, **_kwargs: object) -> object:
        calls.append("stage-pin")
        yield pin_path

    monkeypatch.setattr(artifact, "stage_candidate_archive", staged_archive)
    monkeypatch.setattr(artifact, "stage_candidate_pin", staged_pin)
    monkeypatch.setattr(
        artifact,
        "run_artifact_test",
        lambda *_args, **kwargs: calls.append(f"run:{kwargs['provenance_verified']}") or {"status": "passed"},
    )

    assert (
        artifact.main(
            [
                "run-candidate",
                "--pin",
                str(pin_path),
                "--archive",
                str(paths["archive"]),
                "--sbom",
                str(paths["sbom"]),
                "--metadata",
                str(paths["metadata"]),
                "--provenance",
                str(paths["provenance"]),
                "--evidence",
                str(evidence),
            ]
        )
        == 0
    )
    assert calls == [
        "stage-archive",
        "validate",
        "stage-pin",
        "attest",
        "load",
        "run:True",
        f"remove:{artifact.candidate_archive_reference(pin)}",
        f"remove:{artifact.image_reference(pin)}",
    ]
    candidate_options = {
        option
        for action in artifact.parser()._subparsers._group_actions[0].choices["run-candidate"]._actions
        for option in action.option_strings
    }
    assert "--provenance-verified" not in candidate_options


def test_run_candidate_attests_and_loads_the_same_private_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    pin_path = write_pin(tmp_path / "candidate.json", pin)
    paths = {name: tmp_path / f"{name}.json" for name in ("archive", "sbom", "metadata", "provenance")}
    staged_archive = tmp_path / "private.oci.tar"
    observed: dict[str, Path] = {}
    observed_pin_raw: list[bytes] = []
    monkeypatch.setattr(artifact, "validate_candidate_inputs", lambda *_args, **_kwargs: {})

    def attest(
        _pin: object,
        staged_pin: Path,
        archive_path: Path,
        *,
        pin_raw: bytes,
    ) -> dict[str, object]:
        observed["pin"] = staged_pin
        observed["attest"] = archive_path
        observed_pin_raw.append(pin_raw)
        return {}

    monkeypatch.setattr(artifact, "verify_candidate_attestations", attest)

    @contextmanager
    def staged(*_args: object, **_kwargs: object) -> object:
        yield staged_archive

    monkeypatch.setattr(artifact, "stage_candidate_archive", staged)

    def load(_pin: object, archive_path: Path) -> str:
        observed["load"] = archive_path
        return artifact.image_reference(pin)

    monkeypatch.setattr(artifact, "load_candidate_archive", load)
    monkeypatch.setattr(artifact, "run_artifact_test", lambda *_args, **_kwargs: {"status": "passed"})
    monkeypatch.setattr(artifact, "_remove_candidate_images", lambda *_args: None)

    assert (
        artifact.main(
            [
                "run-candidate",
                "--pin",
                str(pin_path),
                "--archive",
                str(paths["archive"]),
                "--sbom",
                str(paths["sbom"]),
                "--metadata",
                str(paths["metadata"]),
                "--provenance",
                str(paths["provenance"]),
                "--evidence",
                str(tmp_path / "evidence.json"),
            ]
        )
        == 0
    )
    assert observed["attest"] == staged_archive
    assert observed["load"] == staged_archive
    assert observed["pin"].name == "verification-candidate.json"
    assert not observed["pin"].exists()
    assert observed_pin_raw == [pin_path.read_bytes()]


@pytest.mark.parametrize(
    "failing_stage",
    ["stage-archive", "validate", "stage-pin", "attest", "load"],
)
def test_run_candidate_removes_stale_evidence_before_early_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failing_stage: str,
) -> None:
    pin_path = write_pin(tmp_path / "candidate.json", valid_candidate_pin())
    paths = {name: tmp_path / f"{name}.json" for name in ("archive", "sbom", "metadata", "provenance")}
    evidence = tmp_path / "evidence.json"
    evidence.write_text('{"status":"stale"}\n', encoding="utf-8")

    def stage(name: str) -> Callable[..., object]:
        def run(*_args: object, **_kwargs: object) -> object:
            if name == failing_stage:
                raise ValueError(f"{name} failed")
            return {}

        return run

    monkeypatch.setattr(artifact, "validate_candidate_inputs", stage("validate"))
    monkeypatch.setattr(artifact, "verify_candidate_attestations", stage("attest"))
    monkeypatch.setattr(artifact, "load_candidate_archive", stage("load"))

    @contextmanager
    def staged_archive(*_args: object, **_kwargs: object) -> object:
        if failing_stage == "stage-archive":
            raise ValueError("stage-archive failed")
        yield paths["archive"]

    @contextmanager
    def staged_pin(*_args: object, **_kwargs: object) -> object:
        if failing_stage == "stage-pin":
            raise ValueError("stage-pin failed")
        yield pin_path

    monkeypatch.setattr(artifact, "stage_candidate_archive", staged_archive)
    monkeypatch.setattr(artifact, "stage_candidate_pin", staged_pin)
    monkeypatch.setattr(artifact, "run_artifact_test", lambda *_args, **_kwargs: {"status": "passed"})

    with pytest.raises(ValueError, match=f"{failing_stage} failed"):
        artifact.main(
            [
                "run-candidate",
                "--pin",
                str(pin_path),
                "--archive",
                str(paths["archive"]),
                "--sbom",
                str(paths["sbom"]),
                "--metadata",
                str(paths["metadata"]),
                "--provenance",
                str(paths["provenance"]),
                "--evidence",
                str(evidence),
            ]
        )
    assert not evidence.exists()


def test_run_candidate_cleans_created_tags_when_runtime_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    pin_path = write_pin(tmp_path / "candidate.json", pin)
    paths = {name: tmp_path / f"{name}.json" for name in ("archive", "sbom", "metadata", "provenance")}
    removed: list[str] = []
    monkeypatch.setattr(artifact, "validate_candidate_inputs", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(artifact, "verify_candidate_attestations", lambda *_args, **_kwargs: {})

    @contextmanager
    def staged(*_args: object, **_kwargs: object) -> object:
        yield paths["archive"]

    monkeypatch.setattr(artifact, "stage_candidate_archive", staged)
    monkeypatch.setattr(artifact, "load_candidate_archive", lambda *_args: artifact.image_reference(pin))
    monkeypatch.setattr(
        artifact,
        "run_artifact_test",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("runtime failed")),
    )
    monkeypatch.setattr(artifact, "_remove_candidate_image", removed.append)

    with pytest.raises(ValueError, match="runtime failed"):
        artifact.main(
            [
                "run-candidate",
                "--pin",
                str(pin_path),
                "--archive",
                str(paths["archive"]),
                "--sbom",
                str(paths["sbom"]),
                "--metadata",
                str(paths["metadata"]),
                "--provenance",
                str(paths["provenance"]),
                "--evidence",
                str(tmp_path / "evidence.json"),
            ]
        )
    assert removed == [
        artifact.candidate_archive_reference(pin),
        artifact.image_reference(pin),
    ]


def test_candidate_comparison_removes_stale_evidence_before_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evidence = tmp_path / "comparison.json"
    evidence.write_text('{"status":"stale"}\n', encoding="utf-8")
    monkeypatch.setattr(
        artifact,
        "load_pin",
        lambda *_args, expected_state="ready": (
            valid_candidate_pin() if expected_state == "candidate" else artifact.FROZEN_LEGACY_SAFE_SESSION_PIN
        ),
    )
    monkeypatch.setattr(
        artifact,
        "compare_oracle_candidate_evidence",
        lambda *_args: (_ for _ in ()).throw(ValueError("comparison failed")),
    )

    with pytest.raises(ValueError, match="comparison failed"):
        artifact.main(
            [
                "compare-candidate-evidence",
                "--oracle",
                str(tmp_path / "oracle.json"),
                "--candidate",
                str(tmp_path / "candidate.json"),
                "--oracle-pin",
                str(tmp_path / "oracle-pin.json"),
                "--candidate-pin",
                str(tmp_path / "candidate-pin.json"),
                "--evidence",
                str(evidence),
            ]
        )
    assert not evidence.exists()


def test_candidate_archive_is_privately_staged_rehashed_and_reverified(tmp_path: Path) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    staged_path: Path | None = None

    with artifact.stage_candidate_archive(pin, paths["archive"]) as staged:
        staged_path = staged
        assert staged != paths["archive"]
        assert staged.name == pin["archive"]["asset"]  # type: ignore[index]
        assert staged.is_file()
        assert artifact.file_digest(staged) == pin["archive"]["digest"]  # type: ignore[index]
        assert staged.read_bytes() == paths["archive"].read_bytes()

    assert staged_path is not None
    assert not staged_path.exists()


def test_candidate_archive_private_snapshot_cleans_after_exception(tmp_path: Path) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    staged_path: Path | None = None

    def fail_inside_snapshot() -> None:
        nonlocal staged_path
        with artifact.stage_candidate_archive(pin, paths["archive"]) as staged:
            staged_path = staged
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        fail_inside_snapshot()

    assert staged_path is not None
    assert not staged_path.exists()


def test_candidate_archive_private_staging_rejects_wrong_digest(tmp_path: Path) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    pin["archive"]["digest"] = "sha256:" + "0" * 64  # type: ignore[index]

    with (
        pytest.raises(ValueError, match="digest changed during private staging"),
        artifact.stage_candidate_archive(pin, paths["archive"]),
    ):
        pytest.fail("wrong-digest archive was staged")


def test_candidate_archive_private_staging_rejects_lstat_open_toctou(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    original_fstat = artifact.os.fstat
    source_metadata = paths["archive"].lstat()
    source_check_mutated = False

    def changed_fstat(descriptor: int) -> object:
        nonlocal source_check_mutated
        opened = original_fstat(descriptor)
        if opened.st_dev != source_metadata.st_dev or opened.st_ino != source_metadata.st_ino:
            return opened
        source_check_mutated = True
        fields = list(opened)
        fields[1] += 1
        return artifact.os.stat_result(fields)

    monkeypatch.setattr(artifact.os, "fstat", changed_fstat)
    with (
        pytest.raises(ValueError, match="changed before private staging"),
        artifact.stage_candidate_archive(pin, paths["archive"]),
    ):
        pytest.fail("TOCTOU-mutated archive was staged")
    assert source_check_mutated


def test_candidate_archive_private_staging_rejects_actual_path_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    archive_path = paths["archive"]
    replacement = tmp_path / "replacement.oci.tar"
    replacement.write_bytes(archive_path.read_bytes())
    original_open = Path.open
    replaced = False

    def replacing_open(self: Path, *args: object, **kwargs: object) -> object:
        nonlocal replaced
        if self == archive_path and args and args[0] == "rb" and not replaced:
            replaced = True
            replacement.replace(archive_path)
        return original_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", replacing_open)

    with (
        pytest.raises(ValueError, match="changed before private staging"),
        artifact.stage_candidate_archive(pin, archive_path),
    ):
        pytest.fail("path-replaced archive was staged")
    assert replaced


def test_candidate_archive_private_staging_rejects_growth_without_chasing_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    archive_path = paths["archive"]
    initial_size = archive_path.stat().st_size
    original_open = Path.open
    read_sizes: list[int] = []
    grew = False

    class GrowingReader:
        def __init__(self, handle: object) -> None:
            self.handle = handle

        def __enter__(self) -> GrowingReader:
            return self

        def __exit__(self, *_args: object) -> None:
            self.handle.close()  # type: ignore[attr-defined]

        def fileno(self) -> int:
            return self.handle.fileno()  # type: ignore[attr-defined,no-any-return]

        def read(self, size: int = -1) -> bytes:
            nonlocal grew
            read_sizes.append(size)
            if not grew:
                grew = True
                with original_open(archive_path, "ab") as writer:
                    writer.write(b"x" * 4096)
            return self.handle.read(size)  # type: ignore[attr-defined,no-any-return]

    def growing_open(self: Path, *args: object, **kwargs: object) -> object:
        handle = original_open(self, *args, **kwargs)  # type: ignore[arg-type]
        if self == archive_path and args and args[0] == "rb":
            return GrowingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", growing_open)

    with (
        pytest.raises(ValueError, match="changed during private staging"),
        artifact.stage_candidate_archive(pin, archive_path),
    ):
        pytest.fail("growing archive was staged")
    assert grew
    assert sum(read_sizes) == initial_size + 1


def test_candidate_archive_private_staging_rejects_truncation_during_copy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    archive_path = paths["archive"]
    original_open = Path.open
    truncated = False

    class TruncatingReader:
        def __init__(self, handle: object) -> None:
            self.handle = handle

        def __enter__(self) -> TruncatingReader:
            return self

        def __exit__(self, *_args: object) -> None:
            self.handle.close()  # type: ignore[attr-defined]

        def fileno(self) -> int:
            return self.handle.fileno()  # type: ignore[attr-defined,no-any-return]

        def read(self, size: int = -1) -> bytes:
            nonlocal truncated
            if not truncated:
                truncated = True
                with original_open(archive_path, "r+b") as writer:
                    writer.truncate(0)
            return self.handle.read(size)  # type: ignore[attr-defined,no-any-return]

    def truncating_open(self: Path, *args: object, **kwargs: object) -> object:
        handle = original_open(self, *args, **kwargs)  # type: ignore[arg-type]
        if self == archive_path and args and args[0] == "rb":
            return TruncatingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", truncating_open)

    with (
        pytest.raises(ValueError, match="changed during private staging"),
        artifact.stage_candidate_archive(pin, archive_path),
    ):
        pytest.fail("truncated archive was staged")
    assert truncated


def test_candidate_runtime_rejects_an_unloaded_or_rebound_config_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    inspection = {
        "Id": "sha256:" + "f" * 64,
        "Os": "linux",
        "Architecture": "amd64",
        "Config": {
            "Env": [
                "SERVICE_NAME=verification",
                f"MARTY_RELEASE_VERSION={pin['version']}",
                f"MARTY_UI_SHA={pin['commit']}",
            ],
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/ElevenID/marty-ui",
                "org.opencontainers.image.revision": pin["commit"],
                "org.opencontainers.image.version": pin["version"],
            },
        },
    }
    monkeypatch.setattr(artifact, "_run", lambda *_args, **_kwargs: json.dumps(inspection))

    with pytest.raises(ValueError, match="loaded candidate image identity changed"):
        artifact.run_artifact_test(pin, tmp_path / "evidence.json", provenance_verified=True)


def test_candidate_archive_load_rechecks_exact_config_platform_and_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "candidate.oci.tar"
    calls: list[list[str]] = []
    inspection = {
        "Id": pin["image"]["config_digest"],  # type: ignore[index]
        "Descriptor": {"digest": pin["image"]["digest"]},  # type: ignore[index]
        "Os": "linux",
        "Architecture": "amd64",
        "Config": {
            "Env": [
                "SERVICE_NAME=verification",
                f"MARTY_RELEASE_VERSION={pin['version']}",
                f"MARTY_UI_SHA={pin['commit']}",
            ],
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/ElevenID/marty-ui",
                "org.opencontainers.image.revision": pin["commit"],
                "org.opencontainers.image.version": pin["version"],
            },
        },
    }

    def run(command: list[str], **_kwargs: object) -> str:
        calls.append(command)
        return "Loaded image ID: sha256:display-output-is-not-authoritative" if command[1] == "load" else ""

    monkeypatch.setattr(artifact, "_run", run)
    inspections = iter([None, None, None, inspection, inspection])
    inspected_references: list[str] = []

    def inspect(reference: str) -> dict[str, object] | None:
        inspected_references.append(reference)
        return next(inspections)

    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", inspect)
    monkeypatch.setattr(artifact, "_verify_staged_candidate_archive", lambda *_args: None)
    removed: list[str] = []
    monkeypatch.setattr(artifact, "_remove_candidate_image", removed.append)

    artifact.load_candidate_archive(pin, archive_path)

    assert calls == [
        ["docker", "load", "--input", str(archive_path)],
        [
            "docker",
            "image",
            "tag",
            artifact.candidate_manifest_reference(pin),
            artifact.image_reference(pin),
        ],
    ]
    archive_reference = artifact.candidate_archive_reference(pin)
    exact_archive_reference = artifact.candidate_manifest_reference(pin)
    assert inspected_references == [
        archive_reference,
        exact_archive_reference,
        artifact.image_reference(pin),
        exact_archive_reference,
        artifact.image_reference(pin),
    ]
    assert removed == [artifact.candidate_archive_reference(pin)]


@pytest.mark.parametrize("returncode", [0, 1])
def test_candidate_image_removal_accepts_only_verified_absence(
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
) -> None:
    reference = "ghcr.io/elevenid/marty-ui-verification-candidate:cleanup"
    commands: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> object:
        commands.append(command)
        return artifact.subprocess.CompletedProcess(command, returncode, stdout="", stderr="private")

    monkeypatch.setattr(artifact.subprocess, "run", run)
    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", lambda *_args: None)

    artifact._remove_candidate_image(reference)

    assert commands == [["docker", "image", "rm", "-f", reference]]


def test_candidate_image_removal_rejects_a_still_present_reference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference = "ghcr.io/elevenid/marty-ui-verification-candidate:cleanup"
    monkeypatch.setattr(
        artifact.subprocess,
        "run",
        lambda command, **_kwargs: artifact.subprocess.CompletedProcess(command, 0, stdout="", stderr=""),
    )
    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", lambda *_args: {"Id": "private"})

    with pytest.raises(
        artifact.ArtifactRuntimeError,
        match="remove candidate image did not remove its scoped reference",
    ):
        artifact._remove_candidate_image(reference)


def test_candidate_image_removal_sanitizes_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference = "ghcr.io/elevenid/marty-ui-verification-candidate:cleanup"

    def timeout(command: list[str], **_kwargs: object) -> object:
        raise artifact.subprocess.TimeoutExpired(command, 30, output="private cleanup output")

    monkeypatch.setattr(artifact.subprocess, "run", timeout)

    with pytest.raises(
        artifact.ArtifactRuntimeError,
        match="^remove candidate image could not complete$",
    ) as raised:
        artifact._remove_candidate_image(reference)
    assert "private cleanup output" not in str(raised.value)


def test_candidate_image_inspection_sanitizes_invalid_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reference = "ghcr.io/elevenid/marty-ui-verification-candidate:cleanup"
    monkeypatch.setattr(
        artifact.subprocess,
        "run",
        lambda command, **_kwargs: artifact.subprocess.CompletedProcess(
            command,
            0,
            stdout="private invalid output",
            stderr="",
        ),
    )

    with pytest.raises(
        artifact.ArtifactRuntimeError,
        match="^inspect candidate image returned invalid output$",
    ) as raised:
        artifact._inspect_optional_docker_image(reference)
    assert "private invalid output" not in str(raised.value)


def test_candidate_image_cleanup_attempts_every_unique_scoped_reference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def remove(reference: str) -> None:
        calls.append(reference)
        if reference == "failed":
            raise artifact.ArtifactRuntimeError("private failure")

    monkeypatch.setattr(artifact, "_remove_candidate_image", remove)

    with pytest.raises(
        artifact.ArtifactRuntimeError,
        match="^candidate image cleanup did not remove every scoped reference$",
    ) as raised:
        artifact._remove_candidate_images("failed", "removed", "failed")
    assert calls == ["failed", "removed"]
    assert "private failure" not in str(raised.value)


@pytest.mark.parametrize("preexisting", ["archive", "digest", "verified"])
def test_candidate_archive_load_rejects_preexisting_local_selection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    preexisting: str,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "private.oci.tar"
    inspection = valid_candidate_inspection(pin)
    results = {
        "archive": [inspection],
        "digest": [None, inspection],
        "verified": [None, None, inspection],
    }[preexisting]
    monkeypatch.setattr(artifact, "_verify_staged_candidate_archive", lambda *_args: None)
    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", lambda *_args: results.pop(0))
    monkeypatch.setattr(
        artifact,
        "_run",
        lambda *_args, **_kwargs: pytest.fail("pre-existing image was accepted for candidate load"),
    )

    with pytest.raises(ValueError, match="already exists locally"):
        artifact.load_candidate_archive(pin, archive_path)


@pytest.mark.parametrize("identity", ["manifest", "config"])
def test_candidate_archive_load_requires_both_manifest_and_config_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    identity: str,
) -> None:
    pin = valid_candidate_pin()
    archive_path = tmp_path / "private.oci.tar"
    inspection = valid_candidate_inspection(pin)
    if identity == "manifest":
        inspection["Descriptor"] = {"digest": "sha256:" + "0" * 64}
    else:
        inspection["Id"] = "sha256:" + "0" * 64
    inspections = iter([None, None, None, inspection])
    monkeypatch.setattr(artifact, "_verify_staged_candidate_archive", lambda *_args: None)
    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", lambda *_args: next(inspections))
    monkeypatch.setattr(artifact, "_remove_candidate_image", lambda *_args: None)
    monkeypatch.setattr(
        artifact,
        "_run",
        lambda command, **_kwargs: "unstructured loader output" if command[1] == "load" else "",
    )

    with pytest.raises(ValueError, match="loaded candidate image identity changed"):
        artifact.load_candidate_archive(pin, archive_path)


def test_candidate_archive_load_requires_exact_store_binding_after_loader_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_candidate_pin()
    inspections = iter([None, None, None, None])
    monkeypatch.setattr(artifact, "_verify_staged_candidate_archive", lambda *_args: None)
    monkeypatch.setattr(artifact, "_inspect_optional_docker_image", lambda *_args: next(inspections))
    monkeypatch.setattr(artifact, "_remove_candidate_image", lambda *_args: None)
    monkeypatch.setattr(
        artifact,
        "_run",
        lambda *_args, **_kwargs: f"Loaded image: {artifact.candidate_archive_reference(pin)}",
    )

    with pytest.raises(ValueError, match="could not be resolved by its new archive tag"):
        artifact.load_candidate_archive(pin, tmp_path / "private.oci.tar")


@pytest.mark.skipif(
    os.getenv("RUN_CANDIDATE_DOCKER_TESTS") != "true",
    reason="set RUN_CANDIDATE_DOCKER_TESTS=true for the disposable containerd load contract",
)
def test_candidate_archive_real_containerd_rejects_preexisting_wrong_literal_tag(
    tmp_path: Path,
) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    literal_reference = artifact.candidate_archive_reference(pin)
    verified_reference = artifact.image_reference(pin)
    unrelated = tmp_path / "unrelated.tar"
    with tarfile.open(unrelated, mode="w") as archive:
        payload = b"unrelated local image"
        member = tarfile.TarInfo("unrelated.txt")
        member.size = len(payload)
        archive.addfile(member, io.BytesIO(payload))
    artifact._remove_candidate_image(literal_reference)
    artifact._remove_candidate_image(verified_reference)
    try:
        artifact._run(
            ["docker", "image", "import", "--platform", "linux/amd64", str(unrelated), literal_reference],
            label="create unrelated pre-existing candidate tag",
        )
        before = artifact._inspect_optional_docker_image(literal_reference)
        assert before is not None
        with (
            artifact.stage_candidate_archive(pin, paths["archive"]) as staged,
            pytest.raises(ValueError, match="archive tag already exists locally"),
        ):
            artifact.load_candidate_archive(pin, staged)
        after = artifact._inspect_optional_docker_image(literal_reference)
        assert after is not None
        assert after["Id"] == before["Id"]
        assert artifact._inspect_optional_docker_image(verified_reference) is None
    finally:
        artifact._remove_candidate_image(literal_reference)
        artifact._remove_candidate_image(verified_reference)


@pytest.mark.skipif(
    os.getenv("RUN_CANDIDATE_DOCKER_TESTS") != "true",
    reason="set RUN_CANDIDATE_DOCKER_TESTS=true for the disposable containerd load contract",
)
def test_candidate_archive_disposable_containerd_load_contract(tmp_path: Path) -> None:
    pin, paths = write_candidate_bundle(tmp_path)
    expected_reference = artifact.candidate_archive_reference(pin)
    exact_archive_reference = artifact.candidate_manifest_reference(pin)
    verified_reference = artifact.image_reference(pin)
    artifact._remove_candidate_image(expected_reference)
    artifact._remove_candidate_image(verified_reference)
    try:
        with artifact.stage_candidate_archive(pin, paths["archive"]) as staged:
            assert artifact.load_candidate_archive(pin, staged) == verified_reference
        inspected = json.loads(
            artifact._run(
                ["docker", "image", "inspect", verified_reference, "--format", "{{json .}}"],
                label="inspect disposable candidate",
            )
        )
        exported_config_digest = artifact._exported_candidate_config_digest(verified_reference, pin, inspected)
        artifact._assert_loaded_candidate_inspection(
            inspected,
            pin,
            exported_config_digest=exported_config_digest,
        )
        assert artifact._inspect_optional_docker_image(exact_archive_reference) is not None
    finally:
        artifact._remove_candidate_image(expected_reference)
        artifact._remove_candidate_image(verified_reference)


def test_oracle_candidate_evidence_comparison_allows_only_documented_runtime_difference(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = {
        "repository": artifact.INTEGRATION_REPOSITORY,
        "commit": "f" * 40,
        "hardened_floor": artifact.HARDENED_HARNESS_FLOOR,
    }
    monkeypatch.setattr(artifact, "harness_subject", lambda: harness)
    oracle_pin = artifact.FROZEN_LEGACY_SAFE_SESSION_PIN
    candidate_pin = valid_candidate_pin()
    common = {
        "classification": "ElevenID-owned artifact integration",
        "official_suite_invoked": False,
        "official_suite_source_modified": False,
        "status": "passed",
        "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
        "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
        "resolver_request_count": 2,
        "harness": harness,
        "started_at": "2026-08-31T00:00:00Z",
        "completed_at": "2026-08-31T00:01:00Z",
    }
    oracle = {
        **common,
        "schema": artifact.EVIDENCE_SCHEMA,
        "subject": artifact.evidence_subject(oracle_pin),
        "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS),
        "safe_session_selection": {
            "reason": "frozen_python_v0.1.71_invalid_leading_identifier",
            "resampled_unsafe_ids": 1,
        },
        "documented_differences": [],
    }
    candidate = {
        **common,
        "schema": artifact.CANDIDATE_EVIDENCE_SCHEMA,
        "subject": artifact.evidence_subject(candidate_pin),
        "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS | artifact.RUST_ONLY_CHECKS),
        "safe_session_selection": {
            "reason": "not_allowlisted_no_resampling",
            "resampled_unsafe_ids": 0,
        },
        "documented_differences": sorted(artifact.DOCUMENTED_TARGET_DIFFERENCES),
    }
    oracle_path = tmp_path / "oracle.json"
    candidate_path = tmp_path / "candidate.json"
    oracle_path.write_text(json.dumps(oracle), encoding="utf-8")
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

    comparison = artifact.compare_oracle_candidate_evidence(
        oracle_path,
        candidate_path,
        oracle_pin,
        candidate_pin,
    )

    assert comparison == {
        "schema": "elevenid.credentials-verifier-candidate-comparison/v1",
        "status": "matched_with_runtime_blocker",
        "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
        "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
        "language_neutral_checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS),
        "candidate_only_checks": sorted(artifact.RUST_ONLY_CHECKS),
        "documented_differences": sorted(artifact.DOCUMENTED_TARGET_DIFFERENCES),
    }

    for label, original in (("oracle", oracle), ("candidate", candidate)):
        for field in original:
            changed_oracle = copy.deepcopy(oracle)
            changed_candidate = copy.deepcopy(candidate)
            target = changed_oracle if label == "oracle" else changed_candidate
            target[field] = None
            oracle_path.write_text(json.dumps(changed_oracle), encoding="utf-8")
            candidate_path.write_text(json.dumps(changed_candidate), encoding="utf-8")
            with pytest.raises(ValueError, match=r".+"):
                artifact.compare_oracle_candidate_evidence(
                    oracle_path,
                    candidate_path,
                    oracle_pin,
                    candidate_pin,
                )


@pytest.mark.parametrize("repository", artifact.APPLICATION_REPOSITORIES)
def test_oracle_transaction_comparison_requires_real_positive_runtime_clearance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    repository: str,
) -> None:
    harness = {
        "repository": artifact.INTEGRATION_REPOSITORY,
        "commit": "f" * 40,
        "hardened_floor": artifact.HARDENED_HARNESS_FLOOR,
    }
    monkeypatch.setattr(artifact, "harness_subject", lambda: harness)
    oracle_pin = artifact.FROZEN_LEGACY_SAFE_SESSION_PIN
    transaction_pin = {**valid_transaction_pin(), "repository": repository}
    common = {
        "classification": "ElevenID-owned artifact integration",
        "official_suite_invoked": False,
        "official_suite_source_modified": False,
        "status": "passed",
        "resolver_request_count": 2,
        "harness": harness,
        "started_at": "2026-09-01T00:00:00Z",
        "completed_at": "2026-09-01T00:01:00Z",
    }
    oracle = {
        **common,
        "schema": artifact.EVIDENCE_SCHEMA,
        "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
        "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
        "subject": artifact.evidence_subject(oracle_pin),
        "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS),
        "safe_session_selection": {
            "reason": "frozen_python_v0.1.71_invalid_leading_identifier",
            "resampled_unsafe_ids": 1,
        },
        "documented_differences": [],
    }
    transaction = {
        **common,
        "schema": artifact.TRANSACTION_EVIDENCE_SCHEMA,
        "release_clearance": artifact.RELEASE_CLEARANCE_ELIGIBLE,
        "blockers": [],
        "subject": artifact.evidence_subject(transaction_pin),
        "checks": sorted(artifact.CANDIDATE_REQUIRED_CHECKS),
        "safe_session_selection": {
            "reason": "not_allowlisted_no_resampling",
            "resampled_unsafe_ids": 0,
        },
        "documented_differences": sorted(artifact.DOCUMENTED_TARGET_DIFFERENCES),
    }
    oracle_path = tmp_path / "oracle.json"
    transaction_path = tmp_path / "transaction.json"
    oracle_path.write_text(json.dumps(oracle), encoding="utf-8")
    transaction_path.write_text(json.dumps(transaction), encoding="utf-8")

    comparison = artifact.compare_oracle_transaction_evidence(
        oracle_path,
        transaction_path,
        oracle_pin,
        transaction_pin,
    )

    assert comparison == {
        "schema": "elevenid.credentials-verifier-transaction-comparison/v1",
        "status": "matched",
        "release_clearance": artifact.RELEASE_CLEARANCE_ELIGIBLE,
        "blockers": [],
        "language_neutral_checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS),
        "transaction_only_checks": sorted(
            {artifact.POSITIVE_OID4VP_CHECK} | artifact.RUST_ONLY_CHECKS
        ),
        "documented_differences": sorted(artifact.DOCUMENTED_TARGET_DIFFERENCES),
    }

    other_repository = next(name for name in artifact.APPLICATION_REPOSITORIES if name != repository)
    foreign_subject = {**transaction["subject"], "repository": other_repository}
    transaction_path.write_text(json.dumps({**transaction, "subject": foreign_subject}), encoding="utf-8")
    with pytest.raises(ValueError, match="transaction evidence subject changed"):
        artifact.compare_oracle_transaction_evidence(oracle_path, transaction_path, oracle_pin, transaction_pin)

    for field, value, message in (
        ("release_clearance", artifact.RELEASE_CLEARANCE_BLOCKED, "did not earn"),
        ("blockers", [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER], "did not earn"),
        ("checks", sorted(artifact.CANDIDATE_REQUIRED_CHECKS - {artifact.POSITIVE_OID4VP_CHECK}), "complete"),
    ):
        changed = copy.deepcopy(transaction)
        changed[field] = value
        transaction_path.write_text(json.dumps(changed), encoding="utf-8")
        with pytest.raises(ValueError, match=message):
            artifact.compare_oracle_transaction_evidence(
                oracle_path,
                transaction_path,
                oracle_pin,
                transaction_pin,
            )


def test_run_transaction_uses_transaction_state_and_removes_stale_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_transaction_pin()
    pin_path = write_pin(tmp_path / "transaction-pin.json", pin)
    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text('{"status":"stale"}\n', encoding="utf-8")
    observed: list[tuple[dict[str, object], bool]] = []

    def run(
        loaded_pin: dict[str, object],
        destination: Path,
        *,
        provenance_verified: bool,
    ) -> dict[str, object]:
        assert not destination.exists()
        observed.append((loaded_pin, provenance_verified))
        return {"status": "passed"}

    monkeypatch.setattr(artifact, "run_artifact_test", run)

    assert (
        artifact.main(
            [
                "run-transaction",
                "--pin",
                str(pin_path),
                "--provenance-verified",
                "--evidence",
                str(evidence_path),
            ]
        )
        == 0
    )
    assert observed == [(pin, True)]


def test_positive_runtime_input_requires_exact_producer_and_public_material(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.delenv("MARTY_VERIFIER_POSITIVE_PRODUCER", raising=False)
    with pytest.raises(ValueError, match="public input producer is required"):
        artifact.positive_oid4vp_public_input()
    producer = tmp_path / "marty-kms-positive-verifier-input.exe"
    producer.write_bytes(b"test binary identity")
    monkeypatch.setenv("MARTY_VERIFIER_POSITIVE_PRODUCER", str(producer))
    monkeypatch.setenv("MARTY_VERIFIER_POSITIVE_PRODUCER_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="digest changed"):
        artifact.positive_oid4vp_public_input()
    monkeypatch.setenv(
        "MARTY_VERIFIER_POSITIVE_PRODUCER_SHA256", hashlib.sha256(producer.read_bytes()).hexdigest()
    )
    value = {
        "presentation": "unsigned",
        "issuer_public_jwk": dict.fromkeys(("kty", "crv", "x", "y", "kid", "alg"), "public"),
    }
    outputs = [json.dumps(value)]
    monkeypatch.setattr(artifact, "_run", lambda *_args, **_kwargs: outputs[0])
    # This exercises transport parsing only; it is not a valid KMS presentation.
    assert artifact.positive_oid4vp_public_input() == value
    for member in ("d", "p", "q", "dp", "dq", "qi", "oth", "k"):
        private = copy.deepcopy(value)
        private["issuer_public_jwk"][member] = "forbidden"
        outputs[0] = json.dumps(private)
        with pytest.raises(ValueError, match="only public JWK fields"):
            artifact.positive_oid4vp_public_input()
    outputs[0] = " " * (128 * 1024 + 1)
    with pytest.raises(ValueError, match="too large"):
        artifact.positive_oid4vp_public_input()


def test_exact_image_positive_oid4vp_gate_requires_complete_runtime_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[list[str], str, int]] = []
    rejections: list[tuple[str, dict, set[str]]] = []
    produced: list[dict] = []
    evidence = {
        "schema": "elevenid.credentials-verifier-positive-runtime/v1",
        "status": "passed",
        "decision": "PASS",
        "verified_claims": {"email": "runtime-gate@example.invalid"},
        "checks": [
            {"check_id": check_id, "outcome": outcome, "code": code}
            for check_id, (outcome, code) in artifact.OID4VP_PASS_CHECK_PROJECTION.items()
        ],
    }

    def run(command: list[str], *, label: str, timeout: int, input_text: str) -> str:
        public_input = json.loads(input_text)
        assert set(public_input) == {"presentation", "issuer_public_jwk"}
        assert set(public_input["issuer_public_jwk"]) == {"kty", "crv", "x", "y", "kid", "alg"}
        assert "~" in public_input["presentation"]
        calls.append((command, label, timeout))
        return json.dumps(evidence)

    public_input = {
        "presentation": "header.payload.signature~disclosure~holder-proof",
        "issuer_public_jwk": dict.fromkeys(("kty", "crv", "x", "y", "kid", "alg"), "synthetic"),
    }

    def produce() -> dict:
        produced.append(public_input)
        return public_input

    def reject(image: str, value: dict, *, expected_errors: set[str]) -> None:
        rejections.append((image, value, expected_errors))

    monkeypatch.setattr(artifact, "positive_oid4vp_public_input", produce)
    monkeypatch.setattr(artifact, "_require_oid4vp_rejection", reject)
    monkeypatch.setattr(artifact, "_run", run)
    reference = artifact.RUST_IMAGE_URI + "@sha256:" + "b" * 64

    assert artifact._run_positive_oid4vp_gate(reference) == evidence
    assert calls == [
        (
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                "none",
                reference,
                "/usr/local/bin/marty-verifier-positive-gate",
            ],
            "exercise exact-image positive OID4VP runtime gate",
            120,
        )
    ]

    assert produced == [public_input]
    assert len(rejections) == 2
    assert all(image == reference for image, _, _ in rejections)
    tampered, private = [value for _, value, _ in rejections]
    assert tampered["presentation"] == "header.payload.Aignature~disclosure~holder-proof"
    assert tampered["issuer_public_jwk"] == public_input["issuer_public_jwk"]
    assert private["presentation"] == public_input["presentation"]
    assert private["issuer_public_jwk"] == dict(public_input["issuer_public_jwk"], d="forbidden")
    assert "d" not in public_input["issuer_public_jwk"]
    assert public_input["presentation"] == "header.payload.signature~disclosure~holder-proof"

    # Neither an accepted mutation nor a failed negative probe may produce a
    # successful transaction check. Exercise failure at either mutation.
    for fail_at in (0, 1):
        attempted = []

        def fail_rejection(*_args: object, **_kwargs: object) -> None:
            attempted.append(None)
            if len(attempted) > fail_at:
                raise ValueError("negative OID4VP rejection failed")

        monkeypatch.setattr(artifact, "_require_oid4vp_rejection", fail_rejection)
        with pytest.raises(ValueError, match="negative OID4VP rejection failed"):
            artifact._run_positive_oid4vp_gate(reference)
        assert len(attempted) == fail_at + 1

    changed = copy.deepcopy(evidence)
    changed["checks"] = changed["checks"][:-1]
    monkeypatch.setattr(artifact, "_run", lambda *_args, **_kwargs: json.dumps(changed))
    with pytest.raises(ValueError, match="canonical check projection"):
        artifact._run_positive_oid4vp_gate(reference)


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "accepted"),
    [
        (2, "", "positive OID4VP runtime gate failed: credential proof did not pass\n", True),
        (2, "", "positive OID4VP runtime gate failed: runtime gate requires only public JWK fields\n", True),
        (0, "", "", False),
        (1, "", "", False),
        (125, "", "Docker startup failure", False),
        (126, "", "permission denied", False),
        (127, "", "binary not found", False),
        (137, "", "", False),
        (2, '{"decision":"PASS"}', "positive OID4VP runtime gate failed: credential proof did not pass", False),
        (2, "", "positive OID4VP runtime gate failed: runtime clock rejected", False),
        (2, "", "unrelated failure with sensitive material", False),
        (2, "", "positive OID4VP runtime gate failed: credential proof did not pass\nextra output", False),
    ],
)
def test_exact_image_negative_gate_requires_verifier_rejection(
    monkeypatch: pytest.MonkeyPatch, returncode: int, stdout: str, stderr: str, accepted: bool,
) -> None:
    observed = []
    reference = artifact.RUST_IMAGE_URI + "@sha256:" + "b" * 64
    public_input = {"presentation": "synthetic-public-input", "issuer_public_jwk": {"d": "forbidden"}}

    def run(command: list[str], **kwargs: object) -> object:
        observed.append((command, kwargs))
        return artifact.subprocess.CompletedProcess(command, returncode, stdout, stderr)

    monkeypatch.setattr(artifact.subprocess, "run", run)
    errors = {"credential proof did not pass", "runtime gate requires only public JWK fields"}
    if accepted:
        artifact._require_oid4vp_rejection(reference, public_input, expected_errors=errors)
    else:
        with pytest.raises(ValueError, match="did not demonstrate the expected verifier rejection") as error:
            artifact._require_oid4vp_rejection(reference, public_input, expected_errors=errors)
        assert "sensitive material" not in str(error.value)
    assert observed == [(
        ["docker", "run", "--rm", "-i", "--network", "none", reference,
         "/usr/local/bin/marty-verifier-positive-gate"],
        {"input": json.dumps(public_input), "capture_output": True, "text": True,
         "timeout": 120, "check": False},
    )]


@pytest.mark.parametrize("failure", [OSError("private detail"), artifact.subprocess.TimeoutExpired("docker", 120)])
def test_exact_image_negative_gate_propagates_process_failures(
    monkeypatch: pytest.MonkeyPatch, failure: Exception,
) -> None:
    def run(*_args: object, **_kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(artifact.subprocess, "run", run)
    with pytest.raises(artifact.ArtifactRuntimeError, match="could not complete") as error:
        artifact._require_oid4vp_rejection("image", {}, expected_errors={"rejected"})
    assert "private detail" not in str(error.value)


def test_default_disabled_start_requires_native_health_without_compatibility_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []
    absent_probes: list[str] = []
    monkeypatch.setattr(
        artifact,
        "_run",
        lambda command, **_kwargs: commands.append(command) or "",
    )
    monkeypatch.setattr(artifact, "_service_port", lambda *_args: 43123)
    monkeypatch.setattr(
        artifact,
        "_wait_for_health",
        lambda *_args: {"status": "healthy", "components": {}},
    )
    monkeypatch.setattr(
        artifact,
        "_assert_compatibility_routes_absent",
        lambda url: absent_probes.append(url),
    )

    base_url = artifact._start_service(
        ["docker", "run", "candidate"],
        "disabled-service",
        artifact.RUST_TARGET,
        label="start disabled",
        compatibility_enabled=False,
    )

    assert commands == [["docker", "run", "candidate"]]
    assert base_url == "http://127.0.0.1:43123"
    assert absent_probes == [base_url]


def test_native_service_health_binds_the_exact_artifact_identity() -> None:
    pin = valid_rust_pin()
    value = {
        "status": "healthy",
        "service": "verification",
        "backend": "rust",
        "version": pin["version"],
        "build_revision": pin["commit"],
    }

    artifact._assert_native_service_health(value, pin)

    for field in value:
        changed = dict(value)
        changed[field] = "changed"
        with pytest.raises(ValueError, match=r".+"):
            artifact._assert_native_service_health(changed, pin)

    with pytest.raises(ValueError, match="shape changed"):
        artifact._assert_native_service_health({**value, "unexpected": True}, pin)


def test_verification_database_snapshot_is_stable_and_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[str] = []

    def run(command: list[str], **_kwargs: object) -> str:
        captured.extend(command)
        return "header\n\\restrict token-one\nCREATE TABLE verification_service.a ();\n\\unrestrict token-one"

    monkeypatch.setattr(artifact, "_run", run)

    assert artifact._verification_database_snapshot("postgres-test") == (
        "header\nCREATE TABLE verification_service.a ();"
    )
    assert "postgres-test" in captured
    assert "--no-owner" in captured
    assert not any(value.startswith("--schema") for value in captured)
    assert "--schema-only" not in captured


def test_verification_migration_heads_are_exact_and_ordered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[str] = []

    def run(command: list[str], **_kwargs: object) -> str:
        captured.extend(command)
        return f"{artifact.EXPECTED_MIGRATION_HEAD}\n"

    monkeypatch.setattr(artifact, "_run", run)

    assert artifact._verification_migration_heads("postgres-test") == [artifact.EXPECTED_MIGRATION_HEAD]
    assert "verification_service.alembic_version" in captured[-1]
    assert "ORDER BY version_num" in captured[-1]


def test_harness_subject_binds_current_commit_and_hardened_ancestry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commit = "f" * 40
    calls: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> str:
        calls.append(command)
        return commit if "rev-parse" in command else ""

    monkeypatch.setattr(artifact, "_run", run)

    assert artifact.harness_subject() == {
        "repository": artifact.INTEGRATION_REPOSITORY,
        "commit": commit,
        "hardened_floor": artifact.HARDENED_HARNESS_FLOOR,
        "script": {
            "path": "scripts/credentials_verifier_artifact.py",
            "digest": artifact.file_digest(Path(artifact.__file__).resolve()),
        },
    }
    assert calls[0][-3:] == ["--quiet", "--ignore-submodules", "--"]
    assert calls[1][-4:] == ["--cached", "--quiet", "--ignore-submodules", "--"]
    assert calls[2][:3] == ["git", "-C", str(artifact.ROOT)]
    assert calls[3][-3:] == ["--is-ancestor", artifact.HARDENED_HARNESS_FLOOR, commit]


@pytest.mark.parametrize("dirty_mode", ["worktree", "index"])
def test_harness_subject_rejects_tracked_modifications(
    monkeypatch: pytest.MonkeyPatch,
    dirty_mode: str,
) -> None:
    call = 0

    def run(_command: list[str], **_kwargs: object) -> str:
        nonlocal call
        call += 1
        if (dirty_mode == "worktree" and call == 1) or (dirty_mode == "index" and call == 2):
            raise artifact.ArtifactRuntimeError("tracked harness changes")
        return ""

    monkeypatch.setattr(artifact, "_run", run)

    with pytest.raises(artifact.ArtifactRuntimeError, match="tracked harness changes"):
        artifact.harness_subject()


def test_migration_commands_preserve_each_images_runtime_contract() -> None:
    rust = artifact._migration_command(
        "rust-image@sha256:digest",
        artifact.RUST_TARGET,
        "verification-network",
        "postgresql://database",
    )
    legacy = artifact._migration_command(
        "python-image@sha256:digest",
        artifact.LEGACY_TARGET,
        "verification-network",
        "postgresql://database",
    )

    assert rust[-4:] == [
        "--entrypoint",
        "/app/services/entrypoint.sh",
        "rust-image@sha256:digest",
        "migrate",
    ]
    assert "SERVICE_NAME=verification" in rust
    assert legacy[-4:] == [
        "python-image@sha256:digest",
        "python",
        "manage_migrations.py",
        "upgrade",
    ]
    assert "--entrypoint" not in legacy


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda value: value.update(name="attacker/image"), "unexpected image"),
        (
            lambda value: value["packages"][0].update(versionInfo="sha256:" + "d" * 64),
            "not bound",
        ),
        (
            lambda value: value.update(packages=value["packages"][:2]),
            "missing required native",
        ),
    ],
)
def test_sbom_rejects_wrong_subject_or_missing_native_package(
    tmp_path: Path,
    mutate: object,
    message: str,
) -> None:
    value = valid_sbom()
    mutate(value)  # type: ignore[operator]
    path = tmp_path / "verification.spdx.json"
    path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        artifact.validate_sbom(path, valid_pin())


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("state",), "awaiting_release", "must be ready"),
        (("repository",), "attacker/example", "does not match its schema"),
        (("release_tag",), "v1.2.3-rc.1", "stable SemVer"),
        (("source_ref",), "refs/tags/v1.2.3", "attested release source"),
        (("image", "uri"), artifact.EXPECTED_IMAGE_URI + ":latest", "unexpected verification image URI"),
        (("image", "digest"), "sha256:" + "B" * 64, "image digest"),
        (("sbom", "digest"), "sha256:" + "d" * 63, "SBOM digest"),
    ],
)
def test_pin_rejects_mutable_or_unreviewed_inputs(
    tmp_path: Path,
    path: tuple[str, ...],
    value: object,
    message: str,
) -> None:
    pin = valid_pin()
    target = pin
    for part in path[:-1]:
        target = target[part]  # type: ignore[assignment,index]
    target[path[-1]] = value  # type: ignore[index]

    with pytest.raises(ValueError, match=message):
        artifact.load_pin(write_pin(tmp_path / "pin.json", pin))


def test_governance_binds_key_to_exact_org_profiles_and_artifact() -> None:
    pin = valid_pin()
    governance = artifact.build_governance(
        pin,
        "ephemeral-api-key",
        "123e4567-e89b-42d3-a456-426614174000",
        "did:web:issuer.integration.invalid",
        vds_only_api_key="vds-only-api-key",
        oid4vp_only_api_key="oid4vp-only-api-key",
    )

    assert governance["component"] == {
        "component_id": "marty-credentials",
        "version": "1.2.3",
        "artifact_digest": "sha256:" + "b" * 64,
        "adapter_id": "verification-service",
        "adapter_version": "1.0.0",
    }
    assert governance["policies"][0]["content"]["required_checks"] == [
        "credential.proof",
        "issuer.trust",
    ]
    assert governance["policies"][1]["content"] == {
        "verifier_id": "did:web:verifier.integration.invalid",
        "presentation_definition_digest": artifact.canonical_digest(artifact.presentation_definition()),
        "required_checks": artifact.OID4VP_REQUIRED_CHECKS,
    }
    assert governance["trust_profiles"][0]["content"] == {
        "trusted_issuers": ["did:web:issuer.integration.invalid"],
        "allow_public_did_fallback": False,
    }
    assert set(governance["clients"][0]["purposes"]) == {
        artifact.SESSION_PURPOSE,
        artifact.DIRECT_PURPOSE,
        artifact.VDS_PURPOSE,
    }
    assert set(governance["clients"][1]["purposes"]) == {artifact.VDS_PURPOSE}
    assert set(governance["clients"][2]["purposes"]) == {
        artifact.SESSION_PURPOSE,
        artifact.DIRECT_PURPOSE,
    }
    assert "ephemeral-api-key" not in json.dumps(governance)
    assert "vds-only-api-key" not in json.dumps(governance)
    assert "oid4vp-only-api-key" not in json.dumps(governance)


def test_missing_required_check_fixture_is_self_consistent() -> None:
    governance = artifact.build_governance(
        valid_pin(),
        "ephemeral-api-key",
        "123e4567-e89b-42d3-a456-426614174000",
        "did:web:issuer.integration.invalid",
    )
    invalid = artifact.invalid_governance_missing_required_check(governance)
    policy = invalid["policies"][0]

    assert policy["content"]["required_checks"] == ["credential.proof"]
    assert policy["content_digest"] == artifact.canonical_digest(policy["content"])


def test_vds_fixture_uses_public_jwk_and_separate_private_key() -> None:
    issuer = "did:web:issuer.integration.invalid"
    private_key, jwk, method_id = artifact.make_vds_key_material(issuer)

    assert set(jwk) == {"kty", "crv", "alg", "x", "y", "kid"}
    assert "d" not in jwk
    assert method_id == f"{issuer}#vdsnc-key"
    assert private_key.public_key().public_numbers().x.to_bytes(32, "big") == __import__("base64").urlsafe_b64decode(
        jwk["x"] + "=="
    )


def test_oid4vp_fixture_is_nonce_audience_bound_and_contains_no_private_jwk() -> None:
    token = artifact.make_oid4vp_jwt("n" * 43, "did:web:verifier.integration.invalid")
    header_segment, payload_segment, signature_segment = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(header_segment + "=="))
    payload = json.loads(base64.urlsafe_b64decode(payload_segment + "=="))

    assert header["alg"] == "EdDSA"
    assert set(header["jwk"]) == {"kty", "crv", "x"}
    assert payload["nonce"] == "n" * 43
    assert payload["aud"] == "did:web:verifier.integration.invalid"
    assert payload["exp"] > payload["iat"]
    assert len(base64.urlsafe_b64decode(signature_segment + "==")) == 64

    nonce_less = artifact.make_oid4vp_jwt(None, "did:web:verifier.integration.invalid")
    nonce_less_payload_segment = nonce_less.split(".")[1]
    nonce_less_payload = json.loads(base64.urlsafe_b64decode(nonce_less_payload_segment + "=="))
    assert "nonce" not in nonce_less_payload


def test_trusted_oid4vp_pass_fixture_projects_all_claim_constraints() -> None:
    value = artifact.trusted_oid4vp_pass_fixture()

    assert value["processing_status"] == "COMPLETED"
    assert value["decision_code"] == "ALL_REQUIRED_CHECKS_PASSED"

    canonical = artifact._assert_canonical(
        value,
        decision="PASS",
        expected_checks=set(artifact.OID4VP_REQUIRED_CHECKS),
        expected_check_projection=artifact.OID4VP_PASS_CHECK_PROJECTION,
        expected_input_digest="sha256:" + "a" * 64,
        expected_verification_method="jwt_vp",
    )

    assert canonical["checks"][-1] == {
        "check_id": "claim.constraints",
        "outcome": "PASSED",
        "code": "CLAIM_CONSTRAINTS_SATISFIED",
    }
    assert value["verified_claims"] is None
    assert value["claim_results"] == []


def test_canonical_projection_requires_exact_vds_check_floor() -> None:
    value = {
        "decision": "PASS",
        "overall_result": "PASS",
        "valid": True,
        "canonical_result": {
            "verification_id": "verification:fixture",
            "decision": "PASS",
            "valid": True,
            "processing_status": "COMPLETED",
            "context": {"transaction_id": "transaction:fixture"},
            "checks": [
                {"check_id": "credential.proof", "outcome": "PASSED"},
                {"check_id": "issuer.trust", "outcome": "PASSED"},
            ],
        },
    }
    value["verification_method"] = "w3c_vc"
    value["canonical_result"]["input_digest"] = "sha256:" + "a" * 64
    assert (
        artifact._assert_canonical(
            value,
            decision="PASS",
            expected_input_digest="sha256:" + "a" * 64,
            expected_verification_method="w3c_vc",
        )
        == value["canonical_result"]
    )

    value["verification_method"] = "jwt_vp"
    with pytest.raises(ValueError, match="verification method projection changed"):
        artifact._assert_canonical(value, decision="PASS", expected_verification_method="w3c_vc")
    value["verification_method"] = "w3c_vc"

    value["canonical_result"]["input_digest"] = "sha256:" + "b" * 64
    with pytest.raises(ValueError, match="canonical input digest changed"):
        artifact._assert_canonical(value, decision="PASS", expected_input_digest="sha256:" + "a" * 64)
    value["canonical_result"]["input_digest"] = "sha256:" + "a" * 64

    value["canonical_result"]["checks"].pop()
    with pytest.raises(ValueError, match="canonical check count changed"):
        artifact._assert_canonical(value, decision="PASS")

    value["decision"] = "FAIL"
    value["overall_result"] = "FAIL"
    value["valid"] = False
    value["canonical_result"] = {
        "verification_id": "verification:fixture",
        "decision": "FAIL",
        "valid": False,
        "processing_status": "COMPLETED",
        "context": {"transaction_id": "transaction:fixture"},
        "checks": [
            {"check_id": "credential.proof", "outcome": "PASSED"},
            {"check_id": "issuer.trust", "outcome": "PASSED"},
        ],
    }
    with pytest.raises(ValueError, match="no failing check"):
        artifact._assert_canonical(value, decision="FAIL")

    value["canonical_result"]["checks"][0]["outcome"] = "FAILED"
    assert artifact._assert_canonical(value, decision="FAIL") == value["canonical_result"]

    value["decision"] = "INDETERMINATE"
    value["overall_result"] = "INDETERMINATE"
    value["canonical_result"]["decision"] = "INDETERMINATE"
    value["canonical_result"]["checks"][0]["outcome"] = "PASSED"
    assert (
        artifact._assert_canonical(
            value,
            decision="INDETERMINATE",
            expected_passed_checks={"credential.proof", "issuer.trust"},
        )
        == value["canonical_result"]
    )


@pytest.mark.parametrize(
    ("decision", "projection"),
    [
        ("PASS", artifact.VDS_PASS_CHECK_PROJECTION),
        ("FAIL", artifact.VDS_FAIL_CHECK_PROJECTION),
    ],
)
def test_vds_projection_requires_exact_outcomes_and_codes(
    decision: str,
    projection: dict[str, tuple[str, str]],
) -> None:
    value = {
        "decision": decision,
        "overall_result": decision,
        "valid": decision == "PASS",
        "canonical_result": {
            "verification_id": "verification:fixture",
            "decision": decision,
            "valid": decision == "PASS",
            "processing_status": "COMPLETED",
            "context": {"transaction_id": "transaction:fixture"},
            "checks": [
                {"check_id": check_id, "outcome": outcome, "code": code}
                for check_id, (outcome, code) in projection.items()
            ],
        },
    }

    artifact._assert_canonical(value, decision=decision, expected_check_projection=projection)

    value["canonical_result"]["checks"][0]["code"] = "WRONG_FAILURE_CATEGORY"
    with pytest.raises(ValueError, match="canonical check projection changed"):
        artifact._assert_canonical(value, decision=decision, expected_check_projection=projection)


def test_session_projection_requires_exact_shape_binding_and_nonce_lifecycle() -> None:
    value = {
        "id": "session-1",
        "organization_id": "org-1",
        "verifier_did": "did:web:verifier.integration.invalid",
        "status": "pending",
        "request_uri": "oid4vp://request?session_id=session-1",
        "nonce": "n" * 43,
        "expires_at": "2026-08-31T15:00:00+00:00",
        "created_at": "2026-08-31T14:50:00+00:00",
    }

    artifact._assert_session(
        value,
        organization_id="org-1",
        expected_status="pending",
        nonce_present=True,
    )

    value["status"] = "failed"
    value["nonce"] = ""
    artifact._assert_session(
        value,
        organization_id="org-1",
        expected_status="failed",
        nonce_present=False,
    )

    value["unexpected"] = True
    with pytest.raises(ValueError, match="session response shape changed"):
        artifact._assert_session(
            value,
            organization_id="org-1",
            expected_status="failed",
            nonce_present=False,
        )


def _pending_session(session_id: str) -> dict[str, object]:
    return {
        "id": session_id,
        "organization_id": "org-1",
        "verifier_did": "did:web:verifier.integration.invalid",
        "status": "pending",
        "request_uri": f"oid4vp://request?session_id={session_id}",
        "nonce": "n" * 43,
        "expires_at": "2026-08-31T15:00:00+00:00",
        "created_at": "2026-08-31T14:50:00+00:00",
    }


def test_safe_session_allowlist_is_exact_and_future_rust_is_not_resampled() -> None:
    for allowed, expected_reason in (
        (artifact.FROZEN_LEGACY_SAFE_SESSION_PIN, "frozen_python_v0.1.71_invalid_leading_identifier"),
        (artifact.REJECTED_RUST_SAFE_SESSION_PIN, "rejected_rust_v1.1.208_invalid_leading_identifier"),
    ):
        assert artifact._safe_session_resample_reason(allowed) == expected_reason

        def mutations(value: object, path: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
            if isinstance(value, dict):
                return [nested for key, item in value.items() for nested in mutations(item, (*path, key))]
            return [path]

        for path in mutations(allowed):
            candidate = json.loads(json.dumps(allowed))
            cursor = candidate
            for key in path[:-1]:
                cursor = cursor[key]
            cursor[path[-1]] = "mutated"
            assert artifact._safe_session_resample_reason(candidate) is None

        with_extra = {**allowed, "unexpected": True}
        assert artifact._safe_session_resample_reason(with_extra) is None

    future_rust = valid_rust_pin()
    assert artifact._safe_session_resample_reason(future_rust) is None


def test_safe_session_creation_discards_only_allowlisted_unsafe_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    sessions = iter([_pending_session("_bad"), _pending_session("-bad"), _pending_session("Aok")])
    calls: list[str] = []

    def create(_method: str, url: str, **_kwargs: object) -> dict[str, object]:
        calls.append(url)
        return next(sessions)

    monkeypatch.setattr(artifact, "_http_json", create)
    selected, resampled, reason = artifact._create_safe_session(
        "https://verifier.invalid",
        {"fixture": True},
        "api-key",
        artifact.FROZEN_LEGACY_SAFE_SESSION_PIN,
        "org-1",
    )

    assert selected["id"] == "Aok"
    assert resampled == 2
    assert reason == "frozen_python_v0.1.71_invalid_leading_identifier"
    assert len(calls) == 3
    assert all(url.endswith("/v1/verification/sessions") and "/submit" not in url for url in calls)


def test_safe_session_creation_does_not_resample_future_rust(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def create(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return _pending_session("_future-rust")

    monkeypatch.setattr(artifact, "_http_json", create)
    selected, resampled, reason = artifact._create_safe_session(
        "https://verifier.invalid",
        {"fixture": True},
        "api-key",
        valid_rust_pin(),
        "org-1",
    )

    assert selected["id"] == "_future-rust"
    assert resampled == 0
    assert reason == "not_allowlisted_no_resampling"
    assert calls == 1


def test_safe_session_creation_allows_digit_leading_identifier(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def create(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return _pending_session("7safe")

    monkeypatch.setattr(artifact, "_http_json", create)
    selected, resampled, _reason = artifact._create_safe_session(
        "https://verifier.invalid",
        {"fixture": True},
        "api-key",
        artifact.FROZEN_LEGACY_SAFE_SESSION_PIN,
        "org-1",
    )

    assert selected["id"] == "7safe"
    assert resampled == 0
    assert calls == 1


def test_safe_session_creation_exhausts_without_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evidence = tmp_path / "evidence.json"
    evidence.write_text('{"status":"stale"}\n', encoding="utf-8")
    calls = 0

    def create(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return _pending_session("_bad")

    def exhaust(
        pin: dict[str, object],
        _evidence_path: Path,
        *,
        provenance_verified: bool,
    ) -> dict[str, object]:
        assert provenance_verified is True
        artifact._create_safe_session(
            "https://verifier.invalid",
            {"fixture": True},
            "api-key",
            pin,
            "org-1",
            max_creations=4,
        )
        raise AssertionError("safe session selection unexpectedly returned")

    monkeypatch.setattr(artifact, "_http_json", create)
    monkeypatch.setattr(artifact, "_run_artifact_test", exhaust)

    with pytest.raises(ValueError, match="exhausted"):
        artifact.run_artifact_test(
            artifact.FROZEN_LEGACY_SAFE_SESSION_PIN,
            evidence,
            provenance_verified=True,
        )
    assert calls == 4
    assert not evidence.exists()


def test_safe_session_creation_rejects_malformed_created_response(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def malformed(*_args: object, **_kwargs: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {"id": "Asafe"}

    monkeypatch.setattr(artifact, "_http_json", malformed)
    with pytest.raises(ValueError, match="session response shape changed"):
        artifact._create_safe_session(
            "https://verifier.invalid",
            {"fixture": True},
            "api-key",
            artifact.FROZEN_LEGACY_SAFE_SESSION_PIN,
            "org-1",
        )
    assert calls == 1


def test_session_selection_evidence_contains_no_ids_or_nonces() -> None:
    evidence = artifact._session_selection_evidence(
        "frozen_python_v0.1.71_invalid_leading_identifier",
        2,
    )
    serialized = json.dumps({"safe_session_selection": evidence})

    assert evidence["resampled_unsafe_ids"] == 2
    assert "session_id" not in serialized
    assert "nonce" not in serialized
    assert "_bad" not in serialized


def test_session_result_limits_legacy_transaction_id_to_the_frozen_oracle() -> None:
    value = {
        "decision": "FAIL",
        "overall_result": "FAIL",
        "valid": False,
        "canonical_result": {
            "verification_id": "verification:session-1",
            "decision": "FAIL",
            "valid": False,
            "processing_status": "COMPLETED",
            "context": {"transaction_id": "session-1"},
            "checks": [{"check_id": check, "outcome": "FAILED"} for check in artifact.OID4VP_REQUIRED_CHECKS],
        },
    }

    artifact._assert_session_result(value, "session-1", artifact.LEGACY_TARGET)
    with pytest.raises(ValueError, match="approved compatibility correction"):
        artifact._assert_session_result(value, "session-1", artifact.RUST_TARGET)
    assert (
        artifact._assert_session_result(
            value,
            "session-1",
            artifact.RUST_TARGET,
            defer_known_difference=True,
        )
        == artifact.KNOWN_INELIGIBLE_FAILURE_ID
    )

    value["canonical_result"]["context"]["transaction_id"] = "transaction:session-1"
    artifact._assert_session_result(value, "session-1", artifact.RUST_TARGET)

    value["canonical_result"]["context"]["transaction_id"] = "transaction:unrelated"
    with pytest.raises(ValueError, match="canonical transaction ID changed") as error:
        artifact._assert_session_result(value, "session-1", artifact.RUST_TARGET)
    assert str(error.value) != artifact.KNOWN_INELIGIBLE_FAILURE_MESSAGE


def test_expected_failure_runner_accepts_only_the_bound_regression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pin = valid_rust_pin()
    pin["state"] = "ineligible"
    pin["expected_failure"] = known_ineligible_failure()
    evidence_path = tmp_path / "negative-control.json"

    def reject(_pin: object, private_path: Path, **_kwargs: object) -> None:
        selection = {
            "reason": "rejected_rust_v1.1.208_invalid_leading_identifier",
            "resampled_unsafe_ids": 2,
        }
        private_path.write_text(
            json.dumps(
                {
                    "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS | artifact.RUST_ONLY_CHECKS),
                    "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
                    "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
                    "documented_differences": sorted(
                        artifact.DOCUMENTED_TARGET_DIFFERENCES | {artifact.KNOWN_INELIGIBLE_FAILURE_ID}
                    ),
                    "resolver_request_count": 4,
                    "safe_session_selection": selection,
                }
            ),
            encoding="utf-8",
        )
        raise artifact.ArtifactRunError(
            artifact.KNOWN_INELIGIBLE_FAILURE_MESSAGE,
            selection,
        )

    monkeypatch.setattr(artifact, "run_artifact_test", reject)
    monkeypatch.setattr(
        artifact,
        "harness_subject",
        lambda: {
            "repository": artifact.INTEGRATION_REPOSITORY,
            "commit": "f" * 40,
            "hardened_floor": artifact.HARDENED_HARNESS_FLOOR,
            "script": {
                "path": "scripts/credentials_verifier_artifact.py",
                "digest": "sha256:" + "e" * 64,
            },
        },
    )
    evidence = artifact.run_expected_failure(
        pin,
        evidence_path,
        provenance_verified=True,
    )

    assert evidence["status"] == "expected_failure_observed"
    assert evidence["failure_id"] == artifact.KNOWN_INELIGIBLE_FAILURE_ID
    assert evidence["attempts"] == 1
    assert evidence["safe_session_selection"] == {
        "reason": "rejected_rust_v1.1.208_invalid_leading_identifier",
        "resampled_unsafe_ids": 2,
    }
    assert evidence["release_clearance"] == artifact.RELEASE_CLEARANCE_BLOCKED
    assert evidence["blockers"] == [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER]
    assert set(evidence["checks"]) == artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS | artifact.RUST_ONLY_CHECKS
    assert json.loads(evidence_path.read_text(encoding="utf-8")) == evidence

    def wrong_failure(*_args: object, **_kwargs: object) -> None:
        raise ValueError("different failure")

    monkeypatch.setattr(artifact, "run_artifact_test", wrong_failure)
    with pytest.raises(ValueError, match="unexpected reason"):
        artifact.run_expected_failure(pin, evidence_path, provenance_verified=True)

    calls = 0

    def canonical_omission(*_args: object, **_kwargs: object) -> None:
        nonlocal calls
        calls += 1
        raise ValueError("verification response omitted canonical_result")

    monkeypatch.setattr(artifact, "run_artifact_test", canonical_omission)
    with pytest.raises(ValueError, match="unexpected reason"):
        artifact.run_expected_failure(pin, evidence_path, provenance_verified=True)
    assert calls == 1
    assert not evidence_path.exists()

    def unexpected_pass(_pin: object, private_path: Path, **_kwargs: object) -> dict[str, str]:
        private_path.write_text('{"status":"passed"}\n', encoding="utf-8")
        return {"status": "passed"}

    monkeypatch.setattr(artifact, "run_artifact_test", unexpected_pass)
    with pytest.raises(ValueError, match="unexpectedly passed"):
        artifact.run_expected_failure(pin, evidence_path, provenance_verified=True)
    assert not evidence_path.exists()


def test_artifact_evidence_comparison_allows_only_documented_target_difference() -> None:
    oracle = {
        "status": "passed",
        "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
        "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
        "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS),
        "documented_differences": [],
        "resolver_request_count": 4,
    }
    candidate = {
        "status": "expected_failure_observed",
        "release_clearance": artifact.RELEASE_CLEARANCE_BLOCKED,
        "blockers": [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER],
        "failure_id": artifact.KNOWN_INELIGIBLE_FAILURE_ID,
        "checks": sorted(artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS | artifact.RUST_ONLY_CHECKS),
        "documented_differences": sorted(
            artifact.DOCUMENTED_TARGET_DIFFERENCES | {artifact.KNOWN_INELIGIBLE_FAILURE_ID}
        ),
        "resolver_request_count": 4,
    }

    result = artifact.compare_artifact_evidence(oracle, candidate)

    assert result["status"] == "matched_with_documented_negative_control"
    assert result["release_clearance"] == artifact.RELEASE_CLEARANCE_BLOCKED
    assert result["blockers"] == [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER]
    assert set(result["language_neutral_checks"]) == artifact.EXPECTED_LANGUAGE_NEUTRAL_CHECKS
    assert result["candidate_only_checks"] == sorted(artifact.RUST_ONLY_CHECKS)
    assert set(result["documented_difference_details"]) == (
        artifact.DOCUMENTED_TARGET_DIFFERENCES | {artifact.KNOWN_INELIGIBLE_FAILURE_ID}
    )

    candidate["checks"].remove("canonical.vds-positive-pass")
    with pytest.raises(ValueError, match="candidate raw check set diverged"):
        artifact.compare_artifact_evidence(oracle, candidate)

    candidate["checks"].append("canonical.vds-positive-pass")
    candidate["checks"].remove(next(iter(artifact.RUST_ONLY_CHECKS)))
    with pytest.raises(ValueError, match="candidate raw check set diverged"):
        artifact.compare_artifact_evidence(oracle, candidate)

    candidate["checks"].extend(artifact.RUST_ONLY_CHECKS)
    candidate["checks"].append("unexpected.check")
    with pytest.raises(ValueError, match="candidate raw check set diverged"):
        artifact.compare_artifact_evidence(oracle, candidate)

    candidate["checks"].remove("unexpected.check")
    oracle["checks"].append("unexpected.oracle-check")
    with pytest.raises(ValueError, match="oracle raw check set diverged"):
        artifact.compare_artifact_evidence(oracle, candidate)

    oracle["checks"].remove("unexpected.oracle-check")
    oracle["release_clearance"] = "eligible"
    with pytest.raises(ValueError, match="oracle evidence did not block"):
        artifact.compare_artifact_evidence(oracle, candidate)

    oracle["release_clearance"] = artifact.RELEASE_CLEARANCE_BLOCKED
    candidate["blockers"] = []
    with pytest.raises(ValueError, match="candidate evidence omitted"):
        artifact.compare_artifact_evidence(oracle, candidate)

    candidate["blockers"] = [artifact.OID4VP_POSITIVE_RUNTIME_BLOCKER]
    candidate["documented_differences"].append("undocumented")
    with pytest.raises(ValueError, match="undocumented differences"):
        artifact.compare_artifact_evidence(oracle, candidate)


def test_unknown_field_projection_allows_only_the_documented_privacy_minimization() -> None:
    legacy = {
        "detail": [
            {
                "loc": ["body", "organization_id"],
                "type": "extra_forbidden",
            }
        ]
    }
    assert artifact._assert_extra_field_error(legacy, "organization_id") is None
    assert (
        artifact._assert_extra_field_error(
            {"detail": "Request validation failed"},
            "organization_id",
            allow_minimized_detail=True,
        )
        == artifact.VALIDATION_PRIVACY_DIFFERENCE_ID
    )
    with pytest.raises(ValueError, match="disclosed"):
        artifact._assert_extra_field_error(
            {"detail": "Request validation failed", "field": "organization_id"},
            "organization_id",
            allow_minimized_detail=True,
        )


def test_default_disabled_probe_covers_every_compatibility_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: list[tuple[str, str]] = []

    def absent(method: str, url: str) -> int:
        observed.append((method, url))
        return 404

    monkeypatch.setattr(artifact, "_http_status", absent)
    artifact._assert_compatibility_routes_absent("http://verifier")

    assert observed == [
        ("GET", "http://verifier/v1/verification/health"),
        ("POST", "http://verifier/v1/verification/sessions"),
        ("GET", "http://verifier/v1/verification/sessions/A"),
        ("POST", "http://verifier/v1/verification/sessions/A/submit"),
        ("POST", "http://verifier/v1/verification/verify"),
        ("POST", "http://verifier/v1/verification/verify/vds-nc"),
    ]

    monkeypatch.setattr(
        artifact,
        "_http_status",
        lambda _method, url: 200 if url.endswith("/verify/vds-nc") else 404,
    )
    with pytest.raises(ValueError, match="POST /v1/verification/verify/vds-nc"):
        artifact._assert_compatibility_routes_absent("http://verifier")


def test_health_requires_the_real_native_diagnostic_contract() -> None:
    value = {
        "status": "healthy",
        "native_backend": {
            "available": True,
            "module": "_marty_rs",
            "version": "0.1.46",
            "missing_capabilities": [],
            "error": None,
        },
    }

    artifact._assert_health(value, artifact.LEGACY_TARGET)

    value["native_backend"]["missing_capabilities"] = ["vds_nc_verify"]
    with pytest.raises(ValueError, match="missing required native capabilities"):
        artifact._assert_health(value, artifact.LEGACY_TARGET)


def test_rust_health_requires_canonical_backend_identity() -> None:
    value = {
        "status": "healthy",
        "service": "verification",
        "native_backend": {
            "available": True,
            "module": "marty-verification-service",
            "version": "1.2.3",
            "missing_capabilities": [],
            "error": None,
        },
    }

    artifact._assert_health(value, artifact.RUST_TARGET)

    value["native_backend"]["module"] = "_marty_rs"
    with pytest.raises(ValueError, match="canonical Rust service"):
        artifact._assert_health(value, artifact.RUST_TARGET)


def test_vds_fixture_is_language_neutral_and_uses_standard_signature_base64() -> None:
    issuer = "did:web:issuer.integration.invalid"
    private_key, _jwk, method_id = artifact.make_vds_key_material(issuer)

    barcode = artifact.make_vds_barcode(issuer, method_id, private_key)
    header, payload_json, signature = barcode.split("~")
    payload = json.loads(payload_json)

    assert header == "DC03USA"
    assert payload["_vds"] == {
        "version": "1.0",
        "documentType": "CMC",
        "issuerId": issuer,
        "keyId": method_id,
        "algorithm": "ES256",
    }
    assert artifact.canonical_json(payload).decode("utf-8") == payload_json
    assert len(__import__("base64").b64decode(signature, validate=True)) == 64


def test_vds_private_material_covers_submitted_barcode_and_decoded_claim_sentinels() -> None:
    issuer = "did:web:issuer.integration.invalid"
    private_key, _jwk, method_id = artifact.make_vds_key_material(issuer)
    barcode = artifact.make_vds_barcode(issuer, method_id, private_key)
    tampered = barcode.rsplit("~", 1)[0] + "~" + base64.b64encode(bytes(64)).decode("ascii")

    material = artifact._vds_private_material(tampered)

    assert material[0] == tampered
    assert barcode not in material
    for sentinel in ("dateOfBirth", "documentNumber", "givenNames", "surname", "19900102", "X123456", "ADA", "EXAMPLE"):
        assert sentinel in material
        with pytest.raises(ValueError, match="retained private"):
            artifact._assert_private_material_absent({"decoded": sentinel}, material)
    with pytest.raises(ValueError, match="retained private"):
        artifact._assert_private_material_absent({"submitted": tampered}, material)


def test_expired_terminal_row_requires_complete_minimization(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {
        "status": "expired",
        "presentation_data": None,
        "verified_claims": None,
        "verification_evidence": {"policy": "fixture"},
        "nonce": None,
        "submission_sha256": None,
        "processing_token_sha256": None,
        "processing_started_at": None,
        "processing_expires_at": None,
    }
    monkeypatch.setattr(artifact, "_session_row", lambda _postgres, _session_id: row)

    artifact._assert_expired_row_minimized("postgres", "session", ["sensitive-holder-claim"])

    for field, retained, message in (
        ("presentation_data", "sensitive-holder-claim", "retained raw presentation"),
        ("verified_claims", {"claim": "sensitive-holder-claim"}, "retained raw verified claims"),
        ("nonce", "retained-nonce", "nonce was retained"),
        ("submission_sha256", "unexpected-digest", "rejected submission digest"),
        ("processing_token_sha256", "unexpected-token", "processing_token_sha256 was not cleared"),
        ("processing_started_at", "2026-08-31T00:00:00Z", "processing_started_at was not cleared"),
        ("processing_expires_at", "2026-08-31T00:01:00Z", "processing_expires_at was not cleared"),
        ("verification_evidence", {"raw": "sensitive-holder-claim"}, "retained private"),
    ):
        original = row[field]
        row[field] = retained
        with pytest.raises(ValueError, match=message):
            artifact._assert_expired_row_minimized("postgres", "session", ["sensitive-holder-claim"])
        row[field] = original


def test_malformed_terminal_row_rejects_raw_submission_retention(monkeypatch: pytest.MonkeyPatch) -> None:
    presentation = "header.payload.signature"
    digest = __import__("hashlib").sha256(presentation.encode("utf-8")).hexdigest()
    row = {
        "status": "failed",
        "presentation_data": None,
        "verified_claims": {},
        "verification_evidence": {"submission_sha256": digest},
        "nonce": None,
        "submission_sha256": digest,
        "processing_token_sha256": None,
        "processing_started_at": None,
        "processing_expires_at": None,
    }
    monkeypatch.setattr(artifact, "_session_row", lambda _postgres, _session_id: row)

    artifact._assert_terminal_row_minimized("postgres", "session", presentation, [presentation])

    row["verification_evidence"]["raw_submission"] = presentation
    with pytest.raises(ValueError, match="retained private"):
        artifact._assert_terminal_row_minimized("postgres", "session", presentation, [presentation])


def test_private_material_guard_rejects_retention() -> None:
    artifact._assert_private_material_absent({"decision": "PASS"}, ["secret-value"])
    with pytest.raises(ValueError, match="retained private"):
        artifact._assert_private_material_absent({"evidence": "secret-value"}, ["secret-value"])


def test_health_wait_fails_immediately_when_container_exits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def not_running(arguments: list[str], *, label: str, timeout: int = 60) -> str:
        assert arguments[:3] == ["docker", "inspect", "--format"]
        assert label == "inspect verification service"
        assert timeout == 60
        return "false"

    monkeypatch.setattr(artifact, "_run", not_running)

    with pytest.raises(artifact.ArtifactRuntimeError, match="exited before becoming healthy"):
        artifact._wait_for_health("http://127.0.0.1:8006", "verifier-under-test")
