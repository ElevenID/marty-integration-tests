#!/usr/bin/env python3
"""Resolve and verify the exact Marty stack release used by official suites."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from render_stack_env import image_map, python_artifact_map
from resolve_application_repository import APPLICATION_NAMES, resolve_application_repository

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PIN = ROOT / "conformance" / "stack-under-test.json"
PIN_SCHEMA = "elevenid.official-stack-pin/v1"
STACK_SCHEMA = "marty.stack/v1"
MATERIAL_SCHEMA = "elevenid.official-stack-material/v1"
REPOSITORY = "ElevenID/marty-ui"
PRODUCER_REPOSITORIES = APPLICATION_NAMES
ASSET = "stack-manifest.json"
PUBLIC_VERIFIER_UNAVAILABLE = (
    "Error: failed to choose verifier based on provided bundle issuer: "
    "public good verifier is not available (initialization may have failed)"
)
SEMVER_TAG = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$")
SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
OCI_URI = re.compile(r"^[a-z0-9.-]+/[a-z0-9._/-]+$")


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def load_pin(path: Path = DEFAULT_PIN) -> dict[str, str | None]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != PIN_SCHEMA:
        raise ValueError(f"stack pin must use {PIN_SCHEMA}")
    if data.get("repository") not in PRODUCER_REPOSITORIES:
        raise ValueError("stack pin repository must be an approved application producer")
    if data.get("manifest_asset") != ASSET:
        raise ValueError(f"stack pin manifest_asset must be {ASSET}")
    if not SEMVER_TAG.fullmatch(str(data.get("release_tag", ""))):
        raise ValueError("stack pin release_tag must be a v-prefixed SemVer tag")
    state = data.get("state")
    if state not in {"ready", "awaiting_release"}:
        raise ValueError("stack pin state must be ready or awaiting_release")
    digest = data.get("manifest_sha256")
    if state == "ready" and (not isinstance(digest, str) or not SHA256.fullmatch(digest)):
        raise ValueError("ready stack pin manifest_sha256 must be sha256:<64 lowercase hex>")
    if state == "awaiting_release" and digest is not None:
        raise ValueError("awaiting-release stack pin must not invent a manifest digest")
    marty_commit = data.get("marty_commit")
    checkout_commit = data.get("marty_checkout_commit")
    if not isinstance(marty_commit, str) or not COMMIT.fullmatch(marty_commit):
        raise ValueError("stack pin marty_commit must be a full lowercase SHA")
    if not isinstance(checkout_commit, str) or not COMMIT.fullmatch(checkout_commit):
        raise ValueError("stack pin marty_checkout_commit must be a full lowercase SHA")
    return {
        "schema": str(data["schema"]),
        "state": str(state),
        "repository": str(data["repository"]),
        "release_tag": str(data["release_tag"]),
        "manifest_asset": str(data["manifest_asset"]),
        "manifest_sha256": digest,
        "marty_commit": marty_commit,
        "marty_checkout_commit": checkout_commit,
    }


def resolve_pin(
    pin: dict[str, str | None],
) -> dict[str, str]:
    """Require the repository-reviewed stack pin used by privileged workflows."""
    if pin["state"] != "ready":
        raise ValueError(f"stack pin is awaiting the signed {pin['release_tag']} release and reviewed metadata")
    return {key: str(value) for key, value in pin.items()}


def validate_stack_manifest(path: Path, pin: dict[str, str]) -> dict[str, object]:
    actual_digest = file_sha256(path)
    if actual_digest != pin["manifest_sha256"]:
        raise ValueError(f"stack manifest digest mismatch: got {actual_digest}, expected {pin['manifest_sha256']}")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("schema") != STACK_SCHEMA:
        raise ValueError(f"released stack manifest must use {STACK_SCHEMA}")
    expected_release = f"marty-ui@{pin['release_tag'][1:]}"
    if manifest.get("release") != expected_release:
        raise ValueError(f"released stack is {manifest.get('release')!r}; expected {expected_release!r}")
    components = manifest.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("released stack manifest contains no components")

    names: set[str] = set()
    images: list[dict[str, str]] = []
    marty_components: list[dict] = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("every stack component must be an object")
        name = component.get("name")
        repository = component.get("repository")
        commit = component.get("commit")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError("stack component names must be non-empty and unique")
        names.add(name)
        if not isinstance(repository, str) or not REPOSITORY_NAME.fullmatch(repository):
            raise ValueError(f"{name}: repository must be owner/name")
        if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
            raise ValueError(f"{name}: commit must be a full lowercase SHA")
        if name == "marty-ui":
            marty_components.append(component)
        artifacts = component.get("artifacts")
        if not isinstance(artifacts, list) or not artifacts:
            raise ValueError(f"{name}: at least one artifact is required")
        for artifact in artifacts:
            if not isinstance(artifact, dict) or artifact.get("type") != "oci":
                continue
            uri = artifact.get("uri")
            digest = artifact.get("digest")
            if not isinstance(uri, str) or not OCI_URI.fullmatch(uri) or "@" in uri:
                raise ValueError(f"{name}: OCI URI must be an immutable registry path without tag or digest")
            if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                raise ValueError(f"{name}: OCI artifact must have a sha256 digest")
            images.append(
                {
                    "component": name,
                    "repository": repository,
                    "reference": f"{uri}@{digest}",
                }
            )
    if len(marty_components) != 1 or marty_components[0].get("repository") != pin["repository"]:
        raise ValueError(f"released stack must contain exactly one marty-ui component from {pin['repository']}")
    if marty_components[0].get("commit") != pin["marty_commit"]:
        raise ValueError(
            f"released stack marty-ui commit is {marty_components[0].get('commit')}; expected {pin['marty_commit']}"
        )
    if not images:
        raise ValueError("released stack manifest contains no OCI artifacts")
    try:
        image_map(manifest, allow_historical_three_image=True)
        python_artifact_map(manifest)
    except ValueError as exc:
        raise ValueError(f"released stack cannot render official Compose inputs: {exc}") from exc
    return {
        "schema": MATERIAL_SCHEMA,
        "repository": pin["repository"],
        "release_tag": pin["release_tag"],
        "manifest_asset": pin["manifest_asset"],
        "manifest_path": str(path.resolve()),
        "manifest_sha256": actual_digest,
        "stack_release": expected_release,
        "marty_commit": str(marty_components[0]["commit"]),
        "images": images,
    }


def require_gh() -> str:
    executable = shutil.which("gh")
    if not executable:
        raise ValueError("GitHub CLI is required to download and attest the released stack manifest")
    return executable


def materialize_candidate(
    manifest_path: Path, *, tag: str, source_sha: str, manifest_sha256: str,
    output_dir: Path, producer_repository: str = REPOSITORY,
) -> dict[str, object]:
    """Verify a pre-promotion CD candidate without requiring a public release.

    The producer supplies independent expected identity; the signed subject
    must come from the protected-main product release workflow. The normal
    repository-reviewed release pin is never rewritten or bypassed.
    """
    if producer_repository not in PRODUCER_REPOSITORIES:
        raise ValueError("unsupported candidate producer repository")
    if not SEMVER_TAG.fullmatch(tag) or not COMMIT.fullmatch(source_sha):
        raise ValueError("candidate requires an exact version and source commit")
    if not SHA256.fullmatch(manifest_sha256):
        raise ValueError("candidate requires an independent manifest sha256 digest")
    pin = {
        "repository": producer_repository, "release_tag": tag, "manifest_asset": ASSET,
        "manifest_sha256": manifest_sha256, "marty_commit": source_sha,
    }
    metadata = validate_stack_manifest(manifest_path, pin)
    # New candidates must carry every current KMS-only role. Historical public
    # releases retain their existing compatibility policy in materialize.
    image_map(json.loads(manifest_path.read_text(encoding="utf-8")),
              allow_historical_three_image=False)
    subprocess.run([
        require_gh(), "attestation", "verify", str(manifest_path),
        "--repo", producer_repository,
        "--signer-workflow", f"{producer_repository}/.github/workflows/cd.yml",
        "--source-digest", source_sha, "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners",
    ], check=True)
    if validate_stack_manifest(manifest_path, pin) != metadata:
        raise ValueError("candidate manifest changed during attestation verification")
    output_dir.mkdir(parents=True, exist_ok=False)
    destination = output_dir / ASSET
    payload = manifest_path.read_bytes()
    if f"sha256:{sha256(payload).hexdigest()}" != manifest_sha256:
        raise ValueError("candidate manifest changed before materialization")
    destination.write_bytes(payload)
    (output_dir / "SHA256SUMS").write_text(
        f"{manifest_sha256.removeprefix('sha256:')}  {ASSET}\n", encoding="utf-8",
    )
    metadata.update({
        "manifest_path": str(destination.resolve()),
        "qualification_context": "PRE_PUBLICATION_CANDIDATE",
        "published_release": False,
    })
    return metadata


def verify_published_attestation(gh: str, manifest: Path, pin: dict[str, str], repository: str) -> None:
    producer = pin["repository"]
    command = [
        gh, "attestation", "verify", str(manifest), "--repo", producer,
        "--signer-workflow", f"{producer}/.github/workflows/cd.yml",
        "--source-digest", pin["marty_commit"], "--source-ref", "refs/heads/main",
        "--deny-self-hosted-runners",
    ]
    if repository == producer:
        subprocess.run(command, check=True)
        return
    # Fetch through the retained repository ID and verify the certificate against
    # the recorded release producer. GitHub CLI uses the certificate's original
    # repository name for local bundles.
    with tempfile.TemporaryDirectory(prefix="official-stack-attestation-") as scratch:
        subprocess.run(
            [gh, "attestation", "download", str(manifest), "--repo", repository],
            cwd=scratch, check=True,
        )
        separator = "-" if sys.platform == "win32" else ":"
        bundle = Path(scratch) / (pin["manifest_sha256"].replace(":", separator, 1) + ".jsonl")
        subprocess.run([*command, "--bundle", str(bundle)], check=True)


def download_and_attest(pin: dict[str, str], output_dir: Path) -> Path:
    gh = require_gh()
    repository = resolve_application_repository()
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / pin["manifest_asset"]
    if manifest_path.exists():
        raise FileExistsError(f"refusing to reuse an existing stack manifest: {manifest_path}")
    subprocess.run(
        [
            gh,
            "release",
            "download",
            pin["release_tag"],
            "--repo",
            repository,
            "--pattern",
            pin["manifest_asset"],
            "--dir",
            str(output_dir),
        ],
        check=True,
    )
    if not manifest_path.is_file():
        raise ValueError("GitHub release download did not produce stack-manifest.json")
    # Verify the independent expected hash before asking GitHub to validate its
    # signed build provenance. A mutable release asset cannot silently replace
    # the reviewed stack-under-test pin.
    actual = file_sha256(manifest_path)
    if actual != pin["manifest_sha256"]:
        manifest_path.unlink(missing_ok=True)
        raise ValueError(f"downloaded stack manifest digest is {actual}; expected {pin['manifest_sha256']}")
    verify_published_attestation(gh, manifest_path, pin, repository)
    if file_sha256(manifest_path) != actual:
        raise ValueError("released stack manifest changed during attestation verification")
    checksums = output_dir / "SHA256SUMS"
    if checksums.exists():
        raise FileExistsError(f"refusing to reuse existing release checksums: {checksums}")
    subprocess.run(
        [gh, "release", "download", pin["release_tag"], "--repo", repository,
         "--pattern", "SHA256SUMS", "--dir", str(output_dir)],
        check=True,
    )
    if not checksums.is_file():
        raise ValueError("GitHub release download did not produce SHA256SUMS")
    matching = [line.split(None, 1)[0] for line in checksums.read_text(encoding="utf-8").splitlines()
                if line.endswith(f"  {manifest_path.name}")]
    if matching != [actual.removeprefix("sha256:")]:
        raise ValueError("release checksums do not bind the reviewed stack manifest")
    return manifest_path


def pull_attested_images(metadata: dict) -> None:
    """Acquire each immutable image only after its repository attestation passes."""
    if not isinstance(metadata, dict) or metadata.get("schema") != MATERIAL_SCHEMA:
        raise ValueError("invalid official stack image metadata")
    images = metadata.get("images")
    if not isinstance(images, list) or not images:
        raise ValueError("official stack image metadata has no images")

    for image in images:
        if not isinstance(image, dict):
            raise ValueError("invalid official stack image")
        repository, reference = image.get("repository"), image.get("reference")
        if not isinstance(repository, str) or not REPOSITORY_NAME.fullmatch(repository):
            raise ValueError("invalid official stack image repository")
        if not isinstance(reference, str):
            raise ValueError("invalid official stack image reference")
        uri, _, digest = reference.partition("@")
        if not OCI_URI.fullmatch(uri) or not uri[0].isalnum() or not SHA256.fullmatch(digest):
            raise ValueError("official stack image reference must be digest-pinned")

    def verify_and_pull(image: dict) -> None:
        reference = image["reference"]
        command = ["gh", "attestation", "verify", f"oci://{reference}", "--repo", image["repository"]]
        for delay in (1, 2, 0):
            try:
                result = subprocess.run(
                    command, check=True, stderr=subprocess.PIPE, text=True, timeout=90,
                )
            except subprocess.CalledProcessError as error:
                diagnostic = error.stderr or ""
                if diagnostic:
                    print(diagnostic, file=sys.stderr, end="")
                # Retry only trust-root initialization. A verifier verdict is final.
                if not delay or PUBLIC_VERIFIER_UNAVAILABLE not in diagnostic.splitlines():
                    raise
                time.sleep(delay)
            else:
                if result.stderr:
                    print(result.stderr, file=sys.stderr, end="")
                break
        subprocess.run(["docker", "pull", reference], check=True)

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(verify_and_pull, images))


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate-pin")
    validate.add_argument("--pin", type=Path, default=DEFAULT_PIN)
    pull = commands.add_parser("pull-attested-images")
    pull.add_argument("--metadata", type=Path, required=True)
    materialize = commands.add_parser("materialize")
    materialize.add_argument("--pin", type=Path, default=DEFAULT_PIN)
    materialize.add_argument("--output-dir", type=Path, required=True)
    materialize.add_argument("--metadata-output", type=Path, required=True)
    candidate = commands.add_parser("materialize-candidate")
    candidate.add_argument("--manifest", type=Path, required=True)
    candidate.add_argument("--tag", required=True)
    candidate.add_argument("--producer-repository", choices=PRODUCER_REPOSITORIES, default=REPOSITORY)
    candidate.add_argument("--source-sha", required=True)
    candidate.add_argument("--manifest-sha256", required=True)
    candidate.add_argument("--output-dir", type=Path, required=True)
    candidate.add_argument("--metadata-output", type=Path, required=True)
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "validate-pin":
        pin = load_pin(args.pin.resolve())
        print(json.dumps(pin, indent=2, sort_keys=True))
        return 0
    if args.command == "pull-attested-images":
        pull_attested_images(json.loads(args.metadata.read_text(encoding="utf-8")))
        return 0
    if args.command == "materialize-candidate":
        metadata = materialize_candidate(
            args.manifest.resolve(), tag=args.tag, source_sha=args.source_sha,
            manifest_sha256=args.manifest_sha256, output_dir=args.output_dir.resolve(),
            producer_repository=args.producer_repository,
        )
    else:
        resolved = resolve_pin(load_pin(args.pin.resolve()))
        manifest_path = download_and_attest(resolved, args.output_dir.resolve())
        metadata = validate_stack_manifest(manifest_path, resolved)
    metadata_output = args.metadata_output.resolve()
    metadata_output.parent.mkdir(parents=True, exist_ok=True)
    metadata_output.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(metadata, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"Official stack release error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
