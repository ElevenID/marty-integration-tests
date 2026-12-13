#!/usr/bin/env python3
"""Own the isolated Compose lifecycle for Marty and official test suites.

Marty, the OIDF runner, and the EUDI reference services remain independent
Compose projects. They share only Marty's project-scoped TLS bridge. Every
child command uses the same Docker context. Teardown removes the reference
projects before Marty so their forwarding sidecars detach from its bridge.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import runpy
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import FrameType
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from docker_context import (
    CONTEXT_ENV,
    DOCKER_HUB_TOKEN_UNAVAILABLE,
    docker_command,
    docker_endpoint_is_local,
)
from eudi_test_material import (
    EUDI_KEYSTORE_FILE,
    ROOT_CA_FILE,
    merged_material_environment,
    validate_environment,
    validate_environment_contract,
)
from haip_test_certificates import (
    OID4VP_TRUST_ANCHOR_FILE_ENV,
    issue_verifier_certificate,
    load_verifier_environment,
    validate_oid4vp_trust_anchor,
    validate_verifier_environment,
)
from local_hostname_resolution import resolve_hosts_to
from official_process_environment import subprocess_environment

ROOT = Path(__file__).resolve().parents[1]
RUN_ID = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
REMOTE_UI_ROOT = "MARTY_CONFORMANCE_REMOTE_UI_ROOT"
REMOTE_OIDF_ROOT = "OIDF_CONFORMANCE_REMOTE_RUNNER_ROOT"
REMOTE_EUDI_CONFIG_ROOT = "EUDI_CONFORMANCE_CONFIG_ROOT"
EUDI_STARTUP_PATTERNS = {
    "access-certificate-algorithm": re.compile(
        r"NoSuchAlgorithmException|Curve not supported|signing.algorithm", re.IGNORECASE
    ),
    "access-certificate-client-id": re.compile(
        r"Original Client Id|not contained in.*Subject Alternative", re.IGNORECASE
    ),
    "access-certificate-keystore": re.compile(
        r"Could not load (?:the )?Key[Ss]tore|Key[Ss]tore.*(?:not found|failed)", re.IGNORECASE
    ),
    "access-certificate-password": re.compile(r"password was incorrect|UnrecoverableKeyException", re.IGNORECASE),
    "application-startup": re.compile(
        r"Application run failed|BeanCreationException|APPLICATION FAILED TO START", re.IGNORECASE
    ),
    "jvm-memory-exhaustion": re.compile(
        r"^(?:Caused by:\s+)?(?:java\.lang\.)?OutOfMemoryError:|unable to create native thread|Cannot reserve",
        re.IGNORECASE | re.MULTILINE,
    ),
    "jvm-memory-direct-buffer": re.compile(
        r"^(?:Caused by:\s+)?(?:java\.lang\.)?OutOfMemoryError: Direct buffer memory",
        re.IGNORECASE | re.MULTILINE,
    ),
    "jvm-memory-heap": re.compile(
        r"^(?:Caused by:\s+)?(?:java\.lang\.)?OutOfMemoryError: (?:Java heap space|GC overhead limit exceeded)",
        re.IGNORECASE | re.MULTILINE,
    ),
    "jvm-memory-metaspace": re.compile(
        r"^(?:Caused by:\s+)?(?:java\.lang\.)?OutOfMemoryError: (?:Metaspace|Compressed class space)",
        re.IGNORECASE | re.MULTILINE,
    ),
    "jvm-memory-native-thread": re.compile(r"unable to create native thread", re.IGNORECASE),
    "jvm-memory-reservation": re.compile(r"Cannot reserve", re.IGNORECASE),
}
EUDI_ROOT_EXCEPTION = re.compile(
    r"^Caused by:\s+(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*(?:Exception|Error))(?::|$)",
    re.MULTILINE,
)
EUDI_APPLICATION_STARTED = re.compile(r"\bStarted\s+VerifierEndpointApplicationKt\b")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("command", choices=("up", "down", "ps", "logs"))
    result.add_argument("--run-id", default=os.environ.get("OFFICIAL_SUITE_RUN_ID") or os.environ.get("GITHUB_RUN_ID"))
    result.add_argument("--marty-ui", type=Path, required=True, help="pinned marty-ui checkout")
    result.add_argument("--stack-manifest", type=Path, help="attested released stack manifest")
    result.add_argument("--release-ui-revision", help="exact released UI source commit")
    result.add_argument("--marty-prestarted", action="store_true",
                        help="resume the exact KMS-bootstrapped Marty project")
    result.add_argument("--oidf-runner", type=Path, help="pinned official OIDF runner checkout")
    result.add_argument("--oidf", action="store_true", help="include the official OIDF runner project")
    result.add_argument("--eudi", action="store_true", help="include the EUDI reference project")
    result.add_argument(
        "--marty-only",
        action="store_true",
        help="start only the released Marty project for ElevenID-owned product tests",
    )
    result.add_argument(
        "--didcomm-authcrypt",
        action="store_true",
        help="enable the released Marty's deployment-owned DIDComm authcrypt policy overlay",
    )
    result.add_argument(
        "--eudi-material",
        type=Path,
        help="generated EUDI/TLS material; a complete external environment takes precedence",
    )
    result.add_argument("--haip", action="store_true", help="enable Marty's HAIP verifier profile")
    result.add_argument(
        "--haip-material",
        type=Path,
        help="prepared HAIP authority material; Marty issuer-profile public key is certified after startup",
    )
    result.add_argument("--local-build", action="store_true", help="build Marty locally; never release-grade")
    result.add_argument(
        "--retain-on-up-failure",
        action="store_true",
        help=(
            "leave partially started projects available when an up command fails; "
            "the caller must collect diagnostics and run down"
        ),
    )
    return result


def project_names(run_id: str) -> dict[str, str]:
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("run id must use lowercase letters, digits, and internal hyphens")
    return {
        "marty": f"marty-conformance-{run_id}",
        "oidf": f"oidf-runner-{run_id}",
        "eudi": f"eudi-reference-{run_id}",
    }


def configure_haip_environment(
    environment: dict[str, str],
    material_dir: Path | None,
    *,
    require_request_object_trust: bool = False,
    validate_request_object_trust_file: bool = True,
) -> None:
    """Wire the public verifier certificate and independent wallet trust anchor into HAIP."""
    legacy_key_variable = "VERIFIER_" + "SIGNING_KEY_PEM"
    if environment.get(legacy_key_variable, "").strip():
        raise ValueError("direct verifier signing-key input is unsupported; Marty signs as the issuer profile's DID")
    certificate = environment.get("VERIFIER_X509_CERT_PEM", "")
    has_certificate = bool(certificate.strip())
    if has_certificate:
        # Externally issued certification material is always authoritative.
        validated = validate_verifier_environment(certificate)
        trust_anchor_file = environment.get(OID4VP_TRUST_ANCHOR_FILE_ENV, "").strip()
        if trust_anchor_file:
            if validate_request_object_trust_file:
                anchor_path = Path(trust_anchor_file).resolve()
                try:
                    trust_anchor_pem = anchor_path.read_text(encoding="ascii")
                except (OSError, UnicodeError) as exc:
                    raise ValueError(f"cannot read HAIP request-object trust anchor: {anchor_path}") from exc
                validate_oid4vp_trust_anchor(certificate, trust_anchor_pem)
                validated[OID4VP_TRUST_ANCHOR_FILE_ENV] = str(anchor_path)
            else:
                validated[OID4VP_TRUST_ANCHOR_FILE_ENV] = trust_anchor_file
        elif require_request_object_trust:
            raise ValueError(
                f"HAIP EUDI runs require {OID4VP_TRUST_ANCHOR_FILE_ENV}; "
                "the TLS trust store is not a request-object trust policy"
            )
        environment.update(validated)
        return
    if material_dir is None:
        raise ValueError("--haip requires external VERIFIER_X509_CERT_PEM or --haip-material")
    environment.update(load_verifier_environment(material_dir.resolve()))


def cleanup_eudi_environment(environment: dict[str, str], material_dir: Path) -> dict[str, str]:
    """Supply inert Compose substitutions when disposable files were deleted."""
    result = dict(environment)
    directory = material_dir.resolve()
    result.update(
        {
            "EUDI_TEST_MATERIAL_MODE": "external",
            "OIDF_PUBLIC_BASE_URL": "https://cleanup.invalid:8443",
            "OIDF_TLS_HOST_PORT": "8443",
            "OIDF_INTERNAL_TLS_PORT": "8443",
            "OIDF_CONFORMANCE_BRIDGE_ALIAS": "cleanup.invalid",
            "OIDF_TLS_CERT_DIR": str(directory),
            OID4VP_TRUST_ANCHOR_FILE_ENV: str(directory / ROOT_CA_FILE),
            "EUDI_VERIFIER_PUBLIC_URL": "https://cleanup.invalid:28091",
            "EUDI_VERIFIER_TLS_HOST_PORT": "28091",
            "EUDI_WALLET_KIT_HOST_PORT": "29090",
            "EUDI_WALLET_ATTESTER_JWKS_FILE": str(directory / "wallet-attester.jwks.json"),
            "EUDI_VERIFIER_KEYSTORE_FILE": str(directory / EUDI_KEYSTORE_FILE),
            "EUDI_VERIFIER_KEYSTORE_TYPE": "JKS",
            "EUDI_VERIFIER_KEYSTORE_PASSWORD": "unused-cleanup-value",
            "EUDI_VERIFIER_KEYSTORE_ALIAS": "unused-cleanup-value",
            "EUDI_VERIFIER_KEY_PASSWORD": "unused-cleanup-value",
            "EUDI_VERIFIER_SIGNING_ALGORITHM": "ES512",
            "EUDI_VERIFIER_CLIENT_ID_PREFIX": "x509_san_dns",
            "EUDI_VERIFIER_ORIGINAL_CLIENT_ID": "cleanup.invalid",
            "EUDI_TLS_TRUSTSTORE_PASSWORD": "unused-cleanup-value",
            "EUDI_TLS_TRUSTSTORE_ALIAS": "unused-cleanup-value",
        }
    )
    return result


def wait_for_eudi_readiness(environment: dict[str, str]) -> None:
    """Wait for every public EUDI path that the real tests will exercise."""
    try:
        timeout = int(environment.get("EUDI_READINESS_TIMEOUT_SECONDS", "120"))
    except ValueError as exc:
        raise ValueError("EUDI_READINESS_TIMEOUT_SECONDS must be an integer") from exc
    if not 5 <= timeout <= 600:
        raise ValueError("EUDI_READINESS_TIMEOUT_SECONDS must be between 5 and 600")
    wallet_kit = environment.get("EUDI_WALLET_KIT_URL", "").strip() or (
        f"http://127.0.0.1:{environment['EUDI_WALLET_KIT_HOST_PORT']}"
    )
    probes = {
        "Marty public gateway": environment["OIDF_PUBLIC_BASE_URL"] + "/.well-known/openid-configuration",
        "EUDI verifier": environment["EUDI_VERIFIER_PUBLIC_URL"] + "/swagger-ui",
        "EUDI wallet kit": wallet_kit.rstrip("/") + "/health",
    }
    ca_file = Path(environment.get("EUDI_TEST_CA_FILE", ""))
    if not ca_file.is_file():
        candidate = Path(environment.get("OIDF_TLS_CERT_DIR", "")) / ROOT_CA_FILE
        ca_file = candidate if candidate.is_file() else Path()
    verify: bool | str = str(ca_file) if ca_file.is_file() else True
    pending = dict(probes)
    failures: dict[str, str] = {}
    deadline = time.monotonic() + timeout
    resolve_ip = environment.get("OIDF_MARTY_RESOLVE_IP", "").strip()
    resolved_hosts = {
        httpx.URL(url).host for url in probes.values() if httpx.URL(url).host
    }
    with (
        resolve_hosts_to(resolve_ip, resolved_hosts),
        httpx.Client(verify=verify, follow_redirects=True, timeout=5.0) as client,
    ):
        while pending and time.monotonic() < deadline:
            for name, url in list(pending.items()):
                try:
                    response = client.get(url)
                    if response.status_code < 400:
                        pending.pop(name)
                        failures.pop(name, None)
                    else:
                        failures[name] = f"HTTP {response.status_code} from {url}"
                except httpx.HTTPError as exc:
                    failures[name] = f"{url}: {exc}"
            if pending:
                time.sleep(1)
    if pending:
        detail = "; ".join(f"{name}: {failures.get(name, url)}" for name, url in pending.items())
        raise ValueError(f"EUDI services did not become ready within {timeout} seconds: {detail}")


def _absolute_remote_path(value: str, field: str) -> str:
    normalized = value.strip()
    if not normalized or not (PurePosixPath(normalized).is_absolute() or PureWindowsPath(normalized).is_absolute()):
        raise ValueError(f"{field} must be an absolute path on the Docker daemon host")
    return normalized


def _mirrored_checkout(environment: dict[str, str], field: str, local_checkout: Path) -> None:
    remote = _absolute_remote_path(environment.get(field, ""), field)
    local = str(local_checkout.resolve())
    if os.path.normcase(os.path.normpath(remote)) != os.path.normcase(os.path.normpath(local)):
        raise ValueError(
            f"{field} must equal the client checkout path {local!r}; "
            "the current Compose files resolve repository binds before contacting the remote daemon"
        )


def validate_remote_bind_contract(
    args: argparse.Namespace,
    environment: dict[str, str],
) -> None:
    """Fail closed unless every remote-daemon bind root is explicit."""
    _mirrored_checkout(environment, REMOTE_UI_ROOT, args.marty_ui)
    if args.oidf:
        if args.oidf_runner is None:
            raise ValueError("--oidf requires --oidf-runner")
        _mirrored_checkout(environment, REMOTE_OIDF_ROOT, args.oidf_runner)
    if args.eudi:
        _absolute_remote_path(environment.get(REMOTE_EUDI_CONFIG_ROOT, ""), REMOTE_EUDI_CONFIG_ROOT)
        _absolute_remote_path(environment.get("OIDF_TLS_CERT_DIR", ""), "OIDF_TLS_CERT_DIR")
        _absolute_remote_path(
            environment.get("EUDI_VERIFIER_KEYSTORE_FILE", ""),
            "EUDI_VERIFIER_KEYSTORE_FILE",
        )
        _absolute_remote_path(
            environment.get(OID4VP_TRUST_ANCHOR_FILE_ENV, ""),
            OID4VP_TRUST_ANCHOR_FILE_ENV,
        )
        _absolute_remote_path(
            environment.get("EUDI_WALLET_ATTESTER_JWKS_FILE", ""),
            "EUDI_WALLET_ATTESTER_JWKS_FILE",
        )


def child_environment(
    *,
    require_haip: bool = False,
    require_eudi: bool = False,
    haip_material: Path | None = None,
    eudi_material: Path | None = None,
    validate_eudi: bool = True,
) -> dict[str, str]:
    environment = subprocess_environment(os.environ)
    material_mode = environment.get("EUDI_TEST_MATERIAL_MODE", "external").strip() or "external"
    if eudi_material is not None:
        try:
            material_mode, environment = merged_material_environment(eudi_material, environment)
        except (OSError, ValueError):
            if validate_eudi:
                raise
            environment = cleanup_eudi_environment(environment, eudi_material)
            material_mode = "external"
    needs_eudi = require_eudi or eudi_material is not None
    if needs_eudi and not validate_eudi and eudi_material is None:
        try:
            validate_environment_contract(environment)
        except ValueError:
            environment = cleanup_eudi_environment(environment, ROOT / "conformance" / "eudi-material" / "cleanup")
            material_mode = "external"
    local_docker = docker_endpoint_is_local(environment) if needs_eudi else True
    if not local_docker and material_mode == "generated":
        raise ValueError(
            "generated EUDI material cannot be bind-mounted through a remote Docker context; "
            "run on the Docker host or provide externally provisioned material paths"
        )
    if needs_eudi and validate_eudi:
        if local_docker:
            # Local generated and external modes can prove the key, complete
            # chains, aliases, passwords, and Java stores before startup.
            validate_environment(environment)
        else:
            # Remote bind paths belong to the daemon host and are intentionally
            # not opened on this client. Validate their public contract here;
            # run eudi_test_material.py validate on the daemon host itself.
            validate_environment_contract(environment)
    context = environment.get(CONTEXT_ENV, "").strip()
    if context:
        # docker_command validates the named context before any project starts.
        docker_command(["info"])
        environment["DOCKER_CONTEXT"] = context
    if require_haip:
        configure_haip_environment(
            environment,
            haip_material,
            require_request_object_trust=require_eudi,
            validate_request_object_trust_file=local_docker,
        )
    return environment


def configure_project_environment(environment: dict[str, str], projects: dict[str, str]) -> None:
    """Keep Compose interpolation and CLI project selection identical."""
    environment.update(
        {
            "MARTY_CONFORMANCE_PROJECT": projects["marty"],
            "OIDF_CONFORMANCE_PROJECT": projects["oidf"],
            "EUDI_CONFORMANCE_PROJECT": projects["eudi"],
        }
    )


REGISTRY_RETRY_DELAYS = (15, 45)
PINNED_ENVOY_UNAVAILABLE = re.compile(
    r"^Conformance stack error: Pinned Envoy image is unavailable after three acquisition attempts$",
    re.MULTILINE,
)


def project_container_state(project: str, environment: dict[str, str]) -> tuple[str, ...] | None:
    try:
        result = subprocess.run(
            docker_command([
                "ps", "--all", "--no-trunc",
                "--filter", f"label=com.docker.compose.project={project}",
                "--format", "{{.ID}} {{.State}}",
            ]),
            env=environment, capture_output=True, text=True, check=False, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    return tuple(sorted(result.stdout.splitlines()))


def run(command: list[str], environment: dict[str, str], *, native_attestation: bool = False,
        retry_project: str | None = None) -> int:
    print("+", subprocess.list2cmdline(command), flush=True)
    child_env = subprocess_environment(environment, native_attestation=native_attestation)
    if retry_project is None:
        return subprocess.run(command, check=False, env=child_env).returncode

    docker_env = subprocess_environment(environment)
    initial = project_container_state(retry_project, docker_env)
    for delay in (*REGISTRY_RETRY_DELAYS, None):
        result = subprocess.run(command, check=False, env=child_env, stderr=subprocess.PIPE, text=True)
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr, flush=True)
        if (
            not result.returncode or delay is None or initial is None
            or not (
                DOCKER_HUB_TOKEN_UNAVAILABLE.search(result.stderr)
                or PINNED_ENVOY_UNAVAILABLE.search(result.stderr)
            )
            or project_container_state(retry_project, docker_env) != initial
        ):
            return result.returncode
        print(f"Retrying released stack image acquisition in {delay} seconds.", flush=True)
        time.sleep(delay)


def diagnose_released_native_model(args: argparse.Namespace, project: str,
                                   environment: dict[str, str]) -> None:
    """Report only the source location of a swallowed native model exception."""
    if args.stack_manifest is None:
        return
    try:
        ui = args.marty_ui.resolve()
        stack = runpy.run_path(str(ui / "scripts/conformance_stack.py"))
        command = stack["compose_command"](
            project, include_haip=args.haip,
            include_didcomm_authcrypt=args.didcomm_authcrypt,
        )
        rendered = subprocess.run(
            [*command, "config", "--format", "json"], cwd=ui, env=environment,
            capture_output=True, text=True, timeout=30, check=False,
        )
        if rendered.returncode:
            return
        model = json.loads(rendered.stdout)
        native = runpy.run_path(str(ui / "scripts/conformance_native.py"))
        locations: list[str] = []

        def trace(frame: FrameType, event: str, detail: Any) -> Callable[..., Any]:
            if event == "exception":
                error_type = detail[0]
                source = Path(frame.f_code.co_filename)
                if (error_type.__name__ in {"KeyError", "TypeError", "AttributeError",
                                             "IndexError", "OfficialReleaseError"}
                        and source.name in {"conformance_native.py",
                                            "validate_beta_didcomm_configuration.py",
                                            "prepare_official_beta_release.py"}
                        and source.parent == ui / "scripts"):
                    missing = (detail[1].args[0] if error_type is KeyError
                               and detail[1].args else None)
                    field = (f":{missing}" if missing in {"bind", "create_host_path"}
                             else "")
                    locations.append(
                        f"{source.name}:{frame.f_lineno}:{error_type.__name__}{field}")
            return trace

        previous = sys.gettrace()
        try:
            sys.settrace(trace)
            native["validate_model"](model, project=project,
                                      authcrypt=args.didcomm_authcrypt,
                                      local_build=False)
        except ValueError:
            pass
        finally:
            sys.settrace(previous)
        if locations:
            print(f"Released native model diagnostic: {locations[-1]}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        # Diagnostics cannot change the real lane result or expose the model.
        return


def emit_eudi_startup_diagnostic(project: str, environment: dict[str, str]) -> None:
    """Classify verifier startup failure without publishing sensitive logs."""
    selector = [
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.service=eudi-verifier",
    ]
    containers = subprocess.run(
        docker_command(["ps", "--all", "--quiet", *selector]),
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )
    ids = containers.stdout.split() if containers.returncode == 0 else []
    exit_code: int | str = "unavailable"
    oom_killed: bool | str = "unavailable"
    categories: set[str] = set()
    if len(ids) != 1:
        categories.add("container-unavailable")
    else:
        container = ids[0]
        inspected = subprocess.run(
            docker_command(["inspect", "--format", "{{json .State}}", container]),
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )
        if inspected.returncode == 0:
            try:
                state = json.loads(inspected.stdout)
                exit_code = int(state["ExitCode"])
                oom_killed = bool(state["OOMKilled"])
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                categories.add("state-unavailable")
        else:
            categories.add("state-unavailable")
        logs = subprocess.run(
            docker_command(["logs", "--tail", "250", container]),
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )
        if logs.returncode == 0:
            combined = f"{logs.stdout}\n{logs.stderr}"
            categories.update(name for name, pattern in EUDI_STARTUP_PATTERNS.items() if pattern.search(combined))
            categories.update(
                "root-exception-" + re.sub(r"[^a-z0-9]+", "-", match.group(1).lower()).strip("-")
                for match in EUDI_ROOT_EXCEPTION.finditer(combined)
            )
            if EUDI_APPLICATION_STARTED.search(combined):
                categories.add("application-started-before-exit")
        else:
            categories.add("logs-unavailable")
    if oom_killed is True:
        categories.add("container-oom-killed")
    if not categories:
        categories.add("unclassified-startup-failure")
    print("--- EUDI verifier startup diagnostic (redacted) ---", file=sys.stderr)
    print(f"exit-code={exit_code}", file=sys.stderr)
    print(f"oom-killed={str(oom_killed).lower()}", file=sys.stderr)
    print(f"categories={','.join(sorted(categories))}", file=sys.stderr)
    print("--- end EUDI verifier startup diagnostic ---", file=sys.stderr)


def marty_command(
    args: argparse.Namespace,
    projects: dict[str, str],
    action: str,
    *,
    include_haip: bool | None = None,
    resume: bool = False,
) -> list[str]:
    script = args.marty_ui.resolve() / "scripts" / "conformance_stack.py"
    if not script.is_file():
        raise ValueError(f"Marty conformance launcher is missing: {script}")
    command = [sys.executable, str(script), "--project", projects["marty"]]
    if getattr(args, "stack_manifest", None) is not None:
        manifest = args.stack_manifest.resolve()
        if not getattr(args, "release_ui_revision", None):
            raise ValueError("released native stack requires the exact UI source revision")
        command.extend([
            "--stack-manifest", str(manifest),
            "--stack-checksums", str(manifest.with_name("SHA256SUMS")),
            "--release-ui-revision", args.release_ui_revision,
        ])
    if args.haip if include_haip is None else include_haip:
        command.append("--haip")
    if getattr(args, "didcomm_authcrypt", False):
        command.append("--didcomm-authcrypt")
    if args.local_build:
        command.append("--local-build")
    if resume or (getattr(args, "marty_prestarted", False) and action == "up"):
        command.append("--resume")
    command.append(action)
    return command


def haip_activation_command(
    args: argparse.Namespace, projects: dict[str, str], environment: dict[str, str],
    *, released_local_startup: bool,
) -> list[str]:
    command = marty_command(args, projects, "up", include_haip=True, resume=True)
    if (not released_local_startup or args.local_build
            or environment.get("MARTY_CONFORMANCE_SOURCE_MIGRATION_BINARY", "").strip()):
        return command
    help_result = subprocess.run(
        [*command[:2], "--help"], env=subprocess_environment(environment),
        capture_output=True, text=True, check=True, timeout=15,
    )
    if re.search(r"^\s*--activate-haip(?:\s|$)", help_result.stdout, re.MULTILINE):
        command.insert(-1, "--activate-haip")
    return command


def resolve_issuer_did_identity(
    args: argparse.Namespace,
    projects: dict[str, str],
    environment: dict[str, str],
    *,
    timeout_seconds: float = 30,
    poll_seconds: float = 1,
) -> dict[str, object]:
    """Read the public DID identity after its startup registry entry is visible."""
    command = marty_command(args, projects, "issuer-did-identity", include_haip=False)
    deadline = time.monotonic() + timeout_seconds
    last_detail = "issuer DID identity command failed"
    while True:
        print("+", subprocess.list2cmdline(command), flush=True)
        completed = subprocess.run(command, capture_output=True, text=True, check=False, env=environment)
        if not completed.returncode:
            try:
                identity = json.loads(completed.stdout)
            except json.JSONDecodeError:
                last_detail = "Marty issuer DID identity command returned invalid JSON"
            else:
                if (
                    isinstance(identity, dict)
                    and isinstance(identity.get("issuer_did"), str)
                    and identity.get("issuer_did")
                    and isinstance(identity.get("public_jwk"), dict)
                ):
                    return identity
                last_detail = "Marty issuer DID identity command returned no public JWK"
        else:
            last_detail = completed.stderr.strip() or last_detail
        if time.monotonic() >= deadline:
            raise ValueError(f"could not resolve Marty issuer DID: {last_detail}")
        time.sleep(poll_seconds)


def stage_haip_profile_certificate(
    args: argparse.Namespace,
    projects: dict[str, str],
    environment: dict[str, str],
) -> None:
    """Certify the live issuer profile's public DID key without exporting its private key."""
    if args.haip_material is None:
        raise ValueError("issuer-profile HAIP bootstrap requires --haip-material")
    identity = resolve_issuer_did_identity(args, projects, environment)
    report = issue_verifier_certificate(
        args.haip_material.resolve(),
        identity["public_jwk"],
        gateway_url=environment["OIDF_PUBLIC_BASE_URL"],
        retain_authority=args.eudi or getattr(args, "oidf", False),
    )
    print(
        json.dumps(
            {"haip_certificate": report, "issuer_did": identity["issuer_did"]},
            sort_keys=True,
        )
    )
    configure_haip_environment(
        environment,
        args.haip_material,
        require_request_object_trust=args.eudi,
    )


def oidf_command(args: argparse.Namespace, projects: dict[str, str], action: str) -> list[str]:
    if args.oidf_runner is None:
        raise ValueError("--oidf requires --oidf-runner")
    compose_args = {
        "up": ["up", "--detach", "--wait"],
        "cache-check": ["cache-check"],
        "down": ["down", "--volumes", "--remove-orphans"],
        "ps": ["ps"],
        "logs": ["logs", "--no-color"],
    }[action]
    if action == "up" and os.environ.get("MARTY_LOCAL_NATIVE_FUNCTIONAL_BINDING", "").strip():
        compose_args.extend(("--pull", "never", "--no-build"))
    return [
        sys.executable,
        str(ROOT / "scripts" / "oidf_runner_compose.py"),
        "--runner",
        str(args.oidf_runner.resolve()),
        "--prebuilt",
        "--project",
        projects["oidf"],
        "--marty-project",
        projects["marty"],
        "--",
        *compose_args,
    ]


def eudi_command(projects: dict[str, str], action: str) -> list[str]:
    compose_args = {
        "up": ["up", "--detach", "--wait"],
        "prepare-verifier": ["prepare-verifier"],
        "down": ["down", "--volumes", "--remove-orphans"],
        "ps": ["ps"],
        "logs": ["logs", "--no-color"],
    }[action]
    return [
        sys.executable,
        str(ROOT / "scripts" / "eudi_reference_compose.py"),
        "--project",
        projects["eudi"],
        "--marty-project",
        projects["marty"],
        "--",
        *compose_args,
    ]


def components(
    args: argparse.Namespace, projects: dict[str, str], action: str
) -> list[tuple[str, Callable[[], list[str]]]]:
    # HAIP changes runtime environment/mounts, not resource identities. Logs,
    # inspection and teardown use the base graph even after a failed staging
    # operation has removed its disposable certificate.
    entries: list[tuple[str, Callable[[], list[str]]]] = [
        ("marty", lambda: marty_command(args, projects, action, include_haip=args.haip and action == "up"))
    ]
    if args.oidf:
        entries.append(("oidf", lambda: oidf_command(args, projects, action)))
    if args.eudi:
        entries.append(("eudi", lambda: eudi_command(projects, action)))
    if action != "up":
        entries.reverse()
    return entries


def stop_started(
    names: list[str],
    args: argparse.Namespace,
    projects: dict[str, str],
    environment: dict[str, str],
    *,
    marty_include_haip: bool | None = None,
) -> None:
    down = dict(components(args, projects, "down"))
    if marty_include_haip is not None:
        down["marty"] = lambda: marty_command(
            args,
            projects,
            "down",
            include_haip=marty_include_haip,
        )
    for name, command in down.items():
        if name not in names:
            continue
        try:
            run(command(), environment)
        except (OSError, ValueError) as exc:
            print(f"cleanup for {name} failed: {exc}", file=sys.stderr)


def execute(args: argparse.Namespace) -> int:
    if not args.run_id:
        raise ValueError("--run-id, OFFICIAL_SUITE_RUN_ID, or GITHUB_RUN_ID is required")
    if args.marty_only and any((args.oidf, args.eudi, args.haip)):
        raise ValueError("--marty-only cannot be combined with --oidf, --eudi, or --haip")
    if args.haip and not (args.oidf or args.eudi):
        raise ValueError("--haip requires --oidf or --eudi")
    if args.haip_material is not None and not args.haip:
        raise ValueError("--haip-material requires --haip")
    if args.eudi_material is not None and not args.eudi:
        raise ValueError("--eudi-material requires --eudi")
    if args.retain_on_up_failure and args.command != "up":
        raise ValueError("--retain-on-up-failure is valid only for up")
    if not any((args.marty_only, args.oidf, args.eudi)):
        raise ValueError("select --marty-only or at least one of --oidf or --eudi")

    projects = project_names(args.run_id)
    environment = child_environment(
        # Startup validates/stages HAIP below. Non-start operations must not
        # open a certificate that failed staging may already have removed.
        require_haip=False,
        require_eudi=args.eudi,
        haip_material=args.haip_material,
        eudi_material=args.eudi_material,
        # Expired or deleted disposable material must block startup, but must
        # never prevent logs, inspection, or deterministic teardown.
        validate_eudi=args.command == "up",
    )
    configure_project_environment(environment, projects)
    local_docker = docker_endpoint_is_local(environment)
    if not local_docker:
        validate_remote_bind_contract(args, environment)
        if args.command == "up" and args.haip and not environment.get("VERIFIER_X509_CERT_PEM", "").strip():
            raise ValueError(
                "remote Docker HAIP startup requires an externally issued certificate for the configured "
                "issuer-profile DID key; in-run profile certification is local-runner only"
            )
    selected = components(args, projects, args.command)
    if args.command != "up":
        first_failure = 0
        for _name, command in selected:
            result = run(command(), environment)
            if result and not first_failure:
                first_failure = result
        return first_failure

    # Retry only the local released launcher, before running any suite command.
    released_startup = local_docker and getattr(args, "stack_manifest", None) is not None
    startup_options = (
        {"retry_project": projects["marty"]}
        if released_startup and not environment.get("MARTY_LOCAL_NATIVE_FUNCTIONAL_BINDING", "").strip()
        else {}
    )
    started: list[str] = []
    try:
        return start_projects(args, projects, environment, selected, startup_options, started)
    except (OSError, ValueError, subprocess.SubprocessError):
        if started and not args.retain_on_up_failure:
            stop_started(started, args, projects, environment)
        raise


def start_projects(
    args: argparse.Namespace,
    projects: dict[str, str],
    environment: dict[str, str],
    selected: list[tuple[str, Callable[[], list[str]]]],
    startup_options: dict[str, str],
    started: list[str],
) -> int:
    up_entries = selected
    if args.oidf and environment.get("MARTY_LOCAL_NATIVE_FUNCTIONAL_BINDING", "").strip():
        # Check the independent official runner images before Marty creates a project.
        if run(oidf_command(args, projects, "cache-check"), environment):
            return 1
    externally_certified = bool(environment.get("VERIFIER_X509_CERT_PEM", "").strip())
    if args.haip and externally_certified:
        configure_haip_environment(
            environment,
            args.haip_material,
            require_request_object_trust=args.eudi,
        )
    source_override = environment.get("MARTY_CONFORMANCE_SOURCE_MIGRATION_BINARY", "").strip()
    if args.eudi and startup_options and not args.local_build and not source_override:
        # The verifier and its TLS endpoint use only the reference project's
        # private network. Start them before native Marty startup. The bridge,
        # wallet and final public readiness checks stay on the normal path.
        started.append("eudi")
        result = run(eudi_command(projects, "prepare-verifier"), environment)
        if result:
            emit_eudi_startup_diagnostic(projects["eudi"], environment)
            if not args.retain_on_up_failure:
                stop_started(started, args, projects, environment)
            return result
    if args.haip and not externally_certified:
        # Start migrations, KMS, gateway, and the issuer-profile registry before
        # asking the disposable test CA to certify the profile's public DID key.
        # Marty private key material never leaves the signing service/KMS path.
        started.append("marty")
        result = run(marty_command(args, projects, "up", include_haip=False), environment,
                     native_attestation=True, **startup_options)
        if result:
            if not args.retain_on_up_failure:
                stop_started(
                    started,
                    args,
                    projects,
                    environment,
                    marty_include_haip=False,
                )
            return result
        stage_haip_profile_certificate(args, projects, environment)
        activation = haip_activation_command(
            args, projects, environment, released_local_startup=bool(startup_options),
        )
        result = run(
            activation, environment, native_attestation=True,
            **({} if "--activate-haip" in activation else startup_options),
        )
        if result:
            if not args.retain_on_up_failure:
                stop_started(started, args, projects, environment)
            return result
        up_entries = selected[1:]

    for name, command in up_entries:
        # Include a partially created project in cleanup if its up command fails.
        if name not in started:
            started.append(name)
        result = run(command(), environment, native_attestation=name == "marty",
                     **(startup_options if name == "marty" else {}))
        if result:
            if name == "marty":
                diagnose_released_native_model(args, projects["marty"], environment)
            if name == "eudi":
                emit_eudi_startup_diagnostic(projects["eudi"], environment)
            if not args.retain_on_up_failure:
                stop_started(started, args, projects, environment)
            return result
        if name == "eudi":
            wait_for_eudi_readiness(environment)
    return 0


def main(argv: list[str] | None = None) -> int:
    return execute(parser().parse_args(argv))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"Official suite Compose error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
