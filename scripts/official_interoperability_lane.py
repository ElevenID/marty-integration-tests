#!/usr/bin/env python3
"""Run one isolated official-interoperability lane against released artifacts."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import stat
import subprocess
import sys
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from eudi_runtime_diagnostic_contract import (  # noqa: E402
    EUDI_RUNTIME_DIAGNOSTIC_CATEGORIES,
    TOKEN_EXCHANGE_DIAGNOSTIC_CATEGORIES,
    EUDI_RUNTIME_DIAGNOSTIC_SCHEMA,
    MDOC_DEVICE_AUTH_ERROR_KINDS,
)
from haip_test_certificates import (  # noqa: E402
    AUTHORITY_KEY_FILE,
    OID4VP_TRUST_ANCHOR_FILE_ENV,
    OIDF_VERIFIER_ALIAS,
    VERIFICATION_EVIDENCE_BROWSER_AUTOMATION,
    issue_verifier_certificate,
    load_verifier_environment,
)
from official_process_environment import subprocess_environment  # noqa: E402
from official_verification_api import (  # noqa: E402
    PUBLISHED_CONTROL_ENV,
    uses_published_verification_control,
)
from official_suite_checkout import verify_checkout  # noqa: E402
from official_suite_compose import RUN_ID, project_names  # noqa: E402
from oidf_marty_start_verification import gateway_session_id  # noqa: E402
from oidf_mdoc_binding_audit import audit as audit_oidf_mdoc_binding  # noqa: E402
from oidf_sd_jwt_diagnostic_audit import audit as audit_oidf_sd_jwt_diagnostics  # noqa: E402
from render_stack_env import (  # noqa: E402
    REQUIRED_PYTHON_ARTIFACTS,
    image_map,
    immutable_wheel_uri,
    python_artifact_map,
)

LANES = {
    "oid4vci-issuer",
    "oid4vp-final",
    "oid4vp-url-query",
    "oid4vp-mdoc",
    "haip",
    "w3c-v2",
    "eudi",
}
DIGEST_IMAGE = re.compile(r"^[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$")
W3C_API_KEY = re.compile(r"^mk_test_[A-Za-z0-9_-]{1,120}$")
W3C_CONFORMANCE_RATE_LIMIT_RPM = "100000"
W3C_CONFORMANCE_TOKEN_RATE_LIMIT = "100000"
W3C_MANIFEST = ROOT / "conformance" / "w3c-vc-data-model-v2.json"
# Public OID4VCI credential-configuration identifiers are opaque JSON object
# keys.  Marty uses a fragment-like suffix (for example, ``PID#sd-jwt``) to
# distinguish formats for the same credential type, so ``#`` is intentional.
# Keep the fixture channel narrowly printable because these values are also
# copied into runner configuration and diagnostic output.
IDENTIFIER = re.compile(r"^[A-Za-z0-9_.:#/+%@-]{1,256}$")
INITIALIZER_SECRET = re.compile(
    r"(?i)(\b(?:authorization|cookie|password|secret|session(?:_id)?|token|private[_-]?key|api[_-]?key)\b\s*(?:=|:|is)\s*)([^\s,;]+)"
)
W3C_DIAGNOSTIC_LINE = re.compile(
    r"(?i)(?:credential creation failed|credential status allocation|exception|traceback|error|failed)"
)
PROXY_DIAGNOSTIC_CLASSES = {
    "dns-resolution": re.compile(r"(?i)(?:host not found|could not be resolved)"),
    "upstream-connect": re.compile(r"(?i)(?:connect\(\) failed|connection refused)"),
    "upstream-timeout": re.compile(r"(?i)(?:upstream timed out|connection timed out)"),
    "no-live-upstream": re.compile(r"(?i)no live upstreams"),
}
OID4VCI_RUNTIME_DIAGNOSTIC_CLASSES = {
    "key-attestation-policy-unresolved": re.compile(
        r"(?i)key-attestation-bound proof has no resolved tenant issuer policy"
    ),
    "key-attestation-missing": re.compile(r"(?i)issuer profile requires a key-attestation-bound proof"),
    "key-attestation-nonce": re.compile(r"(?i)key attestation nonce does not match"),
    "key-attestation-untrusted-certificate": re.compile(r"(?i)key attestation certificate chain is not trusted"),
    "key-attestation-signature": re.compile(r"(?i)key attestation signature verification failed"),
    "key-attestation-holder-binding": re.compile(
        r"(?i)(?:attested public key|attested key).{0,100}(?:proof|match|binding)"
    ),
    "proof-signature": re.compile(r"(?i)proof (?:jwt )?signature.{0,80}(?:invalid|failed)"),
    "invalid-nonce": re.compile(r"(?i)(?:invalid_nonce|proof nonce is missing, expired, or already used)"),
}
OID4VP_BROWSER_RUNTIME_DIAGNOSTIC_CLASSES = {
    "issuer-did-ambiguous": re.compile(r"(?i)(?:multiple active issuer profiles|issuer DID resolves to multiple)"),
    "issuer-did-not-active": re.compile(r"(?i)Issuer DID is not an active issuer identity"),
    "issuer-profile-binding-incomplete": re.compile(
        r"(?i)issuer (?:DID )?profile has an incomplete (?:signing identity|KMS purpose) binding"
    ),
    "issuer-profile-did-mismatch": re.compile(r"(?i)issuer profile DID binding resolved to a different identity"),
    "signing-service-format-mismatch": re.compile(r"(?i)signing service.{0,160}not configured for credential_format"),
    "signing-algorithm-mismatch": re.compile(
        r"(?i)signing algorithm must match the DID-resolved issuer profile binding"
    ),
    "invalid-signing-identity": re.compile(r"(?i)OID4VP issuer DID returned an invalid signing identity"),
    "request-signing-failed": re.compile(r"(?i)(?:Issuer DID request signing failed|Failed to sign Request Object)"),
    "issuer-resolver-unavailable": re.compile(r"(?i)(?:OID4VP )?issuer DID resolver is unavailable"),
    "public-flow-http-500": re.compile(r"(?i)(?:POST\s+)?/v1/flows/(?:verify|verification-registrations/[a-z0-9_-]+/start).{0,120}\b500\b"),
    "flow-runtime-exception": re.compile(r"(?i)(?:Exception in ASGI application|Traceback \(most recent call last\))"),
}


def w3c_related_resource_allowlist() -> str:
    """Return the reviewed exact-URL allowlist for the pinned official lane."""
    manifest = json.loads(W3C_MANIFEST.read_text(encoding="utf-8"))
    values = manifest.get("deployment", {}).get("related_resource_allowlist")
    if not isinstance(values, list) or not values:
        raise ValueError("W3C deployment related-resource allowlist must be non-empty")

    reviewed: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise ValueError("W3C related-resource allowlist entries must be strings")
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "W3C related-resource allowlist entries must be exact HTTPS URLs "
                "without credentials, query strings, or fragments"
            )
        reviewed.append(value)
    if len(set(reviewed)) != len(reviewed):
        raise ValueError("W3C related-resource allowlist entries must be unique")
    return ",".join(reviewed)


EUDI_RUNTIME_DIAGNOSTIC_CLASSES = {
    "tls-trust": re.compile(
        r"(?i)(?:PKIX path building failed|SSLHandshakeException|"
        r"certificate verify failed|unable to find valid certification path)"
    ),
    "hostname-resolution": re.compile(
        r"(?i)(?:UnknownHostException|name or service not known|temporary failure in name resolution)"
    ),
    "connect-failure": re.compile(r"(?i)(?:connection refused|ConnectException|connect timed out)"),
    "metadata-deserialization": re.compile(
        r"(?i)(?:CredentialIssuerMetadata|issuer metadata|JsonDecodingException|"
        r"MissingFieldException|SerializationException)"
    ),
    "metadata-missing-required-field": re.compile(r"(?i)(?:MissingFieldException|field\b[^\n]{0,80}\bis required)"),
    "metadata-json-type-mismatch": re.compile(
        r"(?i)(?:JsonDecodingException|unexpected JSON token|expected\b[^\n]{0,80}\bbut had)"
    ),
    "metadata-field-credential-configurations-supported": re.compile(r"(?i)credential_configurations_supported"),
    "metadata-field-credential-definition": re.compile(r"(?i)credential_definition"),
    "metadata-field-cryptographic-binding-methods": re.compile(r"(?i)cryptographic_binding_methods_supported"),
    "metadata-field-proof-types": re.compile(r"(?i)proof_types_supported"),
    "metadata-field-signing-algorithms": re.compile(r"(?i)credential_signing_alg_values_supported"),
    "metadata-field-claims": re.compile(r"(?i)(?:\bclaims\b|credentialSubject)"),
    "metadata-field-doctype": re.compile(r"(?i)\bdoctype\b"),
    "metadata-field-vct": re.compile(r"(?i)\bvct\b"),
    "credential-offer": re.compile(r"(?i)(?:credential[_ -]?offer|CredentialOffer|resolveOffer)"),
    "invalid-proof": re.compile(r"(?i)(?:invalid_proof|proof validation failed)"),
    "invalid-nonce": re.compile(r"(?i)(?:invalid_nonce|nonce validation failed)"),
    "unsupported-format": re.compile(
        r"(?i)(?:unsupported_credential_format|unsupported credential format|UnsupportedFormat)"
    ),
    "issuer-profile": re.compile(r"(?i)(?:issuer[_ -]?profile|issuer DID|remote sign|signing service)"),
    "issuer-profile-not-found": re.compile(r"(?i)active issuer profile not found"),
    "issuer-profile-binding-incomplete": re.compile(r"(?i)issuer profile has an incomplete signing identity binding"),
    "issuer-profile-identity-mismatch": re.compile(
        r"(?i)(?:issuer profile DID binding resolved to a different identity|"
        r"issuer-profile signer returned a different (?:profile identity|issuer DID|DID verification method))"
    ),
    "issuer-profile-algorithm-mismatch": re.compile(r"(?i)signing algorithm must match the issuer profile binding"),
    "mdoc-namespace": re.compile(r"(?i)no mDoc namespace mapping is defined"),
    "mdoc-certificate-chain": re.compile(r"(?i)(?:_mdoc_x5c|x5chain|invalid certificate|certificate chain)"),
    "mdoc-signature-missing": re.compile(
        r"(?i)(?:remote signing service returned no mDoc signature|"
        r"issuer-profile signer did not return a signature)"
    ),
    "mdoc-signature-length": re.compile(r"(?i)P1363 signature length"),
    "mdoc-signature-encoding": re.compile(r"(?i)remote mDoc signature encoding"),
    "mdoc-signature-der": re.compile(r"(?i)(?:remote mDoc signature is not valid DER ECDSA|DER signature coordinate)"),
    "mdoc-claims": re.compile(r"(?i)(?:mDoc claims must be|invalid claims JSON)"),
    "mdoc-prepare": re.compile(r"(?i)(?:oid4vci_prepare_mdoc|mDoc preparation|prepare mDoc)"),
    "mdoc-assemble": re.compile(
        r"(?i)(?:oid4vci_assemble_mdoc|mDoc assembl|COSE serialization failed|issuer_auth CBOR)"
    ),
    "mdoc-credential-id-mismatch": re.compile(
        r"(?i)(?:remote|issuer-profile) credential builder changed the reserved credential ID"
    ),
    "upstream-http-4xx": re.compile(r"(?i)(?:status(?: code)?[=: ]+4\d\d\b|HTTP(?:/\S+)?\s+4\d\d\b)"),
    "upstream-http-5xx": re.compile(r"(?i)(?:status(?: code)?[=: ]+5\d\d\b|HTTP(?:/\S+)?\s+5\d\d\b)"),
    "verifier-invalid-request": re.compile(r"(?i)\binvalid_request\b"),
    "verifier-invalid-vp-token": re.compile(r"(?i)\binvalid_(?:vp|presentation)(?:_token)?\b"),
    "verifier-presentation-submission": re.compile(r"(?i)presentation_submission"),
    "verifier-dcql": re.compile(r"(?i)\bdcql\b"),
    "verifier-vct": re.compile(r"(?i)\bvct(?:_values)?\b"),
    "verifier-key-binding": re.compile(r"(?i)(?:key binding|kb-jwt|kb_jwt)"),
    "marty-sd-jwt-verification": re.compile(
        r"(?i)(?:verification error for sd-jwt|sd-jwt verification failed)"
    ),
    "marty-sd-jwt-issuer-key": re.compile(
        r"(?i)(?:issuer (?:public )?jwk|did resolution failed|"
        r"assertion method has no public jwk|issuer public key could not)"
    ),
    "marty-sd-jwt-holder-key": re.compile(
        r"(?i)(?:cnf\.jwk|holder public key|key binding jwk)"
    ),
    "marty-sd-jwt-key-binding-required": re.compile(
        r"(?i)key binding jwt is required"
    ),
    "marty-sd-jwt-key-binding-signature": re.compile(
        r"(?i)key binding jwt signature validation failed"
    ),
    "marty-sd-jwt-signature": re.compile(
        r"(?i)sd-jwt verification failed.{0,240}(?:cannot decode jwt: )?invalidsignature"
    ),
    "marty-sd-jwt-key-binding-sd-hash": re.compile(
        r"(?i)(?:key binding jwt sd_hash|invalid digest in kb-jwt)"
    ),
    "marty-sd-jwt-key-binding-audience": re.compile(
        r"(?i)(?:key binding jwt audience|invalidaudience)"
    ),
    "marty-sd-jwt-key-binding-nonce": re.compile(
        r"(?i)(?:key binding jwt nonce|invalid nonce)"
    ),
    "marty-sd-jwt-key-binding-freshness": re.compile(
        r"(?i)(?:key binding jwt iat|missing required [`']?iat[`']? claim in kb-jwt)"
    ),
    "marty-sd-jwt-key-binding-header": re.compile(
        r"(?i)(?:invalid header type|kb-jwt header)"
    ),
    "marty-sd-jwt-issuer-validity": re.compile(
        r"(?i)(?:expiredsignature|immaturesignature|issuer jwt.{0,80}(?:expired|not yet valid))"
    ),
    "marty-sd-jwt-disclosure": re.compile(
        r"(?i)(?:invalid disclosure|disclosure (?:decode|hash)|"
        r"duplicate disclosure|disclosures? with no digests)"
    ),
    "marty-sd-jwt-native-backend": re.compile(
        r"(?i)(?:native credential format detection failed|"
        r"rust sd-jwt verification returned)"
    ),
    "marty-mdoc-device-authentication": re.compile(
        r"(?i)device authentication.{0,80}(?:invalid|failed|mismatch)"
    ),
    "marty-mdoc-session-transcript": re.compile(
        r"(?i)session transcript.{0,80}(?:invalid|failed|mismatch)"
    ),
    "marty-mdoc-issuer-signature": re.compile(
        r"(?i)issuer signature.{0,80}(?:invalid|failed)"
    ),
    "marty-mdoc-issuer-trust": re.compile(
        r"(?i)issuer.{0,80}(?:not trusted|untrusted)"
    ),
    "marty-mdoc-parse": re.compile(
        r"(?i)(?:could not parse mso|detached issuer-auth|device response parse)"
    ),
}
MDOC_RUNTIME_DIAGNOSTIC_CLASSES = {
    "api-key-transport-type": re.compile(
        r"(?i)(?:gRPC error validating API key|bad argument type for built-in operation)"
    ),
    "credential-format-undetected": re.compile(
        r"(?i)(?:unsupported credential format(?:: unknown)?|credential format.*unknown)"
    ),
    "empty-disclosure-decode": re.compile(r"(?i)(?:cannot construct a non-empty vec|empty issuer disclosure)"),
    "issuer-signature-invalid": re.compile(
        r"(?i)(?:issuer signature.{0,80}(?:invalid|failed)|issuer_signature_valid.{0,20}false)"
    ),
    "issuer-untrusted": re.compile(r"(?i)(?:issuer.{0,80}(?:not trusted|untrusted)|issuer_trusted.{0,20}false)"),
    "device-authentication-invalid": re.compile(
        r"(?i)(?:device authentication.{0,80}(?:invalid|failed)|device_authentication_valid.{0,20}false)"
    ),
    "session-transcript-invalid": re.compile(
        r"(?i)(?:session transcript.{0,80}(?:invalid|mismatch|failed)|invalid session transcript)"
    ),
    "required-claim-missing": re.compile(
        r"(?i)(?:(?:required|requested) claim.{0,80}(?:missing|absent|not found)|"
        r"missing.{0,80}(?:required|requested) claim)"
    ),
    "presentation-policy-denied": re.compile(
        r"(?i)(?:presentation policy.{0,80}(?:denied|failed|rejected)|policy evaluation.{0,80}(?:denied|failed))"
    ),
    "presentation-invalid": re.compile(r"(?i)(?:invalid_presentation|invalid presentation)"),
    "dcql-contract": re.compile(r"(?i)(?:\bdcql\b|mso_mdoc.{0,80}\bclaims\b)"),
}
TOKEN_EXCHANGE_DIAGNOSTIC = re.compile(r"(?:^|\s)eudi_token_exchange=([a-z0-9-]+)(?=\s|$)")
MDOC_DEVICE_AUTH_ERROR_KIND = re.compile(r"\bdevice_auth_error_kind=([a-z0-9-]+)\b")

if not set(EUDI_RUNTIME_DIAGNOSTIC_CLASSES).issubset(
    EUDI_RUNTIME_DIAGNOSTIC_CATEGORIES
):
    raise RuntimeError("EUDI runtime classifier contains an unallowlisted category")
STACK_ENV_KEYS = {
    "MARTY_UI_IMAGE",
    "MARTY_SERVICES_IMAGE",
    "MARTY_MIGRATIONS_IMAGE",
    "MARTY_ISSUANCE_IMAGE",
    "MARTY_OPENBAO_DIDCOMM_IMAGE",
    "MARTY_KEYCLOAK_IMAGE",
    "KEYCLOAK_KMS_IMAGE_DIGEST",
    "POSTGRES_IMAGE",
    "REDIS_IMAGE",
    "MARTY_RS_URI",
    "MARTY_RS_DIGEST",
    "MARTY_VERIFICATION_URI",
    "MARTY_VERIFICATION_DIGEST",
    "MARTY_ISO18013_URI",
    "MARTY_ISO18013_DIGEST",
    "MARTY_COMMON_URI",
    "MARTY_COMMON_DIGEST",
}
STACK_ARTIFACT_ENVIRONMENT = REQUIRED_PYTHON_ARTIFACTS
STACK_OPTIONAL_ENV_KEYS = {
    "MARTY_OPENBAO_DIDCOMM_IMAGE",
    "MARTY_KEYCLOAK_IMAGE",
    "KEYCLOAK_KMS_IMAGE_DIGEST",
    "MARTY_COMMON_URI",
    "MARTY_COMMON_DIGEST",
}
BASE_IMAGE_CONFIG_KEYS = {"POSTGRES_IMAGE": "postgres", "REDIS_IMAGE": "redis"}
MATERIAL_ENV_KEYS = {
    "EUDI_TEST_MATERIAL_MODE",
    "EUDI_TEST_CA_FILE",
    "SSL_CERT_FILE",
    "OIDF_PUBLIC_BASE_URL",
    "OIDF_TLS_HOST_PORT",
    "OIDF_INTERNAL_TLS_PORT",
    "OIDF_CONFORMANCE_BRIDGE_ALIAS",
    "OIDF_TLS_CERT_DIR",
    "OIDF_MARTY_RESOLVE_IP",
    "OIDF_RUNNER_TLS_MODE",
    "OIDF_RUNNER_TLS_KEY_FILE",
    "OIDF_RUNNER_TLS_CERT_FILE",
    "OIDF_RUNNER_TRUSTSTORE_FILE",
    "OIDF_RUNNER_TRUSTSTORE_PASSWORD",
    "EUDI_VERIFIER_PUBLIC_URL",
    "EUDI_VERIFIER_TLS_HOST_PORT",
    "EUDI_WALLET_KIT_HOST_PORT",
    "EUDI_WALLET_KIT_URL",
    "EUDI_VERIFIER_KEYSTORE_FILE",
    "EUDI_VERIFIER_KEYSTORE_TYPE",
    "EUDI_VERIFIER_KEYSTORE_PASSWORD",
    "EUDI_VERIFIER_KEYSTORE_ALIAS",
    "EUDI_VERIFIER_KEY_PASSWORD",
    "EUDI_VERIFIER_SIGNING_ALGORITHM",
    "EUDI_VERIFIER_CLIENT_ID_PREFIX",
    "EUDI_VERIFIER_ORIGINAL_CLIENT_ID",
    "EUDI_TLS_TRUSTSTORE_PASSWORD",
    "EUDI_TLS_TRUSTSTORE_ALIAS",
    OID4VP_TRUST_ANCHOR_FILE_ENV,
}


def load_stack_environment(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        key, separator, value = raw.partition("=")
        if not separator or key not in STACK_ENV_KEYS or not value:
            raise ValueError(f"unsupported stack environment entry on line {number}")
        if key.endswith("_URI") and not any(
            key == f"{prefix}_URI" and immutable_wheel_uri(value, repository)
            for prefix, (_component, _artifact_type, repository) in STACK_ARTIFACT_ENVIRONMENT.items()
        ):
            raise ValueError(f"{key} must be an immutable GitHub release artifact")
        if key.endswith("_DIGEST") and not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
            raise ValueError(f"{key} must be a sha256 digest")
        if not key.endswith(("_URI", "_DIGEST")) and not DIGEST_IMAGE.fullmatch(value):
            raise ValueError(f"{key} must be an OCI image pinned by sha256 digest")
        result[key] = value
    missing = (STACK_ENV_KEYS - STACK_OPTIONAL_ENV_KEYS) - result.keys()
    if missing:
        raise ValueError("stack environment is missing: " + ", ".join(sorted(missing)))
    if ("MARTY_COMMON_URI" in result) != ("MARTY_COMMON_DIGEST" in result):
        raise ValueError("stack environment must include both Marty common artifact fields")
    return result


def load_material_environment(material: Path) -> dict[str, str]:
    environment_path = material / "environment.json"
    data = json.loads(environment_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "elevenid.eudi-test-material/v1":
        raise ValueError("material environment.json has an unsupported schema")
    values = data.get("environment")
    if not isinstance(values, dict) or not values:
        raise ValueError("material environment.json must contain a non-empty environment object")
    unknown = set(values) - MATERIAL_ENV_KEYS
    if unknown:
        raise ValueError("material environment contains unsupported keys: " + ", ".join(sorted(unknown)))
    if any(not isinstance(value, str) or not value for value in values.values()):
        raise ValueError("every material environment value must be a non-empty string")
    result = {str(key): str(value) for key, value in values.items()}
    # The generator contract places all public TLS files at the material root.
    result.setdefault("OIDF_TLS_CERT_DIR", str(material.resolve()))
    result.setdefault("EUDI_VERIFIER_KEYSTORE_FILE", str((material / "keystore.jks").resolve()))
    for filename in (
        "tls.crt",
        "tls.key",
        "oidf-runner-tls.crt",
        "oidf-runner-tls.key",
        "root-ca.pem",
        "truststore.jks",
        "keystore.jks",
    ):
        if not (material / filename).is_file():
            raise ValueError(f"official test material is missing {filename}")
    return result


def load_stack_metadata(path: Path) -> dict[str, object]:
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("stack metadata must be a JSON object")
    data = cast(dict[str, object], raw)
    commit = data.get("marty_commit")
    manifest = data.get("manifest_path")
    if data.get("schema") != "elevenid.official-stack-material/v1":
        raise ValueError("stack metadata has an unsupported schema")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("stack metadata has no immutable Marty commit")
    expected_manifest = path.parent.joinpath("stack-manifest.json").resolve()
    if not isinstance(manifest, str) or Path(manifest).resolve() != expected_manifest:
        raise ValueError("stack metadata and stack manifest must share the verified release directory")
    return data


def file_sha256(path: Path) -> str:
    return f"sha256:{sha256(path.read_bytes()).hexdigest()}"


def manifest_image_references(manifest: object) -> set[str]:
    if not isinstance(manifest, dict) or manifest.get("schema") != "marty.stack/v1":
        raise ValueError("stack manifest has an unsupported schema")
    components = manifest.get("components")
    if not isinstance(components, list) or not components:
        raise ValueError("stack manifest contains no components")
    references: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("stack manifest components must be objects")
        artifacts = component.get("artifacts")
        if not isinstance(artifacts, list):
            raise ValueError("stack manifest component artifacts must be a list")
        for artifact in artifacts:
            if not isinstance(artifact, dict) or artifact.get("type") != "oci":
                continue
            uri = artifact.get("uri")
            digest = artifact.get("digest")
            reference = f"{uri}@{digest}"
            if not isinstance(uri, str) or not isinstance(digest, str) or not DIGEST_IMAGE.fullmatch(reference):
                raise ValueError("stack manifest contains an invalid OCI reference")
            if reference in references:
                raise ValueError("stack manifest contains a duplicate OCI reference")
            references.add(reference)
    if not references:
        raise ValueError("stack manifest contains no OCI images")
    return references


def metadata_image_references(metadata: dict[str, object]) -> set[str]:
    images = metadata.get("images")
    if not isinstance(images, list) or not images:
        raise ValueError("stack metadata contains no images")
    references: set[str] = set()
    for image in images:
        if not isinstance(image, dict):
            raise ValueError("stack metadata images must be objects")
        reference = image.get("reference")
        if not isinstance(reference, str) or not DIGEST_IMAGE.fullmatch(reference):
            raise ValueError("stack metadata contains an invalid image reference")
        if reference in references:
            raise ValueError("stack metadata contains a duplicate image reference")
        references.add(reference)
    return references


def validate_stack_binding(
    manifest_path: Path,
    metadata: dict[str, object],
    stack_environment: dict[str, str],
) -> None:
    """Bind deployed image inputs to the exact attested manifest recorded as evidence."""
    recorded_path = metadata.get("manifest_path")
    if not isinstance(recorded_path, str) or manifest_path.resolve() != Path(recorded_path).resolve():
        raise ValueError("the deployed stack manifest does not match the attested metadata path")
    recorded_digest = metadata.get("manifest_sha256")
    actual_digest = file_sha256(manifest_path)
    if not isinstance(recorded_digest, str) or actual_digest != recorded_digest:
        raise ValueError("the deployed stack manifest does not match the attested metadata digest")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_references = manifest_image_references(manifest)
    if metadata_image_references(metadata) != manifest_references:
        raise ValueError("stack metadata images do not match the attested manifest")

    expected_images = image_map(manifest, allow_historical_three_image=True)
    for variable, reference in expected_images.items():
        if stack_environment.get(variable) != reference:
            raise ValueError(f"{variable} does not match the attested stack manifest")
    if ("MARTY_OPENBAO_DIDCOMM_IMAGE" in stack_environment) != ("MARTY_OPENBAO_DIDCOMM_IMAGE" in expected_images):
        raise ValueError("OpenBao DIDComm image presence does not match the attested stack manifest")
    if ("MARTY_KEYCLOAK_IMAGE" in stack_environment) != ("MARTY_KEYCLOAK_IMAGE" in expected_images):
        raise ValueError("Keycloak image presence does not match the attested stack manifest")
    keycloak_image = expected_images.get("MARTY_KEYCLOAK_IMAGE")
    expected_keycloak_digest = keycloak_image.rsplit("@", 1)[1] if keycloak_image else None
    if stack_environment.get("KEYCLOAK_KMS_IMAGE_DIGEST") != expected_keycloak_digest:
        raise ValueError("Keycloak Compose digest does not match the attested stack manifest")

    expected_artifacts = python_artifact_map(manifest)
    for variable, expected in expected_artifacts.items():
        if stack_environment[variable] != expected:
            raise ValueError(f"{variable} artifact does not match the attested stack manifest")
    if ("MARTY_COMMON_URI" in stack_environment) != ("MARTY_COMMON_URI" in expected_artifacts):
        raise ValueError("Marty common artifact presence does not match the attested stack manifest")

    base_images_raw: object = json.loads((ROOT / "config" / "base-images.json").read_text(encoding="utf-8"))
    if not isinstance(base_images_raw, dict):
        raise ValueError("base image configuration must be a JSON object")
    for variable, key in BASE_IMAGE_CONFIG_KEYS.items():
        expected = base_images_raw.get(key)
        if not isinstance(expected, str) or not DIGEST_IMAGE.fullmatch(expected):
            raise ValueError(f"base image configuration has no immutable {key} image")
        if stack_environment[variable] != expected:
            raise ValueError(f"{variable} does not match the reviewed base image configuration")


def write_private_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def standard_verifier_config(haip_material: Path, gateway_url: str) -> Path:
    destination = haip_material / "marty-verifier.json"
    if destination.is_file():
        return destination
    source = haip_material / "marty-verifier-haip.json"
    data = json.loads(source.read_text(encoding="utf-8"))
    signing_jwk = data.get("credential", {}).get("signing_jwk")
    if not isinstance(signing_jwk, dict) or not all(signing_jwk.get(name) for name in ("kty", "crv", "x", "y", "d")):
        raise ValueError("HAIP material contains no complete official-wallet signing JWK")
    trust_anchor = data.get("client", {}).get("request_object_trust_anchor_pem")
    if not isinstance(trust_anchor, str) or not trust_anchor.strip():
        raise ValueError("verifier material contains no request-object trust anchor")
    write_private_json(
        destination,
        {
            "alias": OIDF_VERIFIER_ALIAS,
            "credential": {"signing_jwk": signing_jwk},
            "client": {"request_object_trust_anchor_pem": trust_anchor},
            "verifier": {"gateway_url": gateway_url, "profile": "oid4vp-1.0-final"},
            "browser": VERIFICATION_EVIDENCE_BROWSER_AUTOMATION,
        },
    )
    return destination


def oidf_wallet_jwks() -> tuple[dict[str, list[dict[str, str]]], dict[str, list[dict[str, str]]]]:
    """Create one disposable OIDF wallet keypair and its public registration.

    These are external test-wallet keys, not Marty issuer keys. The private
    parameter is written only to the mode-0600 OIDF runner configuration.
    """

    private_key = ec.generate_private_key(ec.SECP256R1())
    private_numbers = private_key.private_numbers()
    public_numbers = private_numbers.public_numbers

    def b64url(value: int) -> str:
        return base64.urlsafe_b64encode(value.to_bytes(32, "big")).decode("ascii").rstrip("=")

    public_key = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": b64url(public_numbers.x),
        "y": b64url(public_numbers.y),
    }
    thumbprint_input = json.dumps(
        {name: public_key[name] for name in ("crv", "kty", "x", "y")},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    public_key["kid"] = base64.urlsafe_b64encode(sha256(thumbprint_input).digest()).decode("ascii").rstrip("=")
    private_key_jwk = {**public_key, "d": b64url(private_numbers.private_value)}
    return {"keys": [private_key_jwk]}, {"keys": [public_key]}


def oidf_key_attestation_material(
    output_dir: Path,
) -> tuple[dict[str, list[dict[str, object]]], Path]:
    """Create a disposable external-wallet attester for the official runner.

    This key belongs to the third-party test wallet role, not to Marty. Marty
    issuer keys remain non-exportable and every product signature continues to
    flow through the resolved issuer profile and DID. The official runner has
    no remote-signing interface, so its short-lived wallet-provider key is
    generated in the mode-0600 runner area and destroyed with the lane.
    """

    private_dir = output_dir / "private"
    private_dir.mkdir(parents=True, exist_ok=True)
    private_dir.chmod(stat.S_IRWXU)

    now = datetime.now(UTC)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ElevenID disposable OIDF attester root")])
    root_certificate = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )

    attester_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OIDF disposable wallet key attester")])
    leaf_certificate = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(root_name)
        .public_key(attester_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=4))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )

    private_numbers = attester_key.private_numbers()
    public_numbers = private_numbers.public_numbers

    def b64url(value: int) -> str:
        return base64.urlsafe_b64encode(value.to_bytes(32, "big")).decode("ascii").rstrip("=")

    public_key = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": b64url(public_numbers.x),
        "y": b64url(public_numbers.y),
    }
    thumbprint_input = json.dumps(
        {name: public_key[name] for name in ("crv", "kty", "x", "y")},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    kid = base64.urlsafe_b64encode(sha256(thumbprint_input).digest()).decode("ascii").rstrip("=")
    private_jwk: dict[str, object] = {
        **public_key,
        "kid": kid,
        "d": b64url(private_numbers.private_value),
        "x5c": [
            base64.b64encode(leaf_certificate.public_bytes(serialization.Encoding.DER)).decode("ascii"),
            base64.b64encode(root_certificate.public_bytes(serialization.Encoding.DER)).decode("ascii"),
        ],
    }
    root_path = private_dir / "oidf-key-attestation-root.pem"
    descriptor = os.open(
        root_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        stat.S_IRUSR | stat.S_IWUSR,
    )
    with os.fdopen(descriptor, "wb") as output:
        output.write(root_certificate.public_bytes(serialization.Encoding.PEM))
    root_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return {"keys": [private_jwk]}, root_path


def oid4vci_issuer_config(
    output_dir: Path,
    gateway_url: str,
    fixtures: dict[str, str],
    key_attestation_jwks: dict[str, list[dict[str, object]]],
) -> tuple[Path, Path]:
    """Write the official runner config and fixed public issuance request."""
    private_dir = output_dir / "private"
    config = private_dir / "marty-issuer.json"
    request = private_dir / "marty-issuer-request.json"
    credential_issuer_url = f"{gateway_url}/org/{fixtures['organization_id']}"
    client_id = f"marty-official-wallet-{fixtures['organization_id']}"
    client2_id = f"marty-official-wallet-2-{fixtures['organization_id']}"
    client_jwks, client_public_jwks = oidf_wallet_jwks()
    client2_jwks, client2_public_jwks = oidf_wallet_jwks()
    write_private_json(
        config,
        {
            "description": "Disposable Marty OID4VCI issuer under official test",
            "vci": {
                "credential_issuer_url": credential_issuer_url,
                # Marty advertises the organization-specific credential
                # issuer as its authorization server. The official runner
                # requires an explicit override to match that advertised
                # issuer exactly; the gateway origin alone is not equivalent.
                "authorization_server": credential_issuer_url,
                "credential_configuration_id": fixtures["oid4vci_credential_configuration_id"],
                "credential_proof_type_hint": "jwt",
            },
            "client": {
                "client_id": client_id,
                "jwks": client_jwks,
            },
            "client2": {
                "client_id": client2_id,
                "jwks": client2_jwks,
            },
            "client_attestation": {"key_attestation_jwks": key_attestation_jwks},
        },
    )
    write_private_json(
        request,
        {
            "authorized_clients": [
                {"client_id": client_id, "jwks": client_public_jwks},
                {"client_id": client2_id, "jwks": client2_public_jwks},
            ],
            "claims": {
                "given_name": "Conformance",
                "family_name": "Test",
                "email": "conformance@example.test",
                "employee_id": "oidf-conformance",
            },
        },
    )
    return config, request


def run(command: list[str], environment: dict[str, str], *, capture: Path | None = None,
        native_attestation: bool = False) -> int:
    print("+", subprocess.list2cmdline(command), flush=True)
    environment = subprocess_environment(environment, native_attestation=native_attestation)
    if capture is None:
        return subprocess.run(command, env=environment, check=False).returncode
    completed = subprocess.run(command, env=environment, check=False, text=True, capture_output=True)
    capture.parent.mkdir(parents=True, exist_ok=True)
    capture.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    return completed.returncode


def run_official_suite(command: list[str], environment: dict[str, str], *, lane: str) -> int:
    """Record the synchronous suite call without setup or teardown."""
    started_at = datetime.now(UTC)
    started_ns = time.monotonic_ns()
    result = run(command, environment)
    elapsed_ns = time.monotonic_ns() - started_ns
    completed_at = datetime.now(UTC)
    timing = {
        "lane": lane,
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
        "elapsed_ns": elapsed_ns,
        "exit_code": result,
    }
    print("MARTY_OFFICIAL_SUITE_TIMING " + json.dumps(timing, sort_keys=True), flush=True)
    return result


def mask_github_secret(value: str) -> None:
    """Mask a validated disposable secret before third-party suite output."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{value}", flush=True)


def redact_initializer_log(text: str) -> str:
    """Preserve actionable initializer output without exposing disposable secrets."""
    return INITIALIZER_SECRET.sub(r"\1<redacted>", text)


def emit_keycloak_initializer_diagnostic(run_id: str) -> None:
    """Print redacted Keycloak startup logs before project teardown.

    Every official lane uses the same project-scoped Keycloak initializer. A
    targeted, redacted diagnostic turns a shared startup failure into an
    actionable production configuration error without publishing the full
    Compose environment or private test material.  The configurator is useful
    after Keycloak starts; on an earlier health-check failure only the Keycloak
    service exists, so inspect both project-scoped containers.
    """
    project = f"marty-conformance-{run_id}"
    for service in ("keycloak", "keycloak-configurator"):
        lookup = subprocess.run(
            [
                "docker",
                "ps",
                "--all",
                "--quiet",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        container = next((line for line in lookup.stdout.splitlines() if line), "")
        print(f"--- {service} diagnostic (redacted) ---", flush=True)
        if not container:
            print(f"No {service} container was created.", flush=True)
        else:
            logs = subprocess.run(
                ["docker", "logs", "--tail", "200", container],
                capture_output=True,
                text=True,
                check=False,
            )
            output = redact_initializer_log(logs.stdout + logs.stderr).strip()
            print(output or f"No {service} output was available.", flush=True)
        print(f"--- end {service} diagnostic ---", flush=True)


def emit_w3c_issuance_diagnostic(run_id: str) -> None:
    """Print a tightly scoped, redacted W3C failure slice before teardown.

    The official W3C client deliberately reports only an HTTP status for a
    failed VC-API call.  When a released production service rejects an
    issuance or verification request, this preserves the relevant service error without
    exposing the full Compose environment, request headers, credentials, or
    private test material.
    """
    project = f"marty-conformance-{run_id}"
    for service in (
        "gateway",
        "issuance",
        "issuance-native",
        "presentation-policy",
        "revocation-profile",
        "credential-template",
    ):
        lookup = subprocess.run(
            [
                "docker",
                "ps",
                "--all",
                "--quiet",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        container = next((line for line in lookup.stdout.splitlines() if line), "")
        if not container:
            continue
        logs = subprocess.run(
            # The official suite deliberately exercises many negative vectors.
            # Keep a broad in-memory window so an early, valid-credential
            # failure category is not displaced by later expected rejections;
            # only the final bounded set of redacted error lines is printed.
            ["docker", "logs", "--tail", "2000", container],
            capture_output=True,
            text=True,
            check=False,
        )
        lines = [
            redact_initializer_log(line)[:500]
            for line in (logs.stdout + logs.stderr).splitlines()
            if W3C_DIAGNOSTIC_LINE.search(line)
        ]
        if not lines:
            continue
        print(f"--- {service} W3C issuance diagnostic (redacted) ---", flush=True)
        print("\n".join(lines[-80:]), flush=True)
        print(f"--- end {service} W3C issuance diagnostic ---", flush=True)


def classify_public_proxy_diagnostics(text: str) -> list[str]:
    """Return fixed, non-sensitive categories for TLS-proxy upstream errors."""
    return [name for name, pattern in PROXY_DIAGNOSTIC_CLASSES.items() if pattern.search(text)]


def classify_eudi_runtime_diagnostics(text: str) -> list[str]:
    """Return fixed EUDI runtime categories without exposing source log text."""
    categories = [name for name, pattern in EUDI_RUNTIME_DIAGNOSTIC_CLASSES.items() if pattern.search(text)]
    observed_mdoc_error_kinds = {
        match.group(1)
        for match in MDOC_DEVICE_AUTH_ERROR_KIND.finditer(text)
        if match.group(1) in MDOC_DEVICE_AUTH_ERROR_KINDS
    }
    categories.extend(
        f"marty-mdoc-error-kind-{kind}"
        for kind in sorted(observed_mdoc_error_kinds)
    )
    categories.extend(sorted(
        set(TOKEN_EXCHANGE_DIAGNOSTIC.findall(text)) & TOKEN_EXCHANGE_DIAGNOSTIC_CATEGORIES
    ))
    return categories or ["unclassified-runtime-failure"]


def emit_eudi_runtime_diagnostic(
    path: Path, report_path: Path | None = None
) -> dict[str, object]:
    """Emit and optionally persist only allowlisted classes from a private log."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        categories = ["runtime-log-unavailable"]
    else:
        categories = classify_eudi_runtime_diagnostics(text)
    report: dict[str, object] = {
        "schema": EUDI_RUNTIME_DIAGNOSTIC_SCHEMA,
        "categories": categories,
    }
    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print("--- EUDI runtime diagnostic (redacted) ---", file=sys.stderr)
    print(f"categories={','.join(categories)}", file=sys.stderr)
    print("--- end EUDI runtime diagnostic ---", file=sys.stderr)
    return report


def classify_mdoc_runtime_diagnostics(text: str) -> list[str]:
    """Return fixed mdoc verifier categories without exposing source logs."""
    categories = [name for name, pattern in MDOC_RUNTIME_DIAGNOSTIC_CLASSES.items() if pattern.search(text)]
    observed_error_kinds = {
        match.group(1)
        for match in MDOC_DEVICE_AUTH_ERROR_KIND.finditer(text)
        if match.group(1) in MDOC_DEVICE_AUTH_ERROR_KINDS
    }
    categories.extend(f"device-auth-error-kind-{kind}" for kind in sorted(observed_error_kinds))
    return categories or ["unclassified-runtime-failure"]


def emit_mdoc_runtime_diagnostic(path: Path) -> None:
    """Print only allowlisted mdoc verifier classes from the private log."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        categories = ["runtime-log-unavailable"]
    else:
        categories = classify_mdoc_runtime_diagnostics(text)
    print("--- mdoc verifier runtime diagnostic (redacted) ---", file=sys.stderr)
    print(f"categories={','.join(categories)}", file=sys.stderr)
    print("--- end mdoc verifier runtime diagnostic ---", file=sys.stderr)


def classify_oid4vci_runtime_diagnostics(text: str) -> list[str]:
    """Return fixed issuer categories without exposing private Compose logs."""
    categories = [name for name, pattern in OID4VCI_RUNTIME_DIAGNOSTIC_CLASSES.items() if pattern.search(text)]
    return categories or ["unclassified-runtime-failure"]


def emit_oid4vci_runtime_diagnostic(path: Path) -> None:
    """Print only allowlisted OID4VCI categories from the private log."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        categories = ["runtime-log-unavailable"]
    else:
        categories = classify_oid4vci_runtime_diagnostics(text)
    print("--- OID4VCI issuer runtime diagnostic (redacted) ---", file=sys.stderr)
    print(f"categories={','.join(categories)}", file=sys.stderr)
    print("--- end OID4VCI issuer runtime diagnostic ---", file=sys.stderr)


def classify_oid4vp_browser_runtime_diagnostics(text: str) -> list[str]:
    """Return fixed browser-flow categories without exposing private logs."""
    categories = [name for name, pattern in OID4VP_BROWSER_RUNTIME_DIAGNOSTIC_CLASSES.items() if pattern.search(text)]
    return categories or ["unclassified-runtime-failure"]


def emit_oid4vp_browser_runtime_diagnostic(path: Path) -> None:
    """Print only allowlisted OID4VP browser-flow classes from the private log."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        categories = ["runtime-log-unavailable"]
    else:
        categories = classify_oid4vp_browser_runtime_diagnostics(text)
    print("--- OID4VP browser runtime diagnostic (redacted) ---", file=sys.stderr)
    print(f"categories={','.join(categories)}", file=sys.stderr)
    print("--- end OID4VP browser runtime diagnostic ---", file=sys.stderr)


def emit_public_proxy_diagnostic(project: str, environment: dict[str, str]) -> None:
    """Classify proxy failures before Compose teardown without publishing logs."""
    containers = subprocess.run(
        [
            "docker",
            "ps",
            "--quiet",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--filter",
            "label=com.docker.compose.service=oidf-tls-proxy",
        ],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    container_ids = [value for value in containers.stdout.splitlines() if value]
    if containers.returncode or len(container_ids) != 1:
        print(
            "--- public TLS proxy diagnostic (redacted) ---\n"
            "diagnostic-unavailable\n"
            "--- end public TLS proxy diagnostic ---",
            flush=True,
        )
        return
    completed = subprocess.run(
        ["docker", "logs", "--tail", "250", container_ids[0]],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    classes = classify_public_proxy_diagnostics(completed.stdout + completed.stderr)
    if completed.returncode:
        classes.append("diagnostic-unavailable")
    if classes:
        print(
            "--- public TLS proxy diagnostic (redacted) ---\n"
            + ", ".join(classes)
            + "\n--- end public TLS proxy diagnostic ---",
            flush=True,
        )


def wait_for_public_stack(environment: dict[str, str], *, timeout: float = 300, poll: float = 3) -> None:
    """Wait for the released gateway's real readiness boundary over verified TLS."""
    origin = environment["OIDF_MARTY_GATEWAY_URL"]
    parsed = urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("OIDF_MARTY_GATEWAY_URL must be an HTTPS origin")
    port = parsed.port or 443
    command = [
        "curl",
        "--silent",
        "--show-error",
        # --resolve changes DNS, but curl otherwise still honors an HTTPS
        # proxy inherited from a hosted runner. This loopback-only hostname
        # must remain on the runner and never be sent to an outbound proxy.
        "--noproxy",
        parsed.hostname,
        "--max-time",
        "10",
        "--cacert",
        environment["SSL_CERT_FILE"],
        # The gateway response itself is never printed. This fixed marker lets
        # the timeout distinguish a gateway 503 from a proxy-generated 502.
        "--write-out",
        "\n__MARTY_PUBLIC_HTTP_STATUS__:%{http_code}\n",
    ]
    address = environment.get("OIDF_MARTY_RESOLVE_IP", "").strip()
    if address:
        command.extend(["--resolve", f"{parsed.hostname}:{port}:{address}"])
    if os.name == "nt":
        # Windows curl uses Schannel, which otherwise requires an online
        # revocation endpoint even for this disposable, locally generated CA.
        # The generated CA is still required and verified through --cacert;
        # only the unavailable Windows revocation lookup is disabled.
        command.append("--ssl-no-revoke")
    command.append(f"{origin}/ready")
    deadline = time.monotonic() + timeout
    last_detail = "no HTTPS response received"
    while True:
        completed = subprocess.run(command, env=environment, text=True, capture_output=True, check=False)
        body, marker, status_code = completed.stdout.rpartition("__MARTY_PUBLIC_HTTP_STATUS__:")
        if marker:
            status_code = status_code.strip()
        else:
            body = completed.stdout
            status_code = "000"
        payload: object = None
        with suppress(json.JSONDecodeError):
            payload = json.loads(body)
        if (
            completed.returncode == 0
            and status_code == "200"
            and isinstance(payload, dict)
            and payload.get("status") == "ready"
        ):
            return

        # Preserve the production TLS boundary but make a timeout actionable.
        # Do not print arbitrary response content: readiness responses can
        # contain service URLs and transport errors, neither of which belongs
        # in public evidence. Service names and health states are enough to
        # identify the stalled deployment dependency.
        if isinstance(payload, dict):
            status = payload.get("status")
            services = payload.get("services")
            if isinstance(services, dict):
                states = ", ".join(
                    f"{name}={details.get('status', 'unknown')}"
                    for name, details in sorted(services.items())
                    if isinstance(name, str) and isinstance(details, dict)
                )
                last_detail = f"status={status!r}; services: {states or 'none'}"
            else:
                last_detail = f"status={status!r}; no service readiness map"
        elif completed.returncode:
            last_detail = f"curl exit status {completed.returncode}; HTTP {status_code}; non-JSON readiness response"
        else:
            last_detail = f"HTTP {status_code}; non-JSON readiness response"
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"released Marty stack did not become ready through its public TLS endpoint ({last_detail})"
            )
        time.sleep(poll)


def wait_for_lane_gateway(args: argparse.Namespace, environment: dict[str, str]) -> None:
    """Verify the public TLS boundary and its running, manifest-pinned images."""
    if getattr(args, "local_native_functional_binding", None):
        wait_for_public_stack(environment)
        return
    receipt = args.output_dir / "raw" / "gateway-runtime.json"
    receipt.unlink(missing_ok=True)
    wait_for_public_stack(environment)
    reference = environment["MARTY_SERVICES_IMAGE"]
    project = project_names(args.run_id)["marty"]
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", reference],
        env=environment, text=True, capture_output=True, check=False, timeout=30,
    )
    image_id = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise RuntimeError("manifest-pinned gateway image cannot be resolved locally")
    containers: dict[str, str] = {}
    for service in ("gateway", "oidf-tls-proxy"):
        selected = subprocess.run(
            ["docker", "ps", "--quiet", "--no-trunc", "--filter",
             f"label=com.docker.compose.project={project}", "--filter",
             f"label=com.docker.compose.service={service}"],
            env=environment, text=True, capture_output=True, check=False, timeout=30,
        )
        container = selected.stdout.strip()
        if selected.returncode or not re.fullmatch(r"[0-9a-f]{64}", container):
            raise RuntimeError(f"official lane must have exactly one running {service} container")
        inspected = subprocess.run(
            ["docker", "container", "inspect", "--format",
             "{{.Config.Image}} {{.Image}} {{.State.Running}}", container],
            env=environment, text=True, capture_output=True, check=False, timeout=30,
        )
        if inspected.returncode or inspected.stdout.strip() != f"{reference} {image_id} true":
            raise RuntimeError(f"running {service} image does not match the official stack manifest")
        containers[service] = container

    # Check the running topology as well as the rendered Compose model.
    # Official runner and wallet containers belong to separate projects.
    bridge = f"{project}_oidf-runner"
    network = subprocess.run(
        ["docker", "network", "inspect", "--format", "{{.Internal}}", bridge],
        env=environment, text=True, capture_output=True, check=False, timeout=30,
    )
    if network.returncode or network.stdout.strip() != "true":
        raise RuntimeError("official runner bridge is missing or not internal")
    members = subprocess.run(
        ["docker", "ps", "--quiet", "--no-trunc", "--filter",
         f"label=com.docker.compose.project={project}", "--filter", f"network={bridge}"],
        env=environment, text=True, capture_output=True, check=False, timeout=30,
    )
    if members.returncode or members.stdout.split() != [containers["oidf-tls-proxy"]]:
        raise RuntimeError("official runner bridge must expose only the TLS edge from the application project")

    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text(
        json.dumps({"image_reference": reference, "image_id": image_id}) + "\n",
        encoding="utf-8",
    )


def compose_command(
    args: argparse.Namespace,
    action: str,
    *,
    marty_only: bool = False,
    oidf: bool = False,
    eudi: bool = False,
    haip: bool = False,
    retain_on_up_failure: bool = False,
) -> list[str]:
    command = [
        sys.executable,
        str(ROOT / "scripts" / "official_suite_compose.py"),
        action,
        "--run-id",
        args.run_id,
        "--marty-ui",
        str(args.marty_ui),
        *official_compose_release_args(args),
    ]
    if getattr(args, "kms_prestarted", False):
        command.append("--marty-prestarted")
    if marty_only:
        command.append("--marty-only")
    if oidf:
        command.extend(["--oidf-runner", str(args.oidf_runner), "--oidf"])
    if eudi:
        command.append("--eudi")
    if haip:
        command.extend(["--haip", "--haip-material", str(args.haip_material)])
    if retain_on_up_failure:
        if action != "up":
            raise ValueError("retaining a failed official suite is valid only for up")
        command.append("--retain-on-up-failure")
    return command


def released_native_stack_args(args: argparse.Namespace) -> list[str]:
    manifest = getattr(args, "stack_manifest", None)
    revision = getattr(args, "release_ui_revision", None)
    if manifest is None or revision is None:
        return []
    manifest = manifest.resolve()
    return [
        "--stack-manifest", str(manifest),
        "--stack-checksums", str(manifest.with_name("SHA256SUMS")),
        "--release-ui-revision", str(revision),
    ]


def official_compose_release_args(args: argparse.Namespace) -> list[str]:
    manifest = getattr(args, "stack_manifest", None)
    revision = getattr(args, "release_ui_revision", None)
    if manifest is None or revision is None:
        return []
    return ["--stack-manifest", str(manifest), "--release-ui-revision", str(revision)]


def bootstrap_fixtures(
    args: argparse.Namespace,
    environment: dict[str, str],
    *,
    mode: str,
    oidf_key_attestation_trust_anchor: Path | None = None,
) -> dict[str, Any]:
    destination = args.output_dir / "private" / f"{mode}-fixtures.json"
    command = [
        sys.executable,
        str(ROOT / "scripts" / "official_fixture_bootstrap.py"),
        "--mode",
        mode,
        "--run-id",
        args.run_id,
        "--gateway-url",
        environment["OIDF_MARTY_GATEWAY_URL"],
        "--output",
        str(destination),
    ]
    if mode == "oid4vp":
        command.extend(
            [
                "--oidf-runner-config",
                str(args.haip_material / "marty-verifier-haip.json"),
            ]
        )
    elif mode == "oid4vp-mdoc":
        if args.oidf_runner is None:
            raise RuntimeError("oid4vp-mdoc fixture bootstrap requires the exact OIDF runner checkout")
        command.extend(["--oidf-runner-source", str(args.oidf_runner)])
    elif mode in {"oid4vci", "eudi"}:
        if oidf_key_attestation_trust_anchor is None:
            raise RuntimeError(f"{mode} fixture bootstrap requires a key-attestation trust anchor")
        command.extend(
            [
                "--oidf-key-attestation-trust-anchor",
                str(oidf_key_attestation_trust_anchor),
            ]
        )
    result = run(command, environment)
    if result:
        raise RuntimeError(f"{mode} public fixture bootstrap failed with exit code {result}")
    fixtures = json.loads(destination.read_text(encoding="utf-8"))
    if not isinstance(fixtures, dict):
        raise RuntimeError(f"{mode} public fixture bootstrap returned invalid identifiers")
    api_key = fixtures.get("w3c_api_key")
    if mode == "w3c" and (not isinstance(api_key, str) or not W3C_API_KEY.fullmatch(api_key)):
        raise RuntimeError("w3c public fixture bootstrap returned an invalid API key")
    request_jwk_fields = {
        key for key in fixtures if key.endswith("_request_issuer_public_jwk")
    }
    credential_jwk_fields = {
        key for key in fixtures if key.endswith("_credential_issuer_public_jwk")
    }
    public_jwk_fields = request_jwk_fields | credential_jwk_fields
    if mode in {"oid4vp", "oid4vp-mdoc", "eudi"} and len(request_jwk_fields) != 1:
        raise RuntimeError(f"{mode} public fixture bootstrap returned no request-signing public identity")
    if mode == "oid4vp" and len(credential_jwk_fields) != 1:
        raise RuntimeError(
            "oid4vp public fixture bootstrap returned no credential-issuer public identity"
        )
    if mode != "oid4vp" and credential_jwk_fields:
        raise RuntimeError(
            f"{mode} public fixture bootstrap returned an unexpected credential-issuer identity"
        )
    for field in public_jwk_fields:
        public_jwk = fixtures[field]
        if (
            not isinstance(public_jwk, dict)
            or public_jwk.get("kty") != "EC"
            or public_jwk.get("crv") != "P-256"
            or not isinstance(public_jwk.get("x"), str)
            or not isinstance(public_jwk.get("y"), str)
            or any(name in public_jwk for name in ("d", "p", "q", "k"))
        ):
            raise RuntimeError(f"{mode} public fixture bootstrap returned an invalid request-signing public JWK")
    public_fields = public_jwk_fields | {"w3c_api_key"}
    if mode == "eudi":
        anchor_field = "eudi_sd_jwt_issuer_trust_anchor_pem"
        try:
            pem = fixtures[anchor_field]
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            if (
                cert.public_bytes(serialization.Encoding.PEM).decode("ascii").strip() != pem.strip()
                or not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            ):
                raise ValueError("expected one public CA certificate")
        except (KeyError, AttributeError, ValueError, x509.ExtensionNotFound) as error:
            raise RuntimeError("EUDI bootstrap returned an invalid SD-JWT issuer trust anchor") from error
        public_fields.add(anchor_field)
    identifiers = {key: value for key, value in fixtures.items() if key not in public_fields}
    if any(not isinstance(value, str) or not IDENTIFIER.fullmatch(value) for value in identifiers.values()):
        raise RuntimeError(f"{mode} public fixture bootstrap returned invalid identifiers")
    return fixtures


def refresh_request_signing_certificate(
    args: argparse.Namespace,
    environment: dict[str, str],
    public_jwk: dict[str, Any],
) -> dict[str, str]:
    """Bind the HAIP leaf to the disposable request-signing DID identity.

    The Marty stack must be running before the public fixture API can provision
    the organization-scoped identity. Reissue only the public leaf certificate
    after that identity exists, then recreate the HAIP flow service with the
    updated public certificate. The private signing key remains in managed
    custody and never enters the harness.
    """

    report = issue_verifier_certificate(
        args.haip_material.resolve(),
        public_jwk,
        gateway_url=environment["OIDF_MARTY_GATEWAY_URL"],
        replace_existing=True,
    )
    certificate_environment = load_verifier_environment(args.haip_material)
    refresh_environment = {**environment, **certificate_environment}
    launcher = args.marty_ui.resolve() / "scripts" / "conformance_stack.py"
    released = released_native_stack_args(args)
    command = [
        sys.executable,
        str(launcher),
        "--project",
        f"marty-conformance-{args.run_id}",
        "--haip",
        *released,
        "--resume",
    ]
    if released and not any(refresh_environment.get(key, "").strip() for key in (
        "MARTY_LOCAL_NATIVE_FUNCTIONAL_BINDING", "MARTY_CONFORMANCE_SOURCE_MIGRATION_BINARY",
    )):
        help_result = subprocess.run(
            [sys.executable, str(launcher), "--help"],
            env=subprocess_environment(refresh_environment),
            capture_output=True, text=True, check=True, timeout=15,
        )
        if re.search(r"^\s*--refresh-haip-certificate(?:\s|$)", help_result.stdout, re.MULTILINE):
            command.append("--refresh-haip-certificate")
    command.append("up")
    if run(command, refresh_environment, native_attestation=True):
        raise RuntimeError("released Marty stack could not adopt the disposable request-signing certificate")
    wait_for_lane_gateway(args, refresh_environment)
    print(
        json.dumps(
            {
                "request_signing_certificate": {
                    "certificate_sha256": report["certificate_sha256"],
                    "dns_names": report["dns_names"],
                }
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return certificate_environment


def discard_disposable_certificate_authority(material_dir: Path) -> None:
    """Destroy a retained test CA when an unsigned verifier lane needs no final leaf."""
    authority = material_dir.resolve() / AUTHORITY_KEY_FILE
    try:
        mode = authority.lstat().st_mode
    except FileNotFoundError as exc:
        raise RuntimeError("disposable HAIP certificate authority was not retained") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise RuntimeError("disposable HAIP certificate authority must be a regular file")
    authority.unlink()


def base_environment(args: argparse.Namespace) -> tuple[dict[str, str], dict[str, object]]:
    if args.lane not in LANES:
        raise ValueError(f"unknown lane: {args.lane}")
    if not RUN_ID.fullmatch(args.run_id):
        raise ValueError("run id must use lowercase letters, digits, and internal hyphens")
    launcher = args.marty_ui / "scripts" / "conformance_stack.py"
    if not launcher.is_file():
        raise ValueError(
            "released marty-ui checkout has no scripts/conformance_stack.py; "
            "publish a fresh stack release containing the official-suite lifecycle"
        )
    if args.lane == "haip" and "--haip" not in launcher.read_text(encoding="utf-8"):
        raise ValueError("released marty-ui conformance launcher does not support --haip")
    if args.lane in {
        "oid4vci-issuer",
        "oid4vp-final",
        "oid4vp-url-query",
        "oid4vp-mdoc",
        "haip",
    } and (args.oidf_runner is None or not args.oidf_runner.is_dir()):
        raise ValueError(f"{args.lane} requires the exact pinned OIDF runner checkout")
    if args.lane == "w3c-v2" and (args.w3c_suite is None or not args.w3c_suite.is_dir()):
        raise ValueError("w3c-v2 requires the exact pinned W3C suite checkout")
    if args.lane in {
        "oid4vp-final",
        "oid4vp-url-query",
        "oid4vp-mdoc",
        "haip",
        "eudi",
    } and (args.haip_material is None or not args.haip_material.is_dir()):
        raise ValueError(f"{args.lane} requires generated verifier test material")

    metadata = load_stack_metadata(args.stack_metadata)
    args.release_ui_revision = str(metadata["marty_commit"])
    stack_environment = load_stack_environment(args.stack_env)
    validate_stack_binding(args.stack_manifest, metadata, stack_environment)
    environment = subprocess_environment(os.environ)
    environment.update(stack_environment)
    kms_env = getattr(args, "kms_env", None)
    kms_values = None
    if kms_env is not None:
        from official_kms_bootstrap import load_assignments

        kms_root = kms_env.resolve().parent
        if kms_root.is_symlink() or not kms_root.is_dir() or kms_env.is_symlink():
            raise ValueError("disposable KMS input directory is invalid")
        kms_values = load_assignments(kms_env)
        environment.update(kms_values)
        args.kms_prestarted = True
    environment.update(load_material_environment(args.material))
    if kms_values is not None:
        from official_kms_bootstrap import validate_runtime_environment

        validate_runtime_environment(kms_values, kms_root, environment["OIDF_PUBLIC_BASE_URL"])
    gateway_url = environment.get("OIDF_PUBLIC_BASE_URL", "https://marty-oidf.test:18443").rstrip("/")
    gateway = urlsplit(gateway_url)
    if gateway.scheme != "https" or not gateway.hostname or gateway.path:
        raise ValueError("generated OIDF_PUBLIC_BASE_URL must be an HTTPS origin")
    if gateway.hostname.lower() in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError(
            "generated OIDF_PUBLIC_BASE_URL must use a non-loopback bridge hostname "
            "so the unmodified official runner can fetch Marty request_uri values"
        )
    gateway_port = gateway.port or 443
    # Startup provisions a default identity. Protocol fixtures must create
    # their own organization identity with the reviewed attestation policy;
    # idempotent identity creation does not overwrite an existing policy.
    from official_fixture_bootstrap import issuer_did_for_gateway

    organization_id = environment.get(
        "MARTY_CONFORMANCE_ORGANIZATION_ID", "00000000-0000-0000-0000-000000000001"
    )
    environment.update(
        {
            "MARTY_ORG_ID": organization_id,
            "MARTY_ISSUER_DID": issuer_did_for_gateway(gateway_url),
            # Satisfy beta's interpolation without enabling its separate
            # Credentials compatibility adapter in these protocol suites.
            "VERIFICATION_GOVERNANCE_JSON": "{}",
            # These suites authenticate their operator with Keycloak, not
            # credential login. An unprovisioned run-specific policy keeps
            # that separate login path fail-closed without borrowing beta's.
            "CREDENTIAL_LOGIN_POLICY_ID": "official-protocol-only-" + args.run_id,
            "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER": "true",
            "CREDENTIAL_LOGIN_CREATE_USERS": "false",
            "OFFICIAL_SUITE_RUN_ID": args.run_id,
            "MARTY_COMMIT": str(metadata["marty_commit"]),
            "MARTY_CONFORMANCE_ORGANIZATION_ID": environment.get(
                "MARTY_CONFORMANCE_ORGANIZATION_ID", "00000000-0000-0000-0000-000000000001"
            ),
            "OIDF_PUBLIC_BASE_URL": gateway_url,
            "OIDF_TLS_HOST_PORT": environment.get("OIDF_TLS_HOST_PORT", str(gateway_port)),
            "OIDF_CONFORMANCE_BRIDGE_ALIAS": environment.get("OIDF_CONFORMANCE_BRIDGE_ALIAS", gateway.hostname),
            "OIDF_MARTY_GATEWAY_URL": gateway_url,
            "OIDF_MARTY_RESOLVE_IP": environment.get("OIDF_MARTY_RESOLVE_IP", "127.0.0.1"),
            "GATEWAY_URL": gateway_url,
            "EUDI_TEST_VCT_ORIGIN": gateway_url,
            "PUBLIC_DOMAIN": gateway.hostname,
            "SSL_CERT_FILE": str((args.material / "root-ca.pem").resolve()),
            "REQUESTS_CA_BUNDLE": str((args.material / "root-ca.pem").resolve()),
            "CURL_CA_BUNDLE": str((args.material / "root-ca.pem").resolve()),
            "NODE_EXTRA_CA_CERTS": str((args.material / "root-ca.pem").resolve()),
        }
    )
    for name in ("MARTY_CONFORMANCE_ADMIN_PASSWORD", "MARTY_CONFORMANCE_REVIEWER_PASSWORD"):
        if not environment.get(name, "").strip():
            raise ValueError(f"{name} is required and must be generated for this disposable run")
    environment.setdefault("MARTY_CONFORMANCE_ADMIN_EMAIL", "conformance@elevenid.dev")
    environment.setdefault("MARTY_CONFORMANCE_REVIEWER_EMAIL", "conformance.reviewer@elevenid.dev")
    environment["OIDF_MARTY_OPERATOR_EMAIL"] = environment["MARTY_CONFORMANCE_ADMIN_EMAIL"]
    environment["OIDF_MARTY_OPERATOR_PASSWORD"] = environment["MARTY_CONFORMANCE_ADMIN_PASSWORD"]
    environment.pop(PUBLISHED_CONTROL_ENV, None)
    if uses_published_verification_control(metadata):
        environment[PUBLISHED_CONTROL_ENV] = "1"
    return environment, metadata


def capture_oidf_review_evidence(args: argparse.Namespace, environment: dict[str, str], profile: str) -> int:
    # Share one authenticated Gateway session only across the two owned evidence commands.
    # The upstream suite has already run, and teardown never receives this session.
    evidence_environment = subprocess_environment(environment)
    try:
        session = gateway_session_id(evidence_environment)
    except (OSError, RuntimeError, ValueError):
        print("OIDF review evidence could not acquire a public Gateway session.", flush=True)
        return 2
    mask_github_secret(session)
    evidence_environment["OIDF_MARTY_SESSION_ID"] = session
    evidence_result = run(
        [
            sys.executable,
            str(ROOT / "scripts" / "oidf_marty_verification_evidence.py"),
            "--flow-audit-dir", str(args.output_dir / "private" / "oidf-flow-audit"),
            "--module-results", str(args.output_dir / "raw" / profile / "module-results.json"),
            "--private-output", str(args.output_dir / "private" / "verification-evidence"),
            "--output", str(args.output_dir / "raw" / profile / "marty-verification-evidence.json"),
        ],
        evidence_environment,
    )
    if evidence_result == 0:
        attachment_result = run(
            [
                sys.executable,
                str(ROOT / "scripts" / "oidf_marty_review_images.py"),
                "--profile", profile,
                "--oidf-runner", str(args.oidf_runner),
                "--official-output", str(args.output_dir / "raw" / profile),
                "--capture-report", str(args.output_dir / "raw" / profile / "marty-verification-evidence.json"),
                "--private-images", str(args.output_dir / "private" / "verification-evidence"),
                "--flow-audit-dir", str(args.output_dir / "private" / "oidf-flow-audit"),
                "--private-export", str(args.output_dir / "private" / "official-review-evidence-export"),
                "--output", str(args.output_dir / "raw" / profile / "official-real-ui-images.json"),
            ],
            evidence_environment,
        )
        return attachment_result
    return evidence_result


def run_oidf(args: argparse.Namespace, environment: dict[str, str]) -> int:
    haip = args.lane == "haip"
    mdoc = args.lane == "oid4vp-mdoc"
    url_query = args.lane == "oid4vp-url-query"
    profile = (
        "oid4vp-haip-verifier"
        if haip
        else "oid4vp-mdoc-verifier"
        if mdoc
        else "oid4vp-url-query-verifier"
        if url_query
        else "oid4vp-verifier"
    )
    # Signed request_uri plans use an x509_hash client identifier and require a
    # short-lived certificate over the issuer profile's public DID key.
    # Request signing still happens only through the issuer profile and managed
    # custody. The url_query plan is deliberately unsigned and instead uses the
    # upstream plan's redirect_uri client identifier.
    up = compose_command(
        args,
        "up",
        oidf=True,
        haip=True,
        retain_on_up_failure=True,
    )
    started = run(up, environment, native_attestation=True) == 0
    if not started:
        try:
            emit_keycloak_initializer_diagnostic(args.run_id)
        finally:
            run(compose_command(args, "down", oidf=True, haip=True), environment)
        return 1
    result = 1
    browser_result = 0
    try:
        wait_for_lane_gateway(args, environment)
        fixture_prefix = "oid4vp_mdoc" if mdoc else "oid4vp"
        fixtures = bootstrap_fixtures(args, environment, mode="oid4vp-mdoc" if mdoc else "oid4vp")
        public_jwk_field = f"{fixture_prefix}_request_issuer_public_jwk"
        request_public_jwk = fixtures.pop(public_jwk_field, None)
        if not isinstance(request_public_jwk, dict):
            raise RuntimeError("OID4VP fixture bootstrap returned no request-signing public identity")
        credential_issuer_public_jwk = fixtures.pop(
            f"{fixture_prefix}_credential_issuer_public_jwk",
            None,
        )
        if mdoc:
            if credential_issuer_public_jwk is not None:
                raise RuntimeError(
                    "OID4VP mdoc fixture bootstrap returned an unexpected credential-issuer JWK"
                )
        elif not isinstance(credential_issuer_public_jwk, dict):
            raise RuntimeError(
                "OID4VP SD-JWT fixture bootstrap returned no credential-issuer public JWK"
            )
        if url_query:
            discard_disposable_certificate_authority(args.haip_material)
        else:
            environment.update(refresh_request_signing_certificate(args, environment, request_public_jwk))
        environment["OIDF_MARTY_ORGANIZATION_ID"] = fixtures["organization_id"]
        environment["OIDF_MARTY_PRESENTATION_POLICY_ID"] = fixtures[f"{fixture_prefix}_policy_id"]
        environment["OIDF_MARTY_TRUST_PROFILE_ID"] = fixtures[f"{fixture_prefix}_trust_profile_id"]
        environment["OIDF_MARTY_ISSUER_DID"] = fixtures[f"{fixture_prefix}_issuer_did"]
        if not mdoc:
            environment["OIDF_MARTY_DYNAMIC_ISSUER_GOVERNANCE"] = "1"
            environment["OIDF_MARTY_OFFICIAL_SIGNER_PUBLIC_JWK"] = json.dumps(
                credential_issuer_public_jwk,
                separators=(",", ":"),
                sort_keys=True,
            )
        if args.lane == "oid4vp-final":
            environment["OIDF_MARTY_BROWSER_CREDENTIAL_TEMPLATE_ID"] = fixtures["browser_credential_template_id"]
            environment["OIDF_MARTY_BROWSER_APPLICATION_TEMPLATE_ID"] = fixtures["browser_application_template_id"]
            environment["OIDF_MARTY_BROWSER_PRESENTATION_POLICY_ID"] = fixtures["oid4vp_policy_id"]
            environment["OIDF_MARTY_BROWSER_ISSUER_DID"] = fixtures["oid4vp_issuer_did"]
            environment["OIDF_MARTY_BROWSER_ORGANIZATION_ID"] = fixtures["organization_id"]
        environment.update(
            {
                "CONFORMANCE_SERVER": "https://localhost.emobix.co.uk:8443/",
                "CONFORMANCE_SERVER_MTLS": "https://localhost.emobix.co.uk:8443/",
                "CONFORMANCE_DEV_MODE": "1",
                "OIDF_CONFORMANCE_RESOLVE_IP": "127.0.0.1",
                "OIDF_CONFORMANCE_INSECURE_TLS": "1",
                "OIDF_VERIFIER_COMMAND": str((ROOT / "scripts" / "oidf_marty_start_verification.py").resolve()),
                "OIDF_MARTY_VERIFIER_PROFILE": "haip" if haip else "standard",
                "OIDF_VERIFIER_REQUEST_METHOD": ("url_query" if url_query else "request_uri_signed"),
            }
        )
        if environment.get(PUBLISHED_CONTROL_ENV) != "1":
            registration_result = run(
                [sys.executable, environment["OIDF_VERIFIER_COMMAND"], "--provision-registrations"],
                environment,
            )
            if registration_result:
                return registration_result
        environment["OIDF_MARTY_FLOW_AUDIT_DIR"] = str(
            args.output_dir / "private" / "oidf-flow-audit"
        )
        config = (
            args.haip_material / "marty-verifier-haip.json"
            if haip
            else standard_verifier_config(args.haip_material, environment["OIDF_MARTY_GATEWAY_URL"])
        )
        if args.lane == "oid4vp-final":
            browser_result = run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "oidf_marty_browser_smoke.py"),
                    "--output",
                    str(args.output_dir / "raw" / "browser" / "browser-evidence.json"),
                ],
                environment,
            )
        official_command = [
            sys.executable,
            str(ROOT / "scripts" / "oidf_conformance.py"),
            "run",
            "--runner",
            str(args.oidf_runner),
            "--profile",
            profile,
            "--config",
            str(config),
            "--stack-manifest",
            str(args.stack_manifest),
            "--output-dir",
            str(args.output_dir / "raw" / profile),
            "--interaction-script",
            str(ROOT / "scripts" / "oidf_marty_verifier.py"),
        ]
        official_result = run_official_suite(
            official_command,
            environment,
            lane=args.lane,
        )
        result = browser_result or official_result
        evidence_result = capture_oidf_review_evidence(args, environment, profile)
        result = result or evidence_result
    finally:
        compose_log = args.output_dir / "private" / "compose.log"
        run(
            compose_command(args, "logs", oidf=True, haip=True),
            environment,
            capture=compose_log,
        )
        if args.lane == "oid4vp-final" and browser_result:
            emit_oid4vp_browser_runtime_diagnostic(compose_log)
        if mdoc and result:
            emit_mdoc_runtime_diagnostic(compose_log)
        if not mdoc and result:
            try:
                diagnostic_audit = audit_oidf_sd_jwt_diagnostics(
                    args.output_dir / "private" / "oidf-flow-audit",
                    compose_log,
                    args.output_dir / "raw" / profile / "failure-diagnostics.json",
                )
                diagnostic_path = (
                    args.output_dir
                    / "raw"
                    / profile
                    / "oidf-sd-jwt-diagnostic-audit.json"
                )
                diagnostic_path.parent.mkdir(parents=True, exist_ok=True)
                diagnostic_path.write_text(
                    json.dumps(diagnostic_audit, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                print("--- OIDF SD-JWT verifier audit (redacted) ---")
                for module in diagnostic_audit["modules"]:
                    print(
                        f"{module['test_name']}: "
                        f"marty_flow_result={module['marty_flow_result']} "
                        f"marty_flow_decision={module['marty_flow_decision']} "
                        f"marty_flow_category={module['marty_flow_category']} "
                        f"official_failure_stage={module['official_failure_stage']} "
                        f"official_http_status={module['official_http_status']}"
                    )
                print("--- end OIDF SD-JWT verifier audit ---")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(
                    "--- OIDF SD-JWT verifier audit (redacted) ---\n"
                    f"diagnostic-unavailable={type(exc).__name__}\n"
                    "--- end OIDF SD-JWT verifier audit ---",
                    file=sys.stderr,
                )
        if mdoc:
            try:
                binding_audit = audit_oidf_mdoc_binding(
                    args.output_dir / "raw" / profile,
                    compose_log,
                )
                binding_audit_path = args.output_dir / "private" / "oidf-mdoc-binding-audit.json"
                binding_audit_path.write_text(
                    json.dumps(binding_audit, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                print("--- OIDF mdoc binding audit (redacted) ---")
                for module in binding_audit["modules"]:
                    mismatches = ",".join(field for field, matched in module["binding_matches"].items() if not matched)
                    print(f"{module['test_name']}: status={module['status']} mismatches={mismatches or 'none'}")
                print("--- end OIDF mdoc binding audit ---")
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(
                    "--- OIDF mdoc binding audit (redacted) ---\n"
                    f"diagnostic-unavailable={type(exc).__name__}\n"
                    "--- end OIDF mdoc binding audit ---",
                    file=sys.stderr,
                )
        run(compose_command(args, "down", oidf=True, haip=True), environment)
    return result


def local_native_attestation(args: argparse.Namespace, environment: dict[str, str], phase: str) -> dict[str, Any]:
    output = args.output_dir / "private" / f"local-native-{phase}.json"
    command = [sys.executable, str(args.marty_ui / "scripts" / "local_native_runtime_attestation.py"),
               "--project", f"marty-conformance-{args.run_id}",
               "--binding", str(args.local_native_functional_binding), "--output", str(output)]
    if run(command, environment):
        raise RuntimeError(f"local native {phase} process attestation failed")
    return json.loads(output.read_text(encoding="utf-8"))


def require_stable_local_native_attestation(before: dict[str, Any], after: dict[str, Any]) -> None:
    if (after.get("schema") != before.get("schema")
            or after.get("project") != before.get("project")
            or after.get("roles") != before.get("roles")
            or after.get("bindingSha256") != before.get("bindingSha256")
            or after.get("state") != "FUNCTIONAL_ONLY"
            or after.get("releaseQualified") is not False):
        raise RuntimeError("local native process or binding identity changed during official issuer test")


def down_local_native_issuer(args: argparse.Namespace, environment: dict[str, str]) -> None:
    if run(compose_command(args, "down", oidf=True), environment):
        raise RuntimeError("local native issuer project cleanup failed")


def run_oid4vci_issuer(
    args: argparse.Namespace,
    environment: dict[str, str],
) -> int:
    """Run the active official issuer plan against the public Marty boundary."""
    local_binding = getattr(args, "local_native_functional_binding", None)
    try:
        started = run(compose_command(args, "up", oidf=True), environment, native_attestation=True) == 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        if local_binding:
            down_local_native_issuer(args, environment)
        raise
    if not started:
        try:
            emit_keycloak_initializer_diagnostic(args.run_id)
        finally:
            if local_binding:
                down_local_native_issuer(args, environment)
        return 1
    result = 1
    native_before = None
    try:
        wait_for_lane_gateway(args, environment)
        if local_binding:
            native_before = local_native_attestation(args, environment, "before")
        key_attestation_jwks, key_attestation_root = oidf_key_attestation_material(args.output_dir)
        fixtures = bootstrap_fixtures(
            args,
            environment,
            mode="oid4vci",
            oidf_key_attestation_trust_anchor=key_attestation_root,
        )
        config, issuance_request = oid4vci_issuer_config(
            args.output_dir,
            environment["OIDF_MARTY_GATEWAY_URL"],
            fixtures,
            key_attestation_jwks,
        )
        suite_environment = dict(environment)
        suite_environment.update(
            {
                "CONFORMANCE_SERVER": "https://localhost.emobix.co.uk:8443/",
                "CONFORMANCE_SERVER_MTLS": "https://localhost.emobix.co.uk:8443/",
                "CONFORMANCE_DEV_MODE": "1",
                "OIDF_CONFORMANCE_RESOLVE_IP": "127.0.0.1",
                "OIDF_CONFORMANCE_INSECURE_TLS": "1",
                "OIDF_ISSUANCE_COMMAND": str((ROOT / "scripts" / "oidf_marty_public_issuance.py").resolve()),
                "OIDF_ISSUANCE_REQUEST": str(issuance_request),
                "OIDF_MARTY_ORGANIZATION_ID": fixtures["organization_id"],
                "OIDF_MARTY_CREDENTIAL_TEMPLATE_ID": fixtures["oid4vci_template_id"],
                "OIDF_MARTY_ISSUER_DID": fixtures["oid4vci_issuer_did"],
            }
        )
        result = run_official_suite(
            [
                sys.executable,
                str(ROOT / "scripts" / "oidf_conformance.py"),
                "run",
                "--runner",
                str(args.oidf_runner),
                "--profile",
                "oid4vci-issuer",
                "--config",
                str(config),
                "--stack-manifest",
                str(args.stack_manifest),
                "--output-dir",
                str(args.output_dir / "raw" / "oid4vci-issuer"),
                "--interaction-script",
                str(ROOT / "scripts" / "oidf_marty_offer.py"),
            ],
            suite_environment,
            lane="oid4vci-issuer",
        )
    finally:
        native_error = None
        if native_before is not None:
            try:
                native_after = local_native_attestation(args, environment, "after")
                require_stable_local_native_attestation(native_before, native_after)
                raw_root = args.output_dir / "raw" / "oid4vci-issuer"
                raw_hashes = []
                if raw_root.is_dir():
                    for path in sorted(raw_root.rglob("*")):
                        if path.is_file():
                            if path.is_symlink() or not path.resolve().is_relative_to(raw_root.resolve()):
                                raise ValueError("official issuer raw result escaped its private run directory")
                            digest = sha256()
                            with path.open("rb") as source:
                                for block in iter(lambda: source.read(1024 * 1024), b""):
                                    digest.update(block)
                            raw_hashes.append({"path": str(path.relative_to(raw_root)),
                                               "sha256": digest.hexdigest(), "bytes": path.stat().st_size})
                write_private_json(args.output_dir / "private" / "local-native-test-binding.json",
                                   {"schema": "elevenid.local-native-test-binding/v1",
                                    "state": "FUNCTIONAL_ONLY", "releaseQualified": False,
                                    "officialIssuerExitCode": result, "rawResults": raw_hashes,
                                    "before": native_before, "after": native_after})
            except (OSError, ValueError, RuntimeError, KeyError, json.JSONDecodeError) as exc:
                native_error = exc
        if local_binding:
            try:
                compose_log = args.output_dir / "private" / "compose.log"
                run(compose_command(args, "logs", oidf=True), environment, capture=compose_log)
                if result:
                    emit_oid4vci_runtime_diagnostic(compose_log)
            finally:
                down_local_native_issuer(args, environment)
        else:
            compose_log = args.output_dir / "private" / "compose.log"
            run(compose_command(args, "logs", oidf=True), environment, capture=compose_log)
            if result:
                emit_oid4vci_runtime_diagnostic(compose_log)
            run(compose_command(args, "down", oidf=True), environment)
        if native_error is not None:
            raise native_error
    return result


def run_w3c(args: argparse.Namespace, environment: dict[str, str]) -> int:
    environment = dict(environment)
    # The official suite intentionally exercises a dense request matrix. Keep
    # the production limiter enabled with a finite, disposable-stack budget so
    # transport throttling does not masquerade as a normative VCDM failure.
    environment["RATE_LIMIT_RPM"] = W3C_CONFORMANCE_RATE_LIMIT_RPM
    # Every official issuance follows the real OID4VCI flow and redeems a
    # pre-authorized code. Raise that independently enforced token-endpoint
    # limiter only for this disposable stack; the production default remains
    # 30 requests per window.
    environment["TOKEN_RATE_LIMIT"] = W3C_CONFORMANCE_TOKEN_RATE_LIMIT
    # This configures the product's fail-closed related-resource validator; it
    # does not alter the pinned upstream suite, its fixtures, or its expected
    # results. The reviewed exact URL is versioned beside the suite pin so a
    # monthly upstream update must review deployment inputs explicitly.
    environment["VCDM_RELATED_RESOURCE_URLS"] = w3c_related_resource_allowlist()
    launcher = args.marty_ui / "scripts" / "conformance_stack.py"
    project = f"marty-conformance-{args.run_id}"
    base = [sys.executable, str(launcher), "--project", project, *released_native_stack_args(args)]
    if getattr(args, "kms_prestarted", False):
        base.append("--resume")
    result = 1
    try:
        if run([*base, "up"], environment, native_attestation=True):
            emit_keycloak_initializer_diagnostic(args.run_id)
            return 1
        wait_for_lane_gateway(args, environment)
        fixtures = bootstrap_fixtures(args, environment, mode="w3c")
        mask_github_secret(fixtures["w3c_api_key"])
        suite_environment = dict(environment)
        suite_environment["W3C_VC_API_KEY"] = fixtures["w3c_api_key"]
        result = run_official_suite(
            [
                sys.executable,
                str(ROOT / "scripts" / "w3c_vc_conformance.py"),
                "run",
                "--suite",
                str(args.w3c_suite),
                "--adapter-url",
                f"{environment['OIDF_MARTY_GATEWAY_URL']}/v1/vc-api",
                "--issuer-id",
                fixtures["w3c_issuer_did"],
                "--organization-id",
                fixtures["organization_id"],
                "--credential-template-id",
                fixtures["w3c_template_id"],
                "--credential-policy-id",
                fixtures["w3c_credential_policy_id"],
                "--presentation-policy-id",
                fixtures["w3c_presentation_policy_id"],
                "--stack-manifest",
                str(args.stack_manifest),
                "--output-dir",
                str(args.output_dir / "raw" / "w3c-v2"),
                "--install",
            ],
            suite_environment,
            lane="w3c-v2",
        )
        if result:
            return result
        return 0
    except RuntimeError as error:
        if "public TLS endpoint" in str(error):
            emit_public_proxy_diagnostic(project, environment)
        raise
    finally:
        if result:
            # Fixture provisioning is part of the production path too. Emit
            # the same bounded, redacted service diagnostic when it fails
            # before the imported W3C suite can start.
            emit_w3c_issuance_diagnostic(args.run_id)
        run([*base, "down"], environment)


def run_eudi(args: argparse.Namespace, environment: dict[str, str]) -> int:
    # EUDI's official wallet library must exercise the same production HAIP
    # request-object path as a real wallet. The dedicated HAIP chain signs the
    # JAR and supplies its request-object root; the separately generated EUDI
    # material continues to own TLS trust.
    # Keep HAIP verifier material out of the launcher process environment.
    # official_suite_compose loads the explicitly selected --haip-material
    # *after* it merges EUDI material, so EUDI's TLS CA cannot accidentally
    # replace the independent request-object trust anchor.
    environment = dict(environment)
    key_attestation_jwks, key_attestation_root = oidf_key_attestation_material(args.output_dir)
    wallet_attester_file = args.output_dir / "private" / "eudi-wallet-attester.jwks.json"
    write_private_json(wallet_attester_file, key_attestation_jwks)
    environment["EUDI_WALLET_ATTESTER_JWKS_FILE"] = str(wallet_attester_file)
    environment["EUDI_KEY_ATTESTATION_TRUST_ANCHOR_FILE"] = str(key_attestation_root)
    up = compose_command(args, "up", eudi=True, haip=True)
    started = run(up, environment, native_attestation=True) == 0
    if not started:
        emit_keycloak_initializer_diagnostic(args.run_id)
        return 1
    result = 1
    try:
        wait_for_lane_gateway(args, environment)
        fixtures = bootstrap_fixtures(
            args,
            environment,
            mode="eudi",
            oidf_key_attestation_trust_anchor=key_attestation_root,
        )
        request_public_jwk = fixtures.pop("eudi_request_issuer_public_jwk", None)
        if not isinstance(request_public_jwk, dict):
            raise RuntimeError("EUDI fixture bootstrap returned no request-signing public identity")
        certificate_environment = refresh_request_signing_certificate(args, environment, request_public_jwk)
        suite_environment = dict(environment)
        suite_environment.update(certificate_environment)
        # The runner selects only organization-scoped templates. Each template
        # is bound to an issuer profile and its DID, which together are the
        # runtime signing interface. KMS custody and backend references remain
        # private profile-administration data and are never runtime inputs.
        suite_environment.update(
            {
                "TEST_ORG_ID": fixtures["organization_id"],
                "EUDI_TEST_ISSUER_DID": fixtures["eudi_issuer_did"],
                "EUDI_SD_JWT_ISSUER_TRUST_ANCHOR_PEM": fixtures["eudi_sd_jwt_issuer_trust_anchor_pem"],
                "EUDI_TEST_REQUEST_ISSUER_DID": fixtures["eudi_request_issuer_did"],
                "EUDI_TEST_PASSPORT_TEMPLATE_ID": fixtures["eudi_passport_template_id"],
                "EUDI_TEST_MDL_TEMPLATE_ID": fixtures["eudi_mdl_template_id"],
                "EUDI_TEST_OPEN_BADGE_TEMPLATE_ID": fixtures["eudi_open_badge_template_id"],
            }
        )
        result = run_official_suite(
            [
                sys.executable,
                str(ROOT / "scripts" / "eudi_reference_interop.py"),
                "run",
                "--gateway-url",
                environment["OIDF_MARTY_GATEWAY_URL"],
                "--verifier-url",
                environment["EUDI_VERIFIER_PUBLIC_URL"],
                "--wallet-kit-url",
                environment["EUDI_WALLET_KIT_URL"],
                "--stack-manifest",
                str(args.stack_manifest),
                "--output-dir",
                str(args.output_dir / "raw" / "eudi"),
            ],
            suite_environment,
            lane="eudi",
        )
    finally:
        compose_log = args.output_dir / "private" / "compose.log"
        run(
            compose_command(args, "logs", eudi=True, haip=True),
            environment,
            capture=compose_log,
        )
        if result:
            emit_eudi_runtime_diagnostic(
                compose_log,
                args.output_dir / "raw" / "eudi" / "eudi-runtime-diagnostics.json",
            )
        run(compose_command(args, "down", eudi=True, haip=True), environment)
    return result


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--lane", choices=sorted(LANES), required=True)
    result.add_argument("--run-id", required=True)
    result.add_argument("--marty-ui", type=Path, required=True)
    result.add_argument("--stack-manifest", type=Path, required=True)
    result.add_argument("--stack-metadata", type=Path, required=True)
    result.add_argument("--stack-env", type=Path, required=True)
    result.add_argument("--kms-env", type=Path, required=True)
    result.add_argument("--material", type=Path, required=True)
    result.add_argument(
        "--local-native-functional-binding", type=Path,
        help="exact reviewed Auth/Gateway/Signing binary and loader binding for local issuer feedback only",
    )
    result.add_argument("--haip-material", type=Path)
    result.add_argument("--oidf-runner", type=Path)
    result.add_argument("--w3c-suite", type=Path)
    result.add_argument("--output-dir", type=Path, required=True)
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    for name in ("marty_ui", "stack_manifest", "stack_metadata", "stack_env", "kms_env", "material"):
        setattr(args, name, getattr(args, name).resolve())
    if args.haip_material:
        args.haip_material = args.haip_material.resolve()
    if args.oidf_runner:
        args.oidf_runner = args.oidf_runner.resolve()
    if args.w3c_suite:
        args.w3c_suite = args.w3c_suite.resolve()
    args.output_dir = args.output_dir.resolve()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    environment, _metadata = base_environment(args)
    if args.local_native_functional_binding:
        if args.lane != "oid4vci-issuer":
            raise ValueError("local native functional binding is limited to the issuer lane")
        binding = args.local_native_functional_binding.resolve(strict=True)
        if args.local_native_functional_binding.is_symlink() or not binding.is_file():
            raise ValueError("local native functional binding must be a regular file")
        environment["MARTY_LOCAL_NATIVE_FUNCTIONAL_BINDING"] = str(binding)
    official_checkout = (
        ("w3c", args.w3c_suite)
        if args.lane == "w3c-v2"
        else ("oidf", args.oidf_runner)
        if args.lane
        in {
            "oid4vci-issuer",
            "oid4vp-final",
            "oid4vp-url-query",
            "oid4vp-mdoc",
            "haip",
        }
        else None
    )
    if official_checkout:
        verify_checkout(*official_checkout)
    try:
        if args.lane == "oid4vci-issuer":
            return run_oid4vci_issuer(args, environment)
        if args.lane in {
            "oid4vp-final",
            "oid4vp-url-query",
            "oid4vp-mdoc",
            "haip",
        }:
            return run_oidf(args, environment)
        if args.lane == "w3c-v2":
            return run_w3c(args, environment)
        return run_eudi(args, environment)
    finally:
        if official_checkout:
            verify_checkout(*official_checkout)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"Official interoperability lane error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
