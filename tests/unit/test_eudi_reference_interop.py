from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("eudi_reference_interop", ROOT / "scripts" / "eudi_reference_interop.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load EUDI reference interop helper")
eudi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(eudi)


def test_eudi_reference_components_are_immutable_and_complete() -> None:
    manifest = eudi.load_manifest()
    assert "@sha256:" in manifest["components"]["verifier_endpoint"]["image"]
    assert manifest["coverage"]["issuance"] == ["sd_jwt_vc", "mso_mdoc"]
    assert manifest["coverage"]["presentation"] == ["sd_jwt_vc", "mso_mdoc"]
    assert manifest["coverage"]["request_object_trust"] == ["signed_jar_x509_hash_pkix"]
    assert manifest["coverage"]["response_mode"] == ["direct_post.jwt"]
    assert set(manifest["coverage"]["negative"]) == {
        "missing_holder_binding_key",
        "replayed_response",
        "invalid_signature",
        "expired_request",
    }
    assert set(manifest["required_evidence"]) == set(eudi.REQUIRED_EVIDENCE_CLAIMS)
    assert set(manifest["compatibility_only"]["negative_response_mutation"]["evidence"]) == {
        eudi.EUDI_REPLAY_EVIDENCE_ID,
        eudi.EUDI_INVALID_SIGNATURE_EVIDENCE_ID,
    }
    assert manifest["coverage"]["wallet_key_attestation"] == ["jwt_proof_x5c_profile_trust"]
    libraries = manifest["components"]["wallet_kit"]["libraries"]
    assert {name: value["version"] for name, value in libraries.items()} == {
        "oid4vp": "0.15.1",
        "oid4vci": "0.13.0",
        "sd_jwt": "0.20.1",
        "mdoc": "0.100.0",
    }
    assert all(value["maven_coordinate"].endswith(value["version"]) for value in libraries.values())
    build = manifest["components"]["wallet_kit"]["build"]
    dockerfile = (ROOT / "services" / "eudi-wallet-harness" / "Dockerfile").read_text(encoding="utf-8")
    docker_images = [line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ")]
    for key in ("builder_image", "runtime_image"):
        image = build[key].removeprefix("docker.io/library/")
        assert "-resolute@sha256:" in image
        assert image in docker_images
    assert "@sha256:" in build["public_url_bridge_image"]
    gradle = (ROOT / "services" / "eudi-wallet-harness" / "build.gradle.kts").read_text(encoding="utf-8")
    lock = (ROOT / "services" / "eudi-wallet-harness" / "gradle.lockfile").read_text(encoding="utf-8")
    verification = (ROOT / "services" / "eudi-wallet-harness" / "gradle" / "verification-metadata.xml").read_text(
        encoding="utf-8"
    )
    for library in libraries.values():
        coordinate = library["maven_coordinate"]
        assert f'implementation("{coordinate}")' in gradle
        assert coordinate + "=" in lock
    assert "lockAllConfigurations()" in gradle
    assert "<verify-metadata>true</verify-metadata>" in verification
    assert '<sha256 value="' in verification

    presentation_source = (
        ROOT
        / "services"
        / "eudi-wallet-harness"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "elevenid"
        / "marty"
        / "wallet"
        / "WalletPresentationService.kt"
    ).read_text(encoding="utf-8")
    assert "openId4Vp.resolveRequestUri" in presentation_source
    assert "openId4Vp.dispatch" in presentation_source
    assert "ECKeyGenerator" not in presentation_source
    assert "holderKeyFor(credentialCompact)" in presentation_source
    assert "EncryptionMethod.A256GCM" in presentation_source
    issuance_source = (
        ROOT
        / "services"
        / "eudi-wallet-harness"
        / "src"
        / "main"
        / "kotlin"
        / "com"
        / "elevenid"
        / "marty"
        / "wallet"
        / "WalletIssuanceService.kt"
    ).read_text(encoding="utf-8")
    assert 'System.getProperty("javax.net.ssl.trustStore")' in issuance_source
    assert "TrustManagerFactory.getDefaultAlgorithm()" in issuance_source
    assert "sslContext(tlsContext)" in issuance_source
    assert "Issuer.make(vciConfig, credentialOfferUri, httpClient).getOrThrow().first" in issuance_source
    assert 'OfferResolutionStageException("offer-and-issuer-resolution", exception)' in issuance_source
    assert 'System.getenv("EUDI_WALLET_ATTESTER_JWKS_FILE")' in issuance_source
    assert "ProofSpecification.JwtProof" in issuance_source
    assert "stage = staged?.stage" in issuance_source
    assert 'issuanceStage("authorization")' in issuance_source
    assert 'issuanceStage("credential-request")' in issuance_source
    assert 'IssuanceStageException("credential-outcome", outcome.error)' in issuance_source
    assert 'Regex("[a-z][a-z0-9_]{0,63}")' in issuance_source
    official_tests = "\n".join(
        (ROOT / "tests" / "integration" / "gateway" / path).read_text(encoding="utf-8")
        for path in ("test_eudi_wallet_kit.py", "test_eudi_wallet_kit_vp.py")
    )
    assert all(evidence_id in official_tests for evidence_id in eudi.REQUIRED_EVIDENCE_CLAIMS)


def test_eudi_manifest_cannot_claim_coverage_without_stable_evidence() -> None:
    manifest = eudi.load_manifest()
    manifest["coverage"]["issuance"].append("jwt_vc_json")
    path = Mock(spec=Path)
    path.read_text.return_value = json.dumps(manifest)

    with pytest.raises(ValueError, match="must be a bijection.*unbound coverage: issuance:jwt_vc_json"):
        eudi.load_manifest(path)


def test_eudi_manifest_cannot_claim_presentation_without_haip_trust_evidence(tmp_path: Path) -> None:
    manifest = eudi.load_manifest()
    manifest["coverage"].pop("request_object_trust")
    path = tmp_path / "eudi-reference-interop.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="x509_hash PKIX"):
        eudi.load_manifest(path)


def test_eudi_evidence_records_pinned_components(tmp_path: Path) -> None:
    output = tmp_path / "report"
    output.mkdir()
    (output / "junit.xml").write_text("<testsuites/>", encoding="utf-8")
    endpoints = {
        "gateway": "https://marty.test",
        "verifier": "http://verifier:8090",
        "wallet_kit": "http://kit:9090",
    }
    observed = {
        evidence_id: {"status": "passed", "classname": "suite", "testcase": evidence_id}
        for evidence_id in eudi.required_assertion_ids(eudi.load_manifest())
    }
    eudi.write_evidence(
        output,
        eudi.load_manifest(),
        endpoints,
        0,
        observed_evidence=observed,
    )
    evidence = json.loads((output / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["result"] == {"exit_code": 0, "passed": True, "skipped": 0}
    assert evidence["components"]["verifier_endpoint"]["image"].startswith("ghcr.io/")
    assert evidence["observed_evidence"] == {
        key: value for key, value in observed.items() if key in eudi.REQUIRED_EVIDENCE_CLAIMS
    }
    assert evidence["observed_product_evidence"] == {
        key: value for key, value in observed.items() if key in eudi.REQUIRED_PRODUCT_EVIDENCE
    }
    assert evidence["coverage"] == eudi.load_manifest()["coverage"]


def test_eudi_stack_manifest_records_immutable_marty_images(tmp_path: Path) -> None:
    manifest = tmp_path / "stack-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "marty.stack/v1",
                "release": "marty-ui@1.0.0",
                "components": [
                    {
                        "name": "marty",
                        "artifacts": [
                            {
                                "type": "oci",
                                "uri": "ghcr.io/elevenid/marty",
                                "digest": "sha256:" + "a" * 64,
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    metadata = eudi.stack_manifest_metadata(manifest)
    assert metadata["release"] == "marty-ui@1.0.0"
    assert metadata["images"][0]["digest"] == "sha256:" + "a" * 64


def test_eudi_junit_skip_count_is_visible(tmp_path: Path) -> None:
    report = tmp_path / "junit.xml"
    report.write_text('<testsuites><testsuite tests="2" skipped="1"/></testsuites>', encoding="utf-8")
    assert eudi.junit_skip_count(report) == 1


def _junit_document(cases: list[tuple[str | None, str | None]]) -> str:
    rendered: list[str] = []
    for index, (evidence_id, outcome) in enumerate(cases):
        properties = (
            f'<properties><property name="evidence_id" value="{evidence_id}"/></properties>'
            if evidence_id is not None
            else ""
        )
        result = f"<{outcome}/>" if outcome is not None else ""
        rendered.append(f'<testcase classname="eudi" name="case-{index}">{properties}{result}</testcase>')
    return "<testsuites><testsuite>" + "".join(rendered) + "</testsuite></testsuites>"


def _passing_evidence_cases() -> list[tuple[str, None]]:
    return [(evidence_id, None) for evidence_id in eudi.REQUIRED_EVIDENCE_CLAIMS]


def test_eudi_junit_requires_each_stable_evidence_id_exactly_once(tmp_path: Path) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(_junit_document(_passing_evidence_cases()), encoding="utf-8")

    observed = eudi.junit_required_evidence(
        report,
        set(eudi.REQUIRED_EVIDENCE_CLAIMS),
    )

    assert set(observed) == set(eudi.REQUIRED_EVIDENCE_CLAIMS)
    assert all(record["status"] == "passed" for record in observed.values())


@pytest.mark.parametrize("mutation", [None, "missing", "failure", "skipped", "duplicate"])
def test_eudi_requires_the_separate_product_control_to_pass_once(tmp_path: Path, mutation: str | None) -> None:
    product_id = next(iter(eudi.REQUIRED_PRODUCT_EVIDENCE))
    cases: list[tuple[str | None, str | None]] = list(_passing_evidence_cases())
    if mutation != "missing":
        cases.append((product_id, mutation if mutation in {"failure", "skipped"} else None))
    if mutation == "duplicate":
        cases.append((product_id, None))
    report = tmp_path / "junit.xml"
    report.write_text(_junit_document(cases), encoding="utf-8")
    required = eudi.required_assertion_ids(eudi.load_manifest())
    if mutation is None:
        assert set(eudi.junit_required_evidence(report, required)) == required
    else:
        with pytest.raises(ValueError, match="missing required|did not pass|duplicate"):
            eudi.junit_required_evidence(report, required)


def test_product_control_cannot_be_promoted_into_eudi_coverage() -> None:
    manifest = eudi.load_manifest()
    product_id = next(iter(eudi.REQUIRED_PRODUCT_EVIDENCE))
    manifest["required_product_evidence"][product_id]["claims"] = ["issuance:mso_mdoc"]
    with pytest.raises(ValueError, match="separate product evidence contract"):
        eudi.required_assertion_ids(manifest)


def test_green_eudi_writer_cannot_omit_the_product_control(tmp_path: Path) -> None:
    observed = {key: {"status": "passed"} for key in eudi.REQUIRED_EVIDENCE_CLAIMS}
    with pytest.raises(ValueError, match="every stable evidence assertion"):
        eudi.write_evidence(tmp_path, eudi.load_manifest(), {}, 0, observed_evidence=observed)


def test_eudi_junit_failure_summary_exposes_no_failure_text(tmp_path: Path) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="eudi.wallet" name="test_public_path">'
        '<failure message="secret-bearing detail">private response body</failure>'
        "</testcase></testsuite></testsuites>",
        encoding="utf-8",
    )

    assert eudi.junit_failure_summary(report) == [
        {
            "classname": "eudi.wallet",
            "testcase": "test_public_path",
            "outcomes": ["failure"],
            "categories": ["unclassified"],
        }
    ]
    assert "secret" not in json.dumps(eudi.junit_failure_summary(report))


def test_eudi_junit_failure_summary_emits_only_fixed_actionable_categories(
    tmp_path: Path,
) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="eudi.wallet" name="test_offer">'
        '<failure message="HTTP 422 while resolving credential_offer">'
        "issuer profile DID resolution failed; token=must-not-escape"
        "</failure></testcase></testsuite></testsuites>",
        encoding="utf-8",
    )

    summary = eudi.junit_failure_summary(report)
    assert summary == [
        {
            "classname": "eudi.wallet",
            "testcase": "test_offer",
            "outcomes": ["failure"],
            "categories": [
                "http-422",
                "credential-offer",
                "issuer-identity-or-did",
            ],
        }
    ]
    serialized = json.dumps(summary)
    assert "must-not-escape" not in serialized
    assert "token" not in serialized


def test_eudi_failure_categories_recognize_gateway_client_status() -> None:
    categories = eudi.classify_eudi_failure_text(
        "POST /v1/signing-keys/issuer-identities/resolve failed with 422: private detail"
    )

    assert categories == [
        "http-422",
        "issuer-identity-or-did",
        "issuer-identity-resolution",
        "issuer-identity-provisioning",
    ]


def test_eudi_failure_categories_identify_verifier_contract_without_values() -> None:
    categories = eudi.classify_eudi_failure_text(
        "HTTP 400 invalid_request: DCQL vct_values did not match; token=must-not-be-reported"
    )

    assert categories == [
        "http-400",
        "verifier-invalid-request",
        "verifier-dcql",
        "verifier-vct",
    ]


def test_eudi_failure_categories_expose_only_presentation_stage_and_class() -> None:
    categories = eudi.classify_eudi_failure_text(
        "presentation-build-mso-mdoc-illegal-argument-exception token=must-not-escape"
    )

    assert categories == [
        "mdoc",
        "presentation-failure-class",
        "presentation-build-mso-mdoc-illegal-argument-exception",
    ]
    assert "must-not-escape" not in json.dumps(categories)


def test_eudi_failure_categories_expose_only_bounded_harness_class() -> None:
    categories = eudi.classify_eudi_failure_text(
        "EUDI wallet harness HTTP 500: wallet-harness-illegal-state-exception token=must-not-escape"
    )

    assert "wallet-harness-failure-class" in categories
    assert "wallet-harness-illegal-state-exception" in categories
    assert "must-not-escape" not in json.dumps(categories)


def test_eudi_failure_categories_expose_only_bounded_fixture_stage() -> None:
    categories = eudi.classify_eudi_failure_text(
        "EUDIInteropStageError: eudi-stage-mdoc-issuer-profile token=must-not-escape"
    )

    assert "eudi-fixture-stage" in categories
    assert "eudi-stage-mdoc-issuer-profile" in categories
    assert "must-not-escape" not in json.dumps(categories)


def test_eudi_failure_categories_expose_only_bounded_invariant_code() -> None:
    categories = eudi.classify_eudi_failure_text(
        "AssertionError: eudi-invariant-tamper-result-lookup token=must-not-escape"
    )

    assert "eudi-invariant-tamper-result-lookup" in categories
    assert "must-not-escape" not in json.dumps(categories)


def test_eudi_failure_categories_preserve_long_value_free_presentation_stage() -> None:
    stage = (
        "eudi-stage-build-mso-mdoc-assemble-device-response-"
        "illegal-argument-exception"
    )
    categories = eudi.classify_eudi_failure_text(
        f"EUDIInteropStageError: {stage} token=must-not-escape"
    )

    assert "eudi-fixture-stage" in categories
    assert stage in categories
    assert "must-not-escape" not in json.dumps(categories)


@pytest.mark.parametrize(
    ("diagnostic", "category"),
    [
        ("ContainsInvalidJwt", "verifier-sd-jwt-invalid-jwt"),
        ("IsMissingHolderPublicKey", "verifier-holder-key-missing"),
        ("IssuerCertificateIsNotTrusted", "verifier-issuer-certificate-untrusted"),
        ("UnableToLookupDID", "verifier-issuer-did-unresolved"),
        ("TypeMetadataResolutionFailure", "verifier-type-metadata-failure"),
        ("StatusCheckFailed", "verifier-status-failure"),
        ("UnexpectedError", "verifier-unexpected-error"),
    ],
)
def test_eudi_failure_categories_expose_only_reference_verifier_reason_codes(
    diagnostic: str,
    category: str,
) -> None:
    assert category in eudi.classify_eudi_failure_text(diagnostic)


@pytest.mark.parametrize(
    ("diagnostic", "category"),
    [
        ("offer-json-invalid", "offer-document-invalid"),
        ("offer-resolution-illegal-state-exception", "offer-resolution-failure-class"),
        ("offer-resolution-null-pointer-exception", "offer-resolution-null-pointer-exception"),
        ("issuance-credential-outcome-response-unparsable", "issuance-failure-class"),
        (
            "issuance-credential-outcome-response-unparsable",
            "issuance-credential-outcome-response-unparsable",
        ),
        ("offer-resolution-json-decoding-exception", "offer-resolution-json-decoding"),
        ("offer-resolution-serialization-exception", "offer-resolution-serialization"),
        ("offer-resolution-illegal-argument-exception", "offer-resolution-illegal-argument"),
        ("offer-resolution-illegal-state-exception", "offer-resolution-illegal-state"),
        ("offer-resolution-class-cast-exception", "offer-resolution-class-cast"),
        (
            "offer-resolution-credential-issuer-metadata-resolution-exception",
            "offer-resolution-metadata",
        ),
        (
            "offer-resolution-authorization-server-metadata-resolution-exception",
            "offer-resolution-metadata",
        ),
        ("issuer-metadata-json-invalid", "issuer-metadata-json-invalid"),
        ("issuer-metadata-credential-configurations-empty", "issuer-metadata-configurations-empty"),
        ("authorization-server-metadata-resolution-failed", "authorization-server-metadata-failed"),
        ("issuer-metadata-tls-certificate-path-untrusted", "wallet-tls-certificate-path-untrusted"),
        ("issuer-metadata-tls-certificate-validity-failed", "wallet-tls-certificate-validity-failed"),
        ("issuer-metadata-tls-hostname-mismatch", "wallet-tls-hostname-mismatch"),
        ("issuer-metadata-tls-truststore-empty", "wallet-tls-truststore-empty"),
        ("issuer-metadata-tls-handshake-failed", "wallet-tls-handshake-failed"),
        ("issuer-metadata-hostname-resolution-failed", "wallet-hostname-resolution-failed"),
        ("issuer-metadata-connection-failed", "wallet-connection-failed"),
    ],
)
def test_eudi_failure_categories_recognize_public_safe_wallet_codes(
    diagnostic: str,
    category: str,
) -> None:
    categories = eudi.classify_eudi_failure_text(diagnostic)

    assert category in categories


@pytest.mark.parametrize(
    ("diagnostic", "category"),
    [
        (
            "issuer-metadata-json-invalid-credential-signing-algorithms",
            "metadata-json-field-credential-signing-algorithms",
        ),
        (
            "issuer-metadata-json-invalid-credential-metadata",
            "metadata-json-field-credential-metadata",
        ),
        ("issuer-metadata-json-invalid-proof-types", "metadata-json-field-proof-types"),
        ("issuer-metadata-json-invalid-doctype", "metadata-json-field-doctype"),
    ],
)
def test_eudi_failure_categories_reveal_only_the_invalid_metadata_field(
    diagnostic: str,
    category: str,
) -> None:
    categories = eudi.classify_eudi_failure_text(diagnostic)

    assert "issuer-metadata-json-invalid" in categories
    assert category in categories


def test_eudi_junit_failure_summary_classifies_safe_oid4vci_error_codes(
    tmp_path: Path,
) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="eudi.wallet" name="test_issue">'
        '<failure message="OID4VCI credential failed: status=400 error=invalid_proof"/>'
        "</testcase></testsuite></testsuites>",
        encoding="utf-8",
    )

    assert eudi.junit_failure_summary(report) == [
        {
            "classname": "eudi.wallet",
            "testcase": "test_issue",
            "outcomes": ["failure"],
            "categories": ["http-400", "invalid-proof"],
        }
    ]


def test_eudi_junit_failure_summary_classifies_safe_operation_only(
    tmp_path: Path,
) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="suite" name="case">'
        '<error message="POST /v1/signing-keys/issuer-identities failed: secret=private"/>'
        "</testcase></testsuite></testsuites>",
        encoding="utf-8",
    )

    summary = eudi.junit_failure_summary(report)

    assert summary[0]["categories"] == [
        "issuer-identity-or-did",
        "issuer-identity-provisioning",
    ]
    assert "private" not in json.dumps(summary)


@pytest.mark.parametrize(
    ("cases", "message"),
    [
        ([], "missing required evidence_id"),
        (
            [("eudi.renamed.v1", None), *_passing_evidence_cases()],
            "undeclared evidence_id",
        ),
        (
            [*_passing_evidence_cases(), (eudi.EUDI_HAIP_EVIDENCE_ID, None)],
            "duplicate evidence_id",
        ),
        (
            [
                (eudi.EUDI_HAIP_EVIDENCE_ID, "failure"),
                (eudi.EUDI_HOLDER_BINDING_EVIDENCE_ID, None),
            ],
            "did not pass: failure",
        ),
        (
            [
                (eudi.EUDI_HAIP_EVIDENCE_ID, "error"),
                (eudi.EUDI_HOLDER_BINDING_EVIDENCE_ID, None),
            ],
            "did not pass: error",
        ),
        (
            [
                (eudi.EUDI_HAIP_EVIDENCE_ID, "skipped"),
                (eudi.EUDI_HOLDER_BINDING_EVIDENCE_ID, None),
            ],
            "did not pass: skipped",
        ),
    ],
)
def test_eudi_junit_rejects_missing_renamed_duplicate_or_nonpassing_evidence(
    tmp_path: Path,
    cases: list[tuple[str | None, str | None]],
    message: str,
) -> None:
    report = tmp_path / "junit.xml"
    report.write_text(_junit_document(cases), encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        eudi.junit_required_evidence(
            report,
            set(eudi.REQUIRED_EVIDENCE_CLAIMS),
        )


def test_eudi_writer_cannot_publish_a_green_summary_without_sentinels(
    tmp_path: Path,
) -> None:
    output = tmp_path / "report"
    output.mkdir()

    with pytest.raises(ValueError, match="every stable evidence assertion"):
        eudi.write_evidence(output, eudi.load_manifest(), {}, 0)


def test_eudi_haip_evidence_binds_a_request_root_separate_from_tls(tmp_path: Path) -> None:
    request_root = tmp_path / "request-root.pem"
    tls_root = tmp_path / "tls-root.pem"
    request_root.write_text("request-object-root", encoding="ascii")
    tls_root.write_text("tls-root", encoding="ascii")

    metadata = eudi.request_object_trust_metadata(
        {
            eudi.OID4VP_TRUST_ANCHOR_FILE_ENV: str(request_root),
            "SSL_CERT_FILE": str(tls_root),
        }
    )

    assert metadata["profile"] == "haip"
    assert metadata["client_id_prefix"] == "x509_hash"
    assert metadata["response_mode"] == "direct_post.jwt"
    assert metadata["separate_from_tls"] is True
    assert metadata["anchor_sha256"] != metadata["tls_ca_sha256"]


def test_eudi_haip_evidence_rejects_reusing_the_tls_root(tmp_path: Path) -> None:
    root = tmp_path / "shared-root.pem"
    root.write_text("shared-root", encoding="ascii")

    with pytest.raises(ValueError, match="independent from TLS"):
        eudi.request_object_trust_metadata(
            {
                eudi.OID4VP_TRUST_ANCHOR_FILE_ENV: str(root),
                "SSL_CERT_FILE": str(root),
            }
        )


def test_run_environment_loads_material_trust_and_public_login_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generated = {
        "OIDF_PUBLIC_BASE_URL": "https://marty-oidf.test:8443",
        "EUDI_VERIFIER_PUBLIC_URL": "https://marty-oidf.test:28091",
        "EUDI_WALLET_KIT_URL": "http://127.0.0.1:29090",
        "SSL_CERT_FILE": str(tmp_path / "root-ca.pem"),
        "OIDF_MARTY_RESOLVE_IP": "127.0.0.1",
    }
    monkeypatch.setattr(eudi, "merged_material_environment", lambda *_args: ("generated", dict(generated)))
    monkeypatch.setattr(eudi, "validate_environment", lambda *_args, **_kwargs: {})
    args = argparse.Namespace(
        eudi_material=tmp_path,
        gateway_url=None,
        verifier_url=None,
        wallet_kit_url=None,
    )

    environment, endpoints = eudi.run_environment(args)

    assert endpoints["gateway"] == generated["OIDF_PUBLIC_BASE_URL"]
    assert environment["OIDF_MARTY_GATEWAY_URL"] == generated["OIDF_PUBLIC_BASE_URL"]
    assert environment["SSL_CERT_FILE"] == generated["SSL_CERT_FILE"]
    assert environment["OIDF_MARTY_RESOLVE_IP"] == "127.0.0.1"


def test_eudi_pytest_command_resolves_only_public_test_hosts(tmp_path: Path) -> None:
    command = eudi.eudi_pytest_command(
        {"OIDF_MARTY_RESOLVE_IP": "127.0.0.1"},
        {
            "gateway": "https://marty-oidf.test:18443",
            "verifier": "https://marty-oidf.test:28091",
            "wallet_kit": "http://127.0.0.1:29090",
        },
        tmp_path,
    )

    assert command[:2] == [
        sys.executable,
        str(eudi.ROOT / "scripts" / "pytest_with_local_resolution.py"),
    ]
    assert command.count("--resolve-host") == 1
    assert "junit_family=xunit1" in command
    assert "marty-oidf.test" in command
    assert "attacker.test" not in command
    assert command[-4:] == [
        "tests/integration/gateway/test_eudi_interop.py",
        "tests/integration/gateway/test_eudi_wallet_kit.py",
        "tests/integration/gateway/test_eudi_wallet_kit_vp.py",
        "tests/integration/gateway/test_eudi_wallet_kit_dtc.py",
    ]


def test_explicit_endpoint_cannot_deviate_from_material(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    generated = {
        "OIDF_PUBLIC_BASE_URL": "https://marty-oidf.test:8443",
        "EUDI_VERIFIER_PUBLIC_URL": "https://marty-oidf.test:28091",
        "EUDI_WALLET_KIT_URL": "http://127.0.0.1:29090",
    }
    monkeypatch.setattr(eudi, "merged_material_environment", lambda *_args: ("generated", generated))
    monkeypatch.setattr(eudi, "validate_environment", lambda *_args, **_kwargs: {})
    args = argparse.Namespace(
        eudi_material=tmp_path,
        gateway_url="https://different.test:8443",
        verifier_url=None,
        wallet_kit_url=None,
    )

    with pytest.raises(ValueError, match="gateway URL must match"):
        eudi.run_environment(args)
