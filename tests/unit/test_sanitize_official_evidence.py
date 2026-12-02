from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sanitize_official_evidence", ROOT / "scripts" / "sanitize_official_evidence.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load official evidence sanitizer")
sanitizer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sanitizer)


def test_gateway_runtime_evidence_is_bound_to_attested_services(tmp_path: Path) -> None:
    reference = "ghcr.io/elevenid/marty-ui/services@sha256:" + "a" * 64
    receipt = {"image_reference": reference, "image_id": "sha256:" + "b" * 64}
    (tmp_path / "gateway-runtime.json").write_text(json.dumps(receipt), encoding="utf-8")
    stack = tmp_path / "stack.json"
    stack.write_text(json.dumps({"images": [{"reference": reference}]}), encoding="utf-8")
    summary = sanitizer.build_summary(
        tmp_path, lane="oid4vci-issuer", harness_commit="c" * 40, exit_code=0,
        stack_metadata=stack,
    )
    assert summary["gateway_runtime"] == receipt
    stack.write_text(json.dumps({"images": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="does not appear in the attested stack"):
        sanitizer.build_summary(
            tmp_path, lane="oid4vci-issuer", harness_commit="c" * 40, exit_code=0,
            stack_metadata=stack,
        )


def test_local_native_functional_result_cannot_enter_official_release_summary(tmp_path: Path) -> None:
    evidence = {"schema": "elevenid.official-interop-evidence/v1",
                "runtime_scope": "LOCAL_FUNCTIONAL_ONLY", "release_qualified": False,
                "result": {"passed": True, "exit_code": 0},
                "marty": {"local_native_functional_binding": {"sha256": "a" * 64}}}
    (tmp_path / "evidence.json").write_text(json.dumps(evidence), encoding="utf-8")
    with pytest.raises(ValueError, match="cannot enter the official release summary"):
        sanitizer.build_summary(tmp_path, lane="oid4vci-issuer", harness_commit="b" * 40, exit_code=0)


def review_fixture(tmp_path: Path, *, profile: str = "oid4vp-mdoc-verifier") -> tuple[Path, dict, dict]:
    from oidf_conformance import compare_plan_coverage, parse_variant_selection

    manifest = sanitizer.load_manifest()
    selection = manifest["profiles"][profile]["test_plan"]
    plan_name, variant = parse_variant_selection(selection)
    extra_variant = (
        {"client_id_prefix": "x509_hash", "request_method": "request_uri_signed", "vp_profile": "haip"}
        if profile == "oid4vp-haip-verifier" else {}
    )
    negative = "invalid-session-transcript" if profile == "oid4vp-mdoc-verifier" else "invalid-kb-jwt-signature"
    modules = ["oid4vp-1final-verifier-happy-flow", "oid4vp-1final-verifier-" + negative]
    infos = [
        {
            "_id": f"test{i}",
            "testId": f"test{i}",
            "planId": "plan1",
            "testName": name,
            "variant": {**variant, **extra_variant},
            "status": "FINISHED",
            "result": "REVIEW" if i == 0 else "PASSED",
        }
        for i, name in enumerate(modules)
    ]
    plan = {
        "_id": "plan1",
        "planName": plan_name,
        "variant": variant,
        "modules": [
            {"testModule": name, "instances": [f"test{i}"], "variant": extra_variant} for i, name in enumerate(modules)
        ],
    }
    archive = tmp_path / "unit-fixture-only.zip"
    with zipfile.ZipFile(archive, "w") as output:
        for i, info in enumerate(infos):
            output.writestr(f"test{i}.json", json.dumps({"testInfo": info, "private-token": "do-not-publish"}))
    evidence = {
        "schema": "elevenid.official-interop-evidence/v1",
        "profile": profile,
        "execution_mode": "active",
        "official_runner": manifest["official_runner"],
        "result": {"passed": False, "exit_code": 1},
        "exclusions": {"expected_skips": [], "expected_failures": []},
        "module_results": sanitizer.strict_module_summary(tmp_path, []),
        "artifacts": [{"path": archive.name, "sha256": "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()}],
    }
    coverage = compare_plan_coverage(infos, plan, selection)
    evidence["module_results"]["plan_coverage"] = coverage
    receipt = {
        "schema": "elevenid.official-real-ui-images/v1",
        "state": "ATTACHED",
        "review_status": "PENDING",
        "original_exports_unchanged": True,
        "module_outcomes_unchanged": True,
        "official_export_sha256": "e" * 64,
        "plan_binding_sha256": coverage["binding_sha256"],
        "private_data": "do-not-publish",
        "modules": [
            {
                "test_name": modules[0],
                "test_id": "test0",
                "plan_id": "plan1",
                "readback_hash_matched": True,
                "review_status": "PENDING",
                "screenshot_sha256": "a" * 64,
            }
        ],
    }
    return tmp_path / "evidence.json", evidence, receipt


def write_review_fixture(path: Path, evidence: dict, receipt: dict) -> None:
    receipt_path = path.parent / "official-real-ui-images.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    evidence["artifacts"] = [row for row in evidence["artifacts"] if row["path"] != receipt_path.name]
    evidence["artifacts"].append(
        {"path": receipt_path.name, "sha256": "sha256:" + hashlib.sha256(receipt_path.read_bytes()).hexdigest()}
    )
    path.write_text(json.dumps(evidence), encoding="utf-8")


def test_review_inventory_is_private_safe_and_never_changes_verdicts(tmp_path: Path) -> None:
    path, evidence, receipt = review_fixture(tmp_path)
    write_review_fixture(path, evidence, receipt)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    result = sanitizer.build_summary(tmp_path, lane="oid4vp-mdoc", harness_commit="a" * 40, exit_code=1)
    assert result["result"] == {"exit_code": 1, "passed": False}
    assert result["official_evidence"][0]["evidence"]["module_results"]["pending_review"]
    (request,) = result["review_requests"]
    assert request["status"] == "PENDING"
    assert request["original_evidence_sha256"] == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    assert request["modules"] == [
        {
            "test_name": "oid4vp-1final-verifier-happy-flow",
            "test_id": "test0",
            "plan_id": "plan1",
            "official_result": "REVIEW",
            "screenshot_sha256": "sha256:" + "a" * 64,
        }
    ]
    assert "do-not-publish" not in json.dumps(request)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize(
    "mutation",
    [
        "missing-image",
        "duplicate-image",
        "wrong-instance",
        "wrong-plan",
        "wrong-coverage",
        "wrong-counts",
        "wrong-readback",
        "wrong-receipt-hash",
        "changed-export",
        "missing-export",
        "extra-export",
        "modified-runner",
        "malformed-digest",
        "approved-flag",
        "omitted-review",
    ],
)
def test_review_inventory_rejects_stale_or_unbound_evidence(tmp_path: Path, mutation: str) -> None:
    path, evidence, receipt = review_fixture(tmp_path)
    row = receipt["modules"][0]
    if mutation == "missing-image":
        receipt["modules"] = []
    elif mutation == "duplicate-image":
        receipt["modules"].append(dict(row))
    elif mutation == "wrong-instance":
        row["test_id"] = "anotherattempt"
    elif mutation == "wrong-plan":
        row["plan_id"] = "anotherplan"
    elif mutation == "wrong-coverage":
        evidence["module_results"]["plan_coverage"]["exported_module_count"] = 1
    elif mutation == "wrong-counts":
        evidence["module_results"]["counts"]["REVIEW"] = 0
    elif mutation == "wrong-readback":
        row["readback_hash_matched"] = False
    elif mutation == "modified-runner":
        evidence["official_runner"]["source_policy"] = "modified"
    elif mutation == "malformed-digest":
        row["screenshot_sha256"] = "not-a-digest"
    elif mutation == "approved-flag":
        receipt["review_status"] = "APPROVED"
    elif mutation == "omitted-review":
        receipt["state"] = "NO_REVIEW_IMAGES_REQUIRED"
    write_review_fixture(path, evidence, receipt)
    if mutation == "wrong-receipt-hash":
        (tmp_path / "official-real-ui-images.json").write_text(json.dumps(receipt) + " ", encoding="utf-8")
    elif mutation == "changed-export":
        with (tmp_path / "unit-fixture-only.zip").open("ab") as output:
            output.write(b"changed")
    elif mutation == "missing-export":
        (tmp_path / "unit-fixture-only.zip").unlink()
    elif mutation == "extra-export":
        (tmp_path / "unbound.zip").write_bytes(b"unbound")
    with pytest.raises(ValueError, match="review|recorded"):
        sanitizer.pending_review_request(path, evidence)


def test_historical_receipts_join_ids_without_rewriting_old_bytes(tmp_path: Path) -> None:
    path, evidence, receipt = review_fixture(tmp_path)
    del receipt["modules"][0]["test_id"], receipt["modules"][0]["plan_id"]
    write_review_fixture(path, evidence, receipt)
    before = path.read_bytes()
    result = sanitizer.pending_review_request(path, evidence)
    assert result["modules"][0]["test_id"] == "test0"
    assert path.read_bytes() == before


def automated_review_fixture(
    tmp_path: Path, *, log_mutation: str | None = None, profile: str = "oid4vp-mdoc-verifier",
) -> tuple[Path, dict, dict]:
    """Unit fixture only: the assertion policy must inspect raw logs, not a claimed assessment."""
    path, evidence, receipt = review_fixture(tmp_path, profile=profile)
    flow = "12345678-1234-1234-1234-123456789abc"
    receipt["modules"][0]["automated_assessment"] = {
        "policy": "marty.official-verifier-outcome/v1",
        "upstream_condition": "ExpectVerifierSuccessfulVerificationPage",
        "api_outcome": {"status": "completed", "result": "passed", "decision": "allow"},
        "browser_result_match": True,
        "ui_instance_match": True,
        "ui_decision": "allow",
        "ui_verified_visible": True,
        "ui_error_absent": True,
        "flow_instance_sha256": "sha256:" + hashlib.sha256(flow.encode()).hexdigest(),
    }
    archive = tmp_path / "unit-fixture-only.zip"
    with zipfile.ZipFile(archive) as source:
        docs = [(name, json.loads(source.read(name))) for name in source.namelist()]
    for _, doc in docs:
        info = doc["testInfo"]
        if info["result"] != "REVIEW":
            continue
        doc["results"] = [{
            "testId": info["testId"],
            "src": "ExpectVerifierSuccessfulVerificationPage",
            "result": "REVIEW",
            "requirements": ["OID4VP-1FINAL-8.2"],
            "msg": "private raw log must not be copied",
        }]
        if log_mutation in {"WARNING", "FAILURE", "REVIEW"}:
            doc["results"].append({"testId": info["testId"], "src": "AnotherCondition", "result": log_mutation})
        elif log_mutation == "negative":
            doc["results"][0]["src"] = "ExpectVerifierRejectedPresentationPage"
    with zipfile.ZipFile(archive, "w") as output:
        for name, doc in docs:
            output.writestr(name, json.dumps(doc))
    evidence["artifacts"][0]["sha256"] = "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()
    return path, evidence, receipt


def test_automated_observations_remain_bounded_with_original_review_and_export_bytes(tmp_path: Path) -> None:
    path, evidence, receipt = automated_review_fixture(tmp_path)
    write_review_fixture(path, evidence, receipt)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    result = sanitizer.pending_review_request(path, evidence)
    assert result["status"] == "PENDING"
    assert result["modules"][0]["official_result"] == "REVIEW"
    assert result["modules"][0]["automated_assessment"] == receipt["modules"][0]["automated_assessment"]
    assert "private raw log" not in json.dumps(result)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


def test_haip_assessment_preserves_complete_verified_module_variant_bindings(tmp_path: Path) -> None:
    path, evidence, receipt = automated_review_fixture(tmp_path, profile="oid4vp-haip-verifier")
    write_review_fixture(path, evidence, receipt)
    label = evidence["module_results"]["plan_coverage"]["module_bindings"][0]["interaction_name"]
    assert label.endswith("[client_id_prefix=x509_hash][request_method=request_uri_signed][vp_profile=haip]")
    result = sanitizer.pending_review_request(path, evidence)
    assert result["modules"][0]["automated_assessment"]["policy"] == "marty.official-verifier-outcome/v1"
    evidence["module_results"]["plan_coverage"]["module_bindings"][0]["interaction_name"] = label.replace("haip", "other")
    write_review_fixture(path, evidence, receipt)
    with pytest.raises(ValueError, match="recorded|live plan"):
        sanitizer.pending_review_request(path, evidence)


@pytest.mark.parametrize("log_mutation", ["WARNING", "FAILURE", "REVIEW", "negative"])
def test_claimed_machine_success_cannot_conceal_original_log_obligations(
    tmp_path: Path, log_mutation: str,
) -> None:
    path, evidence, receipt = automated_review_fixture(tmp_path, log_mutation=log_mutation)
    write_review_fixture(path, evidence, receipt)
    with pytest.raises(ValueError, match="warning|failure|unknown REVIEW"):
        sanitizer.pending_review_request(path, evidence)


@pytest.mark.parametrize("mutation", ["null", "private-field", "non-boolean", "different-policy", "wrong-outcome"])
def test_public_assessment_rejects_missing_or_unbounded_claims(tmp_path: Path, mutation: str) -> None:
    path, evidence, receipt = automated_review_fixture(tmp_path)
    assessment = receipt["modules"][0]["automated_assessment"]
    if mutation == "null":
        receipt["modules"][0]["automated_assessment"] = None
    elif mutation == "private-field":
        assessment["private_key"] = "must-not-publish"
    elif mutation == "non-boolean":
        assessment["ui_verified_visible"] = 1
    elif mutation == "different-policy":
        assessment["policy"] = "accept-any-review"
    elif mutation == "wrong-outcome":
        assessment["api_outcome"]["decision"] = "deny"
    write_review_fixture(path, evidence, receipt)
    with pytest.raises(ValueError, match="automated verification"):
        sanitizer.pending_review_request(path, evidence)


@pytest.mark.parametrize("has_reviews", [False, True])
def test_explicit_workflow_output_tracks_actual_review_inputs_without_changing_verdicts(
    tmp_path: Path, has_reviews: bool,
) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    if has_reviews:
        path, evidence, receipt = review_fixture(raw)
        write_review_fixture(path, evidence, receipt)
    output = tmp_path / "step-output"
    output.write_text("earlier=value\n", encoding="utf-8")
    assert sanitizer.main(["--input", str(raw), "--output", str(tmp_path / "public"),
                           "--lane", "oid4vp-mdoc", "--harness-commit", "a" * 40,
                           "--exit-code", "1", "--github-output", str(output)]) == 0
    assert output.read_text().splitlines() == ["earlier=value", f"has_reviews={str(has_reviews).lower()}"]
    summary = json.loads((tmp_path / "public/summary.json").read_text())
    assert summary["result"] == {"exit_code": 1, "passed": False}


def test_sanitizer_emits_only_safe_structured_summary(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    secret = "eyJabcdefghijk.abcdefghijklmnop.signature"
    (raw / "runner.log").write_text("must never be copied " + secret, encoding="utf-8")
    (raw / "evidence.json").write_text(
        json.dumps(
            {
                "authorization": "Bearer secret",
                "endpoint": "https://user:pass@example.test/path?code=secret",
                "configuration": "C:\\private\\marty-verifier.json",
                "jwt": secret,
                "result": {"passed": False},
            }
        ),
        encoding="utf-8",
    )
    (raw / "junit.xml").write_text(
        '<testsuite tests="3" failures="1" errors="0" skipped="1"><testcase name="secret-name"/></testsuite>',
        encoding="utf-8",
    )
    summary = sanitizer.build_summary(raw, lane="haip", harness_commit="a" * 40, exit_code=1)
    serialized = json.dumps(summary)
    assert "Bearer secret" not in serialized
    assert secret not in serialized
    assert "?code=" not in serialized
    assert "secret-name" not in serialized
    assert summary["junit"][0]["tests"] == 3
    assert summary["result"] == {"exit_code": 1, "passed": False}


def test_main_writes_no_raw_files(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "runner.log").write_text("private", encoding="utf-8")
    output = tmp_path / "public"
    assert (
        sanitizer.main(
            [
                "--input",
                str(raw),
                "--output",
                str(output),
                "--lane",
                "eudi",
                "--harness-commit",
                "b" * 40,
                "--exit-code",
                "0",
            ]
        )
        == 0
    )
    assert [path.name for path in output.iterdir()] == ["summary.json"]


def test_summary_records_public_safe_eudi_harness_image_digest(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    report = tmp_path / "harness-image.json"
    report.write_text(
        json.dumps(
            {
                "schema": "elevenid.eudi-harness-build/v1",
                "component": "eudi-wallet-harness",
                "image_digest": "sha256:" + "a" * 64,
                "recipe": {"gradle.lockfile": "sha256:" + "b" * 64},
            }
        ),
        encoding="utf-8",
    )
    summary = sanitizer.build_summary(
        raw,
        lane="eudi",
        harness_commit="c" * 40,
        exit_code=0,
        harness_image_report=report,
    )
    assert summary["eudi_harness_image"]["image_digest"] == "sha256:" + "a" * 64


def test_summary_records_public_safe_browser_issuance_and_verification(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    browser = raw / "browser"
    browser.mkdir(parents=True)
    (browser / "browser-evidence.json").write_text(
        json.dumps(
            {
                "schema": "elevenid.released-browser-smoke/v1",
                "issuance": {
                    "organization_id": "org-1",
                    "issuer_did": "did:web:issuer.example:orgs:org-1",
                    "credential_offer_present": True,
                },
                "verification": {
                    "organization_id": "org-1",
                    "issuer_did": "did:web:issuer.example:orgs:org-1",
                },
                "public_post_paths": [
                    "/v1/me/applications",
                    "/v1/me/applications/application-1/submit",
                    "/v1/me/applications/application-1/claim",
                    "/v1/flows/verify",
                ],
                "private_selectors_observed": False,
                "status": "passed",
            }
        ),
        encoding="utf-8",
    )

    summary = sanitizer.build_summary(
        raw,
        lane="oid4vp-final",
        harness_commit="d" * 40,
        exit_code=0,
    )

    assert summary["browser_evidence"]["issuance"]["issuer_did"].startswith("did:")
    assert summary["browser_evidence"]["issuance"]["credential_offer_present"] is True
    assert summary["browser_evidence"]["private_selectors_observed"] is False


def test_summary_rejects_nonpassing_or_misplaced_browser_evidence(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    browser = {
        "schema": "elevenid.released-browser-smoke/v1",
        "status": "failed",
        "private_selectors_observed": False,
    }
    (raw / "browser-evidence.json").write_text(json.dumps(browser), encoding="utf-8")

    with pytest.raises(ValueError, match="permitted only"):
        sanitizer.build_summary(
            raw,
            lane="haip",
            harness_commit="e" * 40,
            exit_code=1,
        )
    with pytest.raises(ValueError, match="passing"):
        sanitizer.build_summary(
            raw,
            lane="oid4vp-final",
            harness_commit="e" * 40,
            exit_code=1,
        )


def test_summary_preserves_only_validated_sd_jwt_diagnostic_categories(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    report = {
        "schema": "elevenid.oidf-sd-jwt-diagnostic-audit/v2",
        "source_policy": "unmodified",
        "modules": [
            {
                "test_name": "oid4vp-1final-verifier-happy-flow",
                "marty_flow_result": "failed",
                "marty_flow_decision": "deny",
                "marty_flow_category": "issuer-audience-invalid",
                "official_failure_stage": "direct-post-callback-response",
                "official_http_status": 400,
            }
        ],
    }
    (raw / "oidf-sd-jwt-diagnostic-audit.json").write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    summary = sanitizer.build_summary(
        raw,
        lane="oid4vp-final",
        harness_commit="f" * 40,
        exit_code=1,
    )

    assert summary["verifier_diagnostics"] == report


def test_summary_rejects_unvalidated_or_misplaced_sd_jwt_diagnostics(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    report = {
        "schema": "elevenid.oidf-sd-jwt-diagnostic-audit/v2",
        "source_policy": "unmodified",
        "modules": [
            {
                "test_name": "oid4vp-1final-verifier-happy-flow",
                "marty_flow_result": "failed",
                "marty_flow_decision": "deny",
                "marty_flow_category": "raw error: must-not-leak",
                "official_failure_stage": "direct-post-callback-response",
                "official_http_status": 400,
            }
        ],
    }
    path = raw / "oidf-sd-jwt-diagnostic-audit.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="category is unsafe"):
        sanitizer.build_summary(
            raw,
            lane="oid4vp-final",
            harness_commit="f" * 40,
            exit_code=1,
        )

    report["modules"][0]["marty_flow_category"] = "issuer-audience-invalid"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="not permitted"):
        sanitizer.build_summary(
            raw,
            lane="w3c-v2",
            harness_commit="f" * 40,
            exit_code=1,
        )


def test_summary_preserves_only_allowlisted_eudi_runtime_categories(
    tmp_path: Path,
) -> None:
    raw = tmp_path / "raw" / "eudi"
    raw.mkdir(parents=True)
    report = {
        "schema": "elevenid.eudi-runtime-diagnostics/v1",
        "categories": [
            "marty-sd-jwt-signature",
            "marty-mdoc-error-kind-issuer-disclosure-digest-mismatch",
        ],
    }
    (raw / "eudi-runtime-diagnostics.json").write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    summary = sanitizer.build_summary(
        raw.parent,
        lane="eudi",
        harness_commit="a" * 40,
        exit_code=1,
    )

    assert summary["verifier_diagnostics"] == report


def test_summary_rejects_unknown_or_misplaced_eudi_runtime_categories(
    tmp_path: Path,
) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "eudi-runtime-diagnostics.json"
    report = {
        "schema": "elevenid.eudi-runtime-diagnostics/v1",
        "categories": ["private-arbitrary-value"],
    }
    path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="not allowlisted"):
        sanitizer.build_summary(
            raw,
            lane="eudi",
            harness_commit="a" * 40,
            exit_code=1,
        )

    report["categories"] = ["marty-sd-jwt-signature"]
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="permitted only"):
        sanitizer.build_summary(
            raw,
            lane="haip",
            harness_commit="a" * 40,
            exit_code=1,
        )


@pytest.mark.parametrize(
    ("report", "message"),
    [
        (
            {
                "schema": "elevenid.eudi-runtime-diagnostics/v1",
                "categories": [
                    "marty-sd-jwt-signature",
                    "marty-sd-jwt-signature",
                ],
            },
            "must be unique",
        ),
        (
            {
                "schema": "elevenid.eudi-runtime-diagnostics/v1",
                "categories": [],
            },
            "must contain categories",
        ),
        (
            {
                "schema": "elevenid.eudi-runtime-diagnostics/v1",
                "categories": ["marty-sd-jwt-signature"],
                "raw_log": "must-not-be-accepted",
            },
            "invalid shape",
        ),
    ],
)
def test_summary_rejects_malformed_eudi_runtime_reports(
    tmp_path: Path,
    report: dict[str, object],
    message: str,
) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "eudi-runtime-diagnostics.json").write_text(
        json.dumps(report),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=message):
        sanitizer.build_summary(
            raw,
            lane="eudi",
            harness_commit="a" * 40,
            exit_code=1,
        )


@pytest.mark.parametrize(
    ("result", "decision", "category"),
    [
        ("failed", "deny", "made-up-safe-category"),
        ("passed", "allow", "issuer-audience-invalid"),
        ("failed", "allow", "issuer-audience-invalid"),
        ("unavailable", "unavailable", "issuer-audience-invalid"),
    ],
)
def test_summary_rejects_unallowlisted_or_inconsistent_sd_jwt_outcomes(
    tmp_path: Path,
    result: str,
    decision: str,
    category: str,
) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "oidf-sd-jwt-diagnostic-audit.json").write_text(
        json.dumps(
            {
                "schema": "elevenid.oidf-sd-jwt-diagnostic-audit/v2",
                "source_policy": "unmodified",
                "modules": [
                    {
                        "test_name": "oid4vp-1final-verifier-happy-flow",
                        "marty_flow_result": result,
                        "marty_flow_decision": decision,
                        "marty_flow_category": category,
                        "official_failure_stage": "direct-post-callback-response",
                        "official_http_status": 400,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="inconsistent or not allowlisted"):
        sanitizer.build_summary(
            raw,
            lane="oid4vp-final",
            harness_commit="f" * 40,
            exit_code=1,
        )
