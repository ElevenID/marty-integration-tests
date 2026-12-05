from __future__ import annotations

import importlib.util
import re
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "oidf_marty_browser_smoke",
    ROOT / "scripts" / "oidf_marty_browser_smoke.py",
)
assert SPEC
assert SPEC.loader
browser_smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(browser_smoke)


def test_browser_resolver_maps_only_the_disposable_public_hostname() -> None:
    assert browser_smoke.browser_resolver_args(
        "https://marty-oidf.test:18443",
        "127.0.0.1",
    ) == ["--host-resolver-rules=MAP marty-oidf.test 127.0.0.1"]
    assert browser_smoke.browser_resolver_args("https://marty-oidf.test:18443", "") == []


def test_browser_resolver_rejects_argument_injection() -> None:
    with pytest.raises(ValueError, match="does not appear to be an IPv4 or IPv6 address"):
        browser_smoke.browser_resolver_args(
            "https://marty-oidf.test:18443",
            "127.0.0.1,MAP outside.test 127.0.0.1",
        )


@pytest.mark.parametrize("selected_path", [None, "/console/org/operate/verify", "/console/org"])
def test_open_org_console_waits_for_the_verification_destination(selected_path: str | None) -> None:
    base_url = "https://marty-oidf.test:18443"
    verification_url = f"{base_url}/console/org/operate/verify"
    page = Mock()
    select = Mock()
    ready = Mock()
    page.get_by_role.side_effect = lambda role, **_kwargs: select if role == "button" else ready

    def navigate(url: str, **_kwargs: object) -> None:
        page.url = url if not selected_path or page.goto.call_count > 1 else f"{base_url}/console/org/setup"

    def wait_for_destination(destination: re.Pattern[str], **_kwargs: object) -> None:
        assert destination.fullmatch(page.url)
        assert not destination.fullmatch("https://foreign.test/console/org/operate/verify")

    page.goto.side_effect = navigate
    select.click.side_effect = lambda: setattr(page, "url", f"{base_url}{selected_path}")
    page.wait_for_url.side_effect = wait_for_destination

    browser_smoke.open_org_console(page, base_url)

    select.or_.assert_called_once_with(ready)
    select.or_.return_value.first.wait_for.assert_called_once_with(state="visible", timeout=30_000)
    ready.wait_for.assert_called_once_with(state="visible", timeout=30_000)
    assert page.url == verification_url
    assert select.click.call_count == int(selected_path is not None)
    assert page.wait_for_url.call_count == int(selected_path is not None)
    assert page.goto.call_count == (2 if selected_path == "/console/org" else 1)


def test_public_selector_guard_accepts_did_first_payload() -> None:
    browser_smoke.assert_no_private_selectors(
        {
            "organization_id": "org-1",
            "issuer_did": "did:web:issuer.example",
            "presentation_policy_id": "policy-1",
        }
    )


@pytest.mark.parametrize("selector", sorted(browser_smoke.FORBIDDEN_PUBLIC_SELECTORS))
def test_public_selector_guard_rejects_internal_coordinates(selector: str) -> None:
    with pytest.raises(AssertionError, match=selector):
        browser_smoke.assert_no_private_selectors({"outer": [{"nested": {selector: "internal-value"}}]})


def test_browser_issuance_binding_requires_one_public_did_bound_template() -> None:
    binding = browser_smoke.issuance_binding(
        [
            {
                "id": "credential-1",
                "name": "Official Browser Member Credential run-1",
                "status": "active",
                "organization_id": "org-1",
                "issuer_did": "did:web:issuer.example:orgs:org-1",
            }
        ],
        {
            "items": [
                {
                    "id": "application-template-1",
                    "credential_template_id": "credential-1",
                    "organization_id": "org-1",
                    "status": "ACTIVE",
                }
            ]
        },
        expected_credential_template_id="credential-1",
        expected_application_template_id="application-template-1",
    )

    assert binding == {
        "credential_template_id": "credential-1",
        "application_template_id": "application-template-1",
        "credential_template_name": "Official Browser Member Credential run-1",
        "organization_id": "org-1",
        "issuer_did": "did:web:issuer.example:orgs:org-1",
    }
    browser_smoke.assert_application_request(
        {
            "organization_id": "org-1",
            "application_template_id": "application-template-1",
            "form_data": {},
        },
        binding,
    )


def test_browser_policy_binding_requires_exact_active_organization_policy() -> None:
    assert browser_smoke.presentation_policy_binding(
        [
            {
                "id": "policy-1",
                "organization_id": "org-1",
                "name": "Official OID4VP policy",
                "status": "ACTIVE",
            },
            {
                "id": "policy-other",
                "organization_id": "org-2",
                "name": "Other policy",
                "status": "ACTIVE",
            },
        ],
        expected_policy_id="policy-1",
        expected_organization_id="org-1",
    ) == {"id": "policy-1", "name": "Official OID4VP policy"}


def test_browser_policy_binding_rejects_cross_tenant_policy() -> None:
    with pytest.raises(AssertionError, match="exactly one expected active policy"):
        browser_smoke.presentation_policy_binding(
            [
                {
                    "id": "policy-1",
                    "organization_id": "org-2",
                    "name": "Foreign policy",
                    "status": "ACTIVE",
                }
            ],
            expected_policy_id="policy-1",
            expected_organization_id="org-1",
        )


@pytest.mark.parametrize(
    ("credential_change", "application_change", "message"),
    [
        ({"issuer_did": ""}, {}, "public issuer_did"),
        ({"issuer_did": "did:web:issuer.example"}, {"organization_id": "org-2"}, "another organization"),
        ({"issuer_profile_id": "profile-1"}, {}, "issuer_profile_id"),
    ],
)
def test_browser_issuance_binding_fails_closed(
    credential_change: dict[str, str],
    application_change: dict[str, str],
    message: str,
) -> None:
    credential = {
        "id": "credential-1",
        "name": "Official Browser Member Credential run-1",
        "status": "active",
        "organization_id": "org-1",
        "issuer_did": "did:web:issuer.example:orgs:org-1",
        **credential_change,
    }
    application = {
        "id": "application-template-1",
        "credential_template_id": "credential-1",
        "organization_id": "org-1",
        "status": "ACTIVE",
        **application_change,
    }

    with pytest.raises(AssertionError, match=message):
        browser_smoke.issuance_binding(
            [credential],
            [application],
            expected_credential_template_id="credential-1",
            expected_application_template_id="application-template-1",
        )


@pytest.mark.parametrize(
    "body",
    [
        {
            "organization_id": "org-2",
            "application_template_id": "application-template-1",
        },
        {
            "organization_id": "org-1",
            "application_template_id": "application-template-2",
        },
        {
            "organization_id": "org-1",
            "application_template_id": "application-template-1",
            "kms_provider": "test",
        },
    ],
)
def test_browser_issuance_application_request_cannot_change_binding(
    body: dict[str, str],
) -> None:
    binding = {
        "credential_template_id": "credential-1",
        "application_template_id": "application-template-1",
        "credential_template_name": "Official Browser Member Credential run-1",
        "organization_id": "org-1",
        "issuer_did": "did:web:issuer.example:orgs:org-1",
    }

    with pytest.raises(AssertionError):
        browser_smoke.assert_application_request(body, binding)


def test_browser_registered_start_accepts_only_exact_tenant() -> None:
    browser_smoke.assert_verification_request(
        {"organization_id": "org-1"}, expected_organization_id="org-1",
    )


@pytest.mark.parametrize(
    "body",
    [
        {"organization_id": "org-2"},
        {"organization_id": "org-1", "issuer_did": "did:web:substituted.example"},
        {"organization_id": "org-1", "issuer_profile_id": "private-selector"},
    ],
)
def test_browser_registered_start_rejects_substitution_and_private_selectors(body: dict[str, str]) -> None:
    with pytest.raises(AssertionError):
        browser_smoke.assert_verification_request(body, expected_organization_id="org-1")

def test_browser_reviews_the_exact_started_verification_in_the_console(monkeypatch) -> None:
    console = Mock()
    monkeypatch.setattr(browser_smoke, "open_org_console", console)
    page = Mock()
    instance = "11345678-1234-1234-1234-123456789abc"
    origin = "https://gateway.example"
    issuer = "did:web:gateway.example"
    path = "/v1/flows/verification-registrations/oidf-standard_signed_get/start"
    started = {
        "instance_id": instance, "presentation_policy_id": "policy-1",
        "qr_code_data": "openid4vp://authorize?request_uri=https%3A%2F%2Fgateway.example",
    }
    page.evaluate.side_effect = [
        {"status": 200, "body": [
            {"id": "policy-1", "organization_id": "org-1", "status": "active", "name": "Age"}
        ]},
        [{"issuer_did": issuer, "organization_id": "org-1"}],
        {"status": 200, "body": started},
    ]
    response = SimpleNamespace(
        url=origin + path, status=201,
        request=SimpleNamespace(method="POST", post_data_json={"organization_id": "org-1"}),
        json=lambda: started,
    )
    page.expect_response.return_value = nullcontext(SimpleNamespace(value=response))

    evidence = browser_smoke.exercise_verification(
        page, origin, expected_policy_id="policy-1",
        expected_organization_id="org-1", expected_issuer_did=issuer,
    )

    assert evidence == {"status": 201, "organization_id": "org-1", "issuer_did": issuer}
    assert console.call_args_list == [call(page, origin), call(page, origin)]
    assert page.evaluate.call_args.args[1] == {"path": path, "organizationId": "org-1"}
    assert page.expect_response.call_args.args[0](response)
    page.locator.assert_called_once_with(f'[data-flow-instance-id="{instance}"]')
    page.locator.return_value.get_by_role.assert_called_once_with("button", name="Show QR code")
