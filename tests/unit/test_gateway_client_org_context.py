"""Regression tests for selected-organization gateway requests."""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx
import pytest

from tests.integration.gateway.helpers.gateway_client import GatewayClient
from tests.integration.gateway.helpers.test_data import TestDataBuilder


def test_trust_profile_builder_uses_current_marty_protocol_contract() -> None:
    payload = TestDataBuilder.trust_profile(
        organization_id="org-1",
        issuer_did="did:web:issuer.example",
    )

    assert payload["profile_type"] == "CUSTOM"
    assert payload["allowed_issuers"] == ["did:web:issuer.example"]
    assert payload["trust_sources"] == [
        {
            "source_type": "PINNED_ISSUER",
            "issuer_did": "did:web:issuer.example",
            "description": "Disposable issuer used by ElevenID-owned integration tests",
        }
    ]
    assert not {
        "trusted_issuers",
        "trust_frameworks",
        "revocation_check_enabled",
    }.intersection(payload)


@pytest.mark.asyncio
async def test_trust_profile_client_posts_only_current_marty_protocol_fields() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "trust-1"})
    client._request = request

    try:
        result = await client.create_trust_profile(
            organization_id="org-1",
            name="Current trust policy",
            profile_type="EUDI",
            trust_sources=[
                {
                    "source_type": "PINNED_ISSUER",
                    "issuer_did": "did:web:issuer.example",
                }
            ],
            revocation_policy={"check_mode": "SKIP"},
            allowed_issuers=[],
            supported_formats=["SD_JWT_VC"],
        )
    finally:
        await client.close()

    assert result == {"id": "trust-1"}
    request.assert_awaited_once_with(
        "POST",
        "/v1/trust-profiles",
        json={
            "organization_id": "org-1",
            "name": "Current trust policy",
            "profile_type": "EUDI",
            "trust_sources": [
                {
                    "source_type": "PINNED_ISSUER",
                    "issuer_did": "did:web:issuer.example",
                }
            ],
            "revocation_policy": {"check_mode": "SKIP"},
            "supported_formats": ["SD_JWT_VC"],
            "allowed_issuers": [],
        },
    )


def test_sd_jwt_template_builder_uses_current_profile_reference_contract() -> None:
    payload = TestDataBuilder.sd_jwt_mdl_template(
        organization_id="org-1",
        issuer_did="did:web:issuer.example",
        compliance_profile_id="compliance-1",
        revocation_profile_id="revocation-1",
    )

    assert payload["issuer_did"] == "did:web:issuer.example"
    assert payload["compliance_profile_id"] == "compliance-1"
    assert payload["revocation_profile_id"] == "revocation-1"
    assert "compliance_profile" not in payload


@pytest.mark.asyncio
async def test_issuer_identity_discovery_uses_did_first_public_contract() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(
        return_value={
            "identities": [
                {
                    "issuer_did": "did:web:issuer.example",
                    "key_purpose": "vc_jwt_issuer",
                    "algorithm": "ES256",
                    "status": "active",
                }
            ]
        }
    )
    client._request = request

    try:
        result = await client.list_issuer_identities(
            organization_id="org-1",
            key_purpose="vc_jwt_issuer",
            credential_format="SD_JWT_VC",
            algorithm="ES256",
        )
    finally:
        await client.close()

    assert result["identities"][0]["issuer_did"] == "did:web:issuer.example"
    request.assert_awaited_once_with(
        "GET",
        "/v1/signing-keys/issuer-identities",
        params={
            "organization_id": "org-1",
            "key_purpose": "vc_jwt_issuer",
            "credential_format": "SD_JWT_VC",
            "algorithm": "ES256",
        },
        headers={"X-Organization-ID": "org-1"},
    )


@pytest.mark.asyncio
async def test_issuer_identity_creation_cannot_select_private_custody() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(
        return_value={
            "identity": {
                "organization_id": "org-1",
                "issuer_did": "did:web:issuer.example",
                "key_purpose": "vc_jwt_issuer",
                "credential_format": "SD_JWT_VC",
                "algorithm": "ES256",
                "status": "active",
            },
            "created": True,
        }
    )
    client._request = request

    try:
        identity = await client.create_issuer_identity(
            organization_id="org-1",
            issuer_did="did:web:issuer.example",
            key_purpose="vc_jwt_issuer",
            credential_format="SD_JWT_VC",
            algorithm="ES256",
        )
    finally:
        await client.close()

    assert identity["issuer_did"] == "did:web:issuer.example"
    request.assert_awaited_once_with(
        "POST",
        "/v1/signing-keys/issuer-identities",
        json={
            "organization_id": "org-1",
            "issuer_did": "did:web:issuer.example",
            "key_purpose": "vc_jwt_issuer",
            "credential_format": "SD_JWT_VC",
            "algorithm": "ES256",
        },
        headers={"X-Organization-ID": "org-1"},
    )

    with pytest.raises(TypeError, match="signing_service_id"):
        await client.create_issuer_identity(
            organization_id="org-1",
            issuer_did="did:web:issuer.example",
            signing_service_id="private-service",  # type: ignore[call-arg]
        )


@pytest.mark.asyncio
async def test_didcomm_key_agreement_publication_sends_only_public_x25519() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(
        return_value={
            "issuer_did": "did:web:issuer.example:orgs:test",
            "key_agreement_method_id": (
                "did:web:issuer.example:orgs:test#didcomm-authcrypt-x25519"
            ),
        }
    )
    client._request = request
    public_x = "A" * 43

    try:
        await client.publish_issuer_didcomm_key_agreement(
            organization_id="org-1",
            issuer_did="did:web:issuer.example:orgs:test",
            public_x=public_x,
        )
    finally:
        await client.close()

    request.assert_awaited_once_with(
        "PUT",
        "/v1/signing-keys/issuer-identities/didcomm-key-agreement",
        json={
            "organization_id": "org-1",
            "issuer_did": "did:web:issuer.example:orgs:test",
            "key_purpose": "vc_jwt_issuer",
            "credential_format": "SD_JWT_VC",
            "algorithm": "ES256",
            "public_jwk": {
                "kty": "OKP",
                "crv": "X25519",
                "x": public_x,
            },
        },
        headers={"X-Organization-ID": "org-1"},
    )
    assert "d" not in request.await_args.kwargs["json"]["public_jwk"]


@pytest.mark.asyncio
async def test_public_did_resolution_decodes_the_declared_non_default_port() -> None:
    issuer_did = "did:web:marty-oidf.test%3A18443:orgs:test"
    client = GatewayClient("https://marty-oidf.test:18443")
    get = AsyncMock(return_value=httpx.Response(200, json={"id": issuer_did}))
    client.client.get = get

    try:
        document = await client.get_public_did_document(issuer_did=issuer_did)
    finally:
        await client.close()

    assert document == {"id": issuer_did}
    get.assert_awaited_once_with(
        "https://marty-oidf.test:18443/orgs/test/did.json",
        headers={"Accept": "application/did+json, application/json"},
    )


@pytest.mark.asyncio
async def test_credential_template_with_did_never_exposes_custody_selectors() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "template-1"})
    client._request = request

    try:
        await client.create_credential_template(
            organization_id="org-1",
            name="DID-first template",
            credential_type="EmployeeBadge",
            compliance_profile_id="compliance-1",
            issuer_did="did:web:issuer.example",
        )
    finally:
        await client.close()

    payload = request.await_args.kwargs["json"]
    assert payload["issuer_did"] == "did:web:issuer.example"
    assert "issuer_profile_id" not in payload
    assert "issuer_key_id" not in payload
    assert "issuer_key_algorithm" not in payload
    assert "issuer_certificate_chain_pem" not in payload

    with pytest.raises(TypeError, match="issuer_profile_id"):
        await client.create_credential_template(
            organization_id="org-1",
            name="Legacy selector",
            credential_type="EmployeeBadge",
            issuer_did="did:web:issuer.example",
            issuer_profile_id="legacy-profile",  # type: ignore[call-arg]
        )


@pytest.mark.asyncio
async def test_credential_template_requires_a_public_issuer_did() -> None:
    client = GatewayClient("https://gateway.example")
    try:
        with pytest.raises(ValueError, match="issuer_did is required"):
            await client.create_credential_template(
                organization_id="org-1",
                name="Legacy template",
                credential_type="EmployeeBadge",
            )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_start_verification_flow_sends_selected_organization_header() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"instance_id": "flow-1"})
    client._request = request

    try:
        result = await client.start_verification_flow(
            presentation_policy_id="policy-1",
            trust_profile_id="trust-1",
            expiry_minutes=10,
            organization_id="org-1",
            issuer_did="did:web:verifier.example",
        )
    finally:
        await client.close()

    assert result == {"instance_id": "flow-1"}
    request.assert_awaited_once_with(
        "POST",
        "/v1/flows/verify",
        json={
            "presentation_policy_id": "policy-1",
            "trust_profile_id": "trust-1",
            "expiry_minutes": 10,
            "organization_id": "org-1",
            "issuer_did": "did:web:verifier.example",
        },
        headers={"X-Organization-ID": "org-1"},
    )


@pytest.mark.asyncio
async def test_presentation_policy_can_require_checked_non_revoked_status() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "policy-1"})
    client._request = request

    try:
        result = await client.create_presentation_policy(
            organization_id="org-1",
            name="Require active credential",
            credential_requirements=[
                {
                    "credential_template_id": "template-1",
                    "display_name": "Identity Credential",
                    "requested_claims": [],
                }
            ],
            freshness={"require_not_revoked": True},
        )
    finally:
        await client.close()

    assert result == {"id": "policy-1"}
    request.assert_awaited_once_with(
        "POST",
        "/v1/presentation-policies",
        json={
            "organization_id": "org-1",
            "name": "Require active credential",
            "credential_requirements": [
                {
                    "credential_template_id": "template-1",
                    "display_name": "Identity Credential",
                    "requested_claims": [],
                }
            ],
            "purpose": None,
            "freshness": {"require_not_revoked": True},
        },
    )


@pytest.mark.asyncio
async def test_didcomm_delivery_uses_current_tenant_scoped_contract() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"status": "delivered"})
    client._request = request

    try:
        await client.didcomm_deliver(
            organization_id="org-1",
            transaction_id="tx-1",
            holder_did="did:peer:2.EzExample",
        )
    finally:
        await client.close()

    request.assert_awaited_once_with(
        "POST",
        "/v1/issuance/didcomm/deliver",
        json={
            "organization_id": "org-1",
            "transaction_id": "tx-1",
            "holder_did": "did:peer:2.EzExample",
        },
        headers={"X-Organization-ID": "org-1"},
    )

    with pytest.raises(TypeError, match="universal_resolver_url"):
        await client.didcomm_deliver(
            organization_id="org-1",
            transaction_id="tx-1",
            holder_did="did:peer:2.EzExample",
            universal_resolver_url="https://attacker.example",  # type: ignore[call-arg]
        )


@pytest.mark.asyncio
async def test_start_verification_flow_can_select_the_production_haip_transport() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"instance_id": "flow-haip"})
    client._request = request

    try:
        await client.start_verification_flow(
            presentation_policy_id="policy-1",
            organization_id="org-1",
            issuer_did="did:web:verifier.example",
            oid4vp_profile="haip",
            request_uri_method="get",
        )
    finally:
        await client.close()

    request.assert_awaited_once_with(
        "POST",
        "/v1/flows/verify",
        json={
            "presentation_policy_id": "policy-1",
            "trust_profile_id": None,
            "expiry_minutes": 15,
            "organization_id": "org-1",
            "issuer_did": "did:web:verifier.example",
            "oid4vp_profile": "haip",
            "request_uri_method": "get",
        },
        headers={"X-Organization-ID": "org-1"},
    )


@pytest.mark.asyncio
async def test_get_verification_decision_uses_result_endpoint() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(
        return_value={
            "status": "completed",
            "result": {"decision": "deny"},
        }
    )
    client._request = request

    try:
        result = await client.get_verification_decision("flow-1")
    finally:
        await client.close()

    assert result["result"]["decision"] == "deny"
    request.assert_awaited_once_with(
        "GET",
        "/v1/flows/instances/flow-1/result",
    )


@pytest.mark.asyncio
async def test_create_standard_flow_uses_current_public_contract() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "flow-1"})
    client._request = request

    try:
        await client.create_flow_definition(
            organization_id="org-1",
            name="Verification flow",
            flow_type="verification",
            presentation_policy_id="policy-1",
        )
    finally:
        await client.close()

    request.assert_awaited_once_with(
        "POST",
        "/v1/flows/definitions",
        json={
            "organization_id": "org-1",
            "name": "Verification flow",
            "flow_type": "oid4vp_presentation",
            "approval_strategy": "AUTO",
            "hooks": {},
            "deployment_profile_ids": [],
            "presentation_policy_id": "policy-1",
        },
    )
    payload = request.await_args.kwargs["json"]
    assert "steps" not in payload
    assert "type" not in payload
    assert "trust_profile_id" not in payload


@pytest.mark.asyncio
async def test_activate_credential_template_uses_public_gateway() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "template-1", "status": "active"})
    client._request = request

    try:
        result = await client.activate_credential_template("template-1")
    finally:
        await client.close()

    assert result["status"] == "active"
    request.assert_awaited_once_with(
        "POST",
        "/v1/credential-templates/template-1/activate",
    )


@pytest.mark.asyncio
async def test_application_template_helper_uses_only_current_mip_contract() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "application-template-1"})
    client._request = request

    try:
        await client.create_application_template(
            organization_id="org-1",
            name="Current application",
            evidence_requirements=[
                {
                    "evidence_id": "identity_document",
                    "evidence_type": "DOCUMENT_SCAN",
                    "description": "Government-issued identity document",
                    "required": True,
                }
            ],
            form_fields=[
                {
                    "field_id": "email",
                    "field_type": "EMAIL",
                    "label": "Email",
                    "required": True,
                }
            ],
            claim_collection_rules=[
                {
                    "claim_name": "email",
                    "source": "FORM_FIELD",
                    "source_config": {"field_id": "email"},
                }
            ],
            approval_strategy="MANUAL",
        )

        with pytest.raises(ValueError, match="legacy string IDs"):
            await client.create_application_template(
                organization_id="org-1",
                name="Legacy application",
                evidence_requirements=["identity_document"],  # type: ignore[list-item]
            )
        with pytest.raises(ValueError, match="uppercase MIP value"):
            await client.create_application_template(
                organization_id="org-1",
                name="Legacy strategy",
                approval_strategy="manual",
            )
    finally:
        await client.close()

    request.assert_awaited_once()
    payload = request.await_args.kwargs["json"]
    assert payload["approval_strategy"] == "MANUAL"
    assert payload["evidence_requirements"][0]["evidence_type"] == "DOCUMENT_SCAN"
    assert payload["form_fields"][0]["field_type"] == "EMAIL"
    assert payload["claim_collection_rules"][0]["source"] == "FORM_FIELD"
    assert "notifications" not in payload


@pytest.mark.asyncio
async def test_activate_application_template_uses_public_lifecycle_route() -> None:
    client = GatewayClient("https://gateway.example")
    request = AsyncMock(return_value={"id": "application-template-1", "status": "ACTIVE"})
    client._request = request

    try:
        result = await client.activate_application_template("application-template-1")
    finally:
        await client.close()

    assert result["status"] == "ACTIVE"
    request.assert_awaited_once_with(
        "POST",
        "/v1/application-templates/application-template-1/activate",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("separate_registrar", [False, True])
async def test_registered_start_reuses_fixture_and_preserves_wallet_request(separate_registrar: bool) -> None:
    client = GatewayClient("https://gateway.example")
    definition_id = "12345678-1234-1234-1234-123456789abc"
    wallet = {
        "instance_id": "flow-1",
        "request_uri": "openid4vp://authorize?request_uri=https%3A%2F%2Fgateway.example%2Frequest",
        "qr_code_data": "openid4vp://authorize?request_uri=https%3A%2F%2Fgateway.example%2Frequest",
    }
    registrar = GatewayClient("https://gateway.example") if separate_registrar else client
    setup_responses = [{"id": definition_id}, {"id": definition_id, "version": 2}, {}]
    if separate_registrar:
        registrar._request = AsyncMock(side_effect=setup_responses)
        client._request = AsyncMock(side_effect=[wallet, wallet])
    else:
        client._request = AsyncMock(side_effect=[*setup_responses, wallet, wallet])
    fixture = dict(
        organization_id="org-1", presentation_policy_id="policy-1", issuer_did="did:web:gateway.example",
        trust_profile_id="trust-1", expiry_minutes=1, registrar=registrar,
    )
    try:
        first = await client.start_registered_verification_flow(**fixture)
        second = await client.start_registered_verification_flow(**fixture)
    finally:
        await client.close()
        if separate_registrar:
            await registrar.close()

    assert first == second
    assert first["request_uri"] == wallet["qr_code_data"]
    if separate_registrar:
        create, activate, register = registrar._request.await_args_list
        start, repeat = client._request.await_args_list
    else:
        create, activate, register, start, repeat = client._request.await_args_list
    assert create.args == ("POST", "/v1/flows/definitions")
    assert create.kwargs["json"]["trust_profile_id"] == "trust-1"
    assert activate.args == ("POST", f"/v1/flows/definitions/{definition_id}/activate")
    assert register.args[0] == "PUT"
    assert register.kwargs["json"] == {
        "organization_id": "org-1", "definition_id": definition_id, "definition_version": 2,
        "issuer_did": "did:web:gateway.example", "protocol": "standard_signed_get", "expiry_minutes": 1,
    }
    assert start.args == ("POST", register.args[1] + "/start")
    assert start.kwargs["json"] == {"organization_id": "org-1"}
    assert start.args == repeat.args
    assert start.kwargs["json"] == repeat.kwargs["json"]
    assert start.kwargs["headers"]["X-Organization-ID"] == "org-1"
    assert start.kwargs["headers"]["Idempotency-Key"] != repeat.kwargs["headers"]["Idempotency-Key"]


@pytest.mark.asyncio
async def test_published_control_uses_the_existing_gateway_start(monkeypatch) -> None:
    from scripts.official_verification_api import PUBLISHED_CONTROL_ENV

    monkeypatch.setenv(PUBLISHED_CONTROL_ENV, "1")
    client = GatewayClient("https://gateway.example")
    start = AsyncMock(return_value={"id": "verification-control"})
    client.start_verification_flow = start
    try:
        result = await client.start_registered_verification_flow(
            organization_id="org-1",
            presentation_policy_id="policy-1",
            issuer_did="did:web:gateway.example",
            expiry_minutes=1,
        )
    finally:
        await client.close()
    assert result == {"id": "verification-control"}
    start.assert_awaited_once_with(
        organization_id="org-1",
        presentation_policy_id="policy-1",
        issuer_did="did:web:gateway.example",
        trust_profile_id=None,
        expiry_minutes=1,
        oid4vp_profile="standard",
        request_uri_method="get",
    )
