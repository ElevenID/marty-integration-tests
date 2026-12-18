"""
EUDI Wallet Kit OID4VP (Verifiable Presentations) Tests

Proves that Marty's OID4VP verification flow is compatible with the EUDI
Wallet Kit libraries.  Uses the same eudi-lib-jvm-openid4vp-kt library
that powers the EUDI Reference Wallet mobile application.

The test flow:
1. Issue an SD-JWT VC credential via Marty (OID4VCI) → received by EUDI wallet harness
2. Create and activate a presentation policy
3. Start a verification flow → Marty generates an OID4VP authorization request
4. Parse the authorization request JWT to extract nonce, state, response_uri
5. Build a VP token (SD-JWT + KB-JWT) via the EUDI wallet harness
6. Direct-post the VP token to Marty's submit endpoint
7. Verify the result — Marty accepts and evaluates the presentation

Run with:
    RUN_EUDI_TESTS=true pytest tests/integration/gateway/test_eudi_wallet_kit_vp.py -v

Environment variables
---------------------
GATEWAY_URL              Gateway base URL                (default: http://localhost:8000)
EUDI_WALLET_KIT_URL      Wallet kit harness URL          (default: http://localhost:9090)
RUN_EUDI_TESTS           Gate for EUDI tests             (default: false)
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from .helpers.eudi_attestation import required_eudi_key_attestation_policy
from .helpers.eudi_stage import eudi_stage, require_presentation_accepted
from .helpers.eudi_expiry import wait_for_public_expiry
from .helpers.eudi_wallet_kit_client import (
    EUDIWalletHarnessError,
    EUDIWalletKitClient,
)
from .helpers.gateway_client import GatewayClient, GatewayClientError
from .helpers.mdoc_evidence import validate_issuer_signed_mdoc
from .helpers.mdoc_test_certificate import (
    create_disposable_mdoc_certificate_chain,
    document_signer_certificate_policy,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:8000")
EUDI_WALLET_KIT_URL = os.getenv("EUDI_WALLET_KIT_URL", "http://localhost:9090")
DEFAULT_ORG_ID = "22222222-2222-2222-2222-222222222222"
ORG_ID = os.getenv("TEST_ORG_ID", DEFAULT_ORG_ID)

MDL_CLAIMS = {
    "given_name": "Erika",
    "family_name": "Mustermann",
    "birth_date": "1986-03-15",
    "age_over_18": True,
    "age_over_21": True,
}

# ---------------------------------------------------------------------------
# Skip unless EUDI tests are explicitly enabled
# ---------------------------------------------------------------------------

run_eudi = os.getenv("RUN_EUDI_TESTS", "false").lower() == "true"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not run_eudi, reason="RUN_EUDI_TESTS not set"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _decode_jwt_payload(jwt_str: str) -> dict[str, Any]:
    """Decode a JWT's payload (no verification) for test inspection."""
    parts = jwt_str.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"Expected 3-part JWT, got {len(parts)} parts")
    payload_b64 = parts[1]
    # Add padding
    padding = 4 - len(payload_b64) % 4
    if padding != 4:
        payload_b64 += "=" * padding
    return json.loads(base64.urlsafe_b64decode(payload_b64))


def _sd_jwt_credential_status(credential: str) -> list[dict[str, Any]]:
    """Return status-list entries carried by the signed SD-JWT payload."""
    issuer_jwt = credential.split("~", 1)[0]
    payload = _decode_jwt_payload(issuer_jwt)
    status = payload.get("credentialStatus")
    if status is None and isinstance(payload.get("vc"), dict):
        status = payload["vc"].get("credentialStatus")
    entries = status if isinstance(status, list) else [status]
    if not entries or not all(isinstance(entry, dict) for entry in entries):
        raise AssertionError("Issued SD-JWT does not carry credentialStatus")
    return entries


def _extract_request_uri(openid4vp_uri: str) -> str:
    """Extract the inner HTTP request_uri from an openid4vp:// URI."""
    parsed = urlparse(openid4vp_uri)
    qs = parse_qs(parsed.query)
    request_uris = qs.get("request_uri", [])
    if not request_uris:
        raise ValueError(f"No request_uri in: {openid4vp_uri}")
    return request_uris[0]


def _presentation_submission_for_request(
    auth_req: dict[str, Any],
    credential_format: str,
) -> str | None:
    """Build Presentation Exchange metadata only when the request actually uses PE."""
    pd = auth_req.get("presentation_definition")
    if not pd:
        return None

    descriptor_id = pd.get("input_descriptors", [{}])[0].get("id", "0")
    return json.dumps(
        {
            "id": str(uuid.uuid4()),
            "definition_id": pd.get("id", str(uuid.uuid4())),
            "descriptor_map": [
                {
                    "id": descriptor_id,
                    "format": credential_format,
                    "path": "$",
                },
            ],
        }
    )


def _tamper_key_binding_signature(vp_token: str) -> str:
    """Corrupt the official wallet's KB-JWT without changing its claims."""
    parts = vp_token.split("~")
    for index in range(len(parts) - 1, 0, -1):
        candidate = parts[index]
        segments = candidate.split(".")
        if len(segments) != 3 or not segments[2]:
            continue
        replacement = "A" if segments[2][0] != "A" else "B"
        segments[2] = replacement + segments[2][1:]
        parts[index] = ".".join(segments)
        return "~".join(parts)
    raise ValueError("SD-JWT presentation has no key-binding JWT to tamper")


def _verifier_response_body(result: dict[str, Any]) -> dict[str, Any]:
    body = result.get("responseBody")
    if not isinstance(body, str) or not body:
        raise AssertionError("Verifier response did not contain a JSON body")
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        raise AssertionError("Verifier response body is not a JSON object")
    return parsed


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
async def wallet_kit() -> EUDIWalletKitClient:
    client = EUDIWalletKitClient(base_url=EUDI_WALLET_KIT_URL)
    yield client
    await client.close()


@pytest.fixture
def vp_test_org() -> dict[str, str]:
    """Use the lane organization that owns the managed signing services.

    The tests still create purpose-specific issuer profiles and assert their
    DIDs.  Only profile administration sees the KMS service binding; every
    request-object and credential signing operation goes through the profile.
    """
    return {"id": ORG_ID}


async def _issuer_identity(
    client: GatewayClient,
    organization_id: str,
    *,
    credential_format: str,
    key_purpose: str,
    algorithm: str,
    key_attestation_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create one DID-first identity while Marty selects managed custody."""
    domain = os.getenv("PUBLIC_DOMAIN", "marty-oidf2.local")
    domain = domain.removeprefix("https://").removeprefix("http://").strip("/")
    return await client.create_issuer_identity(
        organization_id=organization_id,
        issuer_did=f"did:web:{domain.replace('/', ':')}:orgs:{organization_id}",
        key_purpose=key_purpose,
        credential_format=credential_format,
        algorithm=algorithm,
        key_attestation_policy=key_attestation_policy,
    )


@pytest.fixture
async def vp_request_object_issuer_profile(
    vp_test_org,
):
    """Select the pre-provisioned DID profile that signs request objects."""
    issuer_did = os.environ.get("EUDI_TEST_REQUEST_ISSUER_DID", "").strip()
    if not issuer_did:
        raise RuntimeError("EUDI request-object issuer DID is required")
    assert issuer_did.endswith(f":orgs:{vp_test_org['id']}")
    return {"issuer_did": issuer_did}


@pytest.fixture
async def vp_sd_jwt_resources(authenticated_gateway_client: GatewayClient, vp_test_org):
    """Provision the current API resources for an SD-JWT test template."""
    compliance = await authenticated_gateway_client.create_compliance_profile(
        organization_id=vp_test_org["id"],
        name="EUDI VP SD-JWT",
        activate=True,
        compliance_code="EUDI_PID",
        credential_format="sd_jwt_vc",
        frameworks=["eudi"],
    )
    issuer_did = os.environ.get("EUDI_TEST_ISSUER_DID", "").strip()
    if not issuer_did:
        raise RuntimeError("EUDI credential issuer DID is required")
    assert issuer_did.endswith(f":orgs:{vp_test_org['id']}")
    revocation = await authenticated_gateway_client.create_revocation_profile(
        organization_id=vp_test_org["id"],
        name="EUDI VP status list",
        revocation_mechanism=["STATUS_LIST_2021"],
    )
    return {
        "compliance_profile_id": compliance["id"],
        "issuer_did": issuer_did,
        "revocation_profile_id": (await authenticated_gateway_client.activate_revocation_profile(revocation["id"]))[
            "id"
        ],
    }


@pytest.fixture
async def vp_sd_jwt_trust_profile(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    vp_sd_jwt_resources,
):
    """Create explicit numeric trust evidence for the credential-signing DID."""
    issuer_did = vp_sd_jwt_resources["issuer_did"]
    entities = await authenticated_gateway_client.list_issuer_entities(vp_test_org["id"])
    issuer_entity = next(
        (entity for entity in entities if entity.get("issuer_id") == issuer_did),
        None,
    )
    if issuer_entity is None:
        issuer_entity = await authenticated_gateway_client.create_issuer_entity(
            organization_id=vp_test_org["id"],
            issuer_id=issuer_did,
            display_name="EUDI SD-JWT lifecycle issuer",
            description="Disposable public-protocol issuer trust evidence",
            accreditation_body="Marty integration test authority",
            accreditations=["EUDI"],
        )

    trust_profile = await authenticated_gateway_client.create_trust_profile(
        organization_id=vp_test_org["id"],
        name=f"EUDI VP SD-JWT trust ({uuid.uuid4().hex[:6]})",
        supported_formats=["SD_JWT_VC"],
        revocation_profile_id=vp_sd_jwt_resources["revocation_profile_id"],
        revocation_policy={"check_mode": "HARD_FAIL"},
    )
    await authenticated_gateway_client.add_trust_profile_issuer(
        trust_profile["id"],
        issuer_entity["id"],
        trust_level=100,
    )
    return await authenticated_gateway_client.activate_trust_profile(trust_profile["id"])


@pytest.fixture
async def vp_mdoc_resources(authenticated_gateway_client: GatewayClient, vp_test_org):
    """Provision the mDoc-specific profile and document signer used in production."""
    with eudi_stage("mdoc-compliance-profile"):
        compliance = await authenticated_gateway_client.create_compliance_profile(
            organization_id=vp_test_org["id"],
            name="EUDI VP mDoc",
            activate=True,
            compliance_code="AAMVA_MDL",
            credential_format="mso_mdoc",
            frameworks=["aamva", "iso_18013_5"],
        )
    with eudi_stage("mdoc-issuer-profile"):
        issuer = await _issuer_identity(
            authenticated_gateway_client,
            vp_test_org["id"],
            credential_format="MDOC",
            key_purpose="mdoc_dsc",
            algorithm="ES256",
            key_attestation_policy=required_eudi_key_attestation_policy(),
        )
    with eudi_stage("mdoc-issuer-certificate"):
        identity = await authenticated_gateway_client.resolve_issuer_identity_public_key(
            organization_id=vp_test_org["id"],
            issuer_did=issuer["issuer_did"],
            key_purpose="mdoc_dsc",
            credential_format="MDOC",
            algorithm="ES256",
        )
        public_jwk = identity.get("public_jwk")
        if not isinstance(public_jwk, dict):
            raise RuntimeError("issuer identity public key resolution is incomplete")
        certificate = create_disposable_mdoc_certificate_chain(
            public_jwk,
            organization_id=vp_test_org["id"],
        )
        stored = await authenticated_gateway_client.store_issuer_identity_certificate(
            organization_id=vp_test_org["id"],
            issuer_did=issuer["issuer_did"],
            key_purpose="mdoc_dsc",
            credential_format="MDOC",
            algorithm="ES256",
            cert_pem=certificate.leaf_pem,
            cert_chain_pem=certificate.chain_pem,
        )
        assert stored.get("issuer_did") == issuer["issuer_did"]
    with eudi_stage("mdoc-trust-profile-create"):
        certificate_policy = document_signer_certificate_policy(await authenticated_gateway_client.openapi_document())
        trust_profile = await authenticated_gateway_client.create_trust_profile(
            organization_id=vp_test_org["id"],
            name=f"EUDI VP mDoc trust ({uuid.uuid4().hex[:6]})",
            trust_sources=[
                {
                    "source_type": "ROOT_CA",
                    "certificate_pem": certificate.trust_anchor_pem,
                    "description": ("Ephemeral trust anchor for the production-path EUDI interoperability lane"),
                }
            ],
            certificate_policy=certificate_policy,
            revocation_policy={"check_mode": "SKIP"},
        )
        if certificate_policy is not None and trust_profile.get("certificate_policy") != certificate_policy:
            raise ValueError("EUDI mdoc trust profile did not save its certificate policy")
    with eudi_stage("mdoc-trust-profile-activate"):
        trust_profile = await authenticated_gateway_client.activate_trust_profile(trust_profile["id"])
    with eudi_stage("mdoc-revocation-profile-create"):
        revocation = await authenticated_gateway_client.create_revocation_profile(
            organization_id=vp_test_org["id"],
            name="EUDI VP mDoc status list",
            revocation_mechanism=["STATUS_LIST_2021"],
        )
    with eudi_stage("mdoc-revocation-profile-activate"):
        revocation = await authenticated_gateway_client.activate_revocation_profile(revocation["id"])
    logger.info(
        "[mDoc] Attached disposable DSC %s with test trust anchor %s to issuer DID %s; verifier trust profile %s",
        certificate.leaf_sha256,
        certificate.trust_anchor_sha256,
        issuer["issuer_did"],
        trust_profile["id"],
    )
    return {
        "compliance_profile_id": compliance["id"],
        "issuer_did": issuer["issuer_did"],
        "trust_profile_id": trust_profile["id"],
        "revocation_profile_id": revocation["id"],
    }


@pytest.fixture
async def sd_jwt_dl_template(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    vp_sd_jwt_resources,
):
    """SD-JWT driver's license template for VP testing."""
    return await authenticated_gateway_client.create_credential_template(
        activate=True,
        organization_id=vp_test_org["id"],
        name="VP Test DL (SD-JWT)",
        credential_type="DriversLicense",
        vct="https://credentials.marty.dev/DriversLicense",
        supported_formats=["sd_jwt_vc"],
        claims=[
            {"name": "given_name", "type": "string", "display_name": "Given Name"},
            {"name": "family_name", "type": "string", "display_name": "Family Name"},
            {"name": "birth_date", "type": "string", "display_name": "Birth Date"},
            {"name": "age_over_18", "type": "boolean", "display_name": "Age Over 18"},
            {"name": "age_over_21", "type": "boolean", "display_name": "Age Over 21"},
        ],
        **vp_sd_jwt_resources,
    )


@pytest.fixture
async def mdl_mdoc_template(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    vp_mdoc_resources,
):
    """mDL mDoc template for mDoc/mDL VP testing."""
    with eudi_stage("mdoc-credential-template"):
        return await authenticated_gateway_client.create_credential_template(
            activate=True,
            organization_id=vp_test_org["id"],
            name="VP Test mDL (mDoc)",
            credential_type="org.iso.18013.5.1.mDL",
            vct="org.iso.18013.5.1.mDL",
            doctype="org.iso.18013.5.1.mDL",
            supported_formats=["mdoc"],
            claims=[
                {
                    "name": "given_name",
                    "display_name": "Given Name",
                    "required": True,
                    "mdoc_namespace": "org.iso.18013.5.1",
                    "mdoc_element_identifier": "given_name",
                },
                {
                    "name": "family_name",
                    "display_name": "Family Name",
                    "required": True,
                    "mdoc_namespace": "org.iso.18013.5.1",
                    "mdoc_element_identifier": "family_name",
                },
                {
                    "name": "birth_date",
                    "display_name": "Birth Date",
                    "required": True,
                    "mdoc_namespace": "org.iso.18013.5.1",
                    "mdoc_element_identifier": "birth_date",
                },
            ],
            **vp_mdoc_resources,
        )


@pytest.fixture
async def issued_sd_jwt_credential(
    authenticated_gateway_client: GatewayClient,
    wallet_kit: EUDIWalletKitClient,
    vp_test_org,
    sd_jwt_dl_template,
) -> dict[str, Any]:
    """Issue an SD-JWT VC via Marty and receive it through the EUDI wallet harness.

    Returns a dict with keys: credential, format, issuance_result.
    """
    # Issue credential through Marty
    result = await authenticated_gateway_client.issue_credential(
        organization_id=vp_test_org["id"],
        credential_template_id=sd_jwt_dl_template["id"],
        claims={**MDL_CLAIMS, "test_id": uuid.uuid4().hex[:8]},
    )
    offer_uri = result["credential_offer_uri"]

    # Receive credential through the EUDI wallet kit
    issuance = await wallet_kit.run_preauth_issuance(offer_uri)
    assert issuance["success"], f"Issuance failed: {issuance.get('error')}"
    assert issuance["credentialCount"] >= 1

    cred = issuance["credentials"][0]
    logger.info(
        "[VP] Issued SD-JWT credential: format=%s, length=%d",
        cred.get("format", "unknown"),
        len(cred["credential"]),
    )

    return {
        "credential": cred["credential"],
        "format": cred.get("format", "dc+sd-jwt"),
        "issuance_result": issuance,
    }


@pytest.fixture
async def issued_mdoc_credential(
    authenticated_gateway_client: GatewayClient,
    wallet_kit: EUDIWalletKitClient,
    vp_test_org,
    mdl_mdoc_template,
) -> dict[str, Any]:
    """Issue an mDoc mDL via Marty and receive it through the EUDI wallet harness."""
    mdoc_claims = {
        "given_name": "Erika",
        "family_name": "Mustermann",
        "birth_date": "1986-03-15",
        "issue_date": "2024-01-01",
        "expiry_date": "2029-01-01",
        "issuing_country": "US",
        "issuing_authority": "State DMV",
        "document_number": "DL-2024-001",
        "driving_privileges": [{"vehicle_category_code": "B", "issue_date": "2020-01-01"}],
        "un_distinguishing_sign": "USA",
        "age_over_18": True,
        "age_over_21": True,
    }

    with eudi_stage("mdoc-credential-offer"):
        result = await authenticated_gateway_client.issue_credential(
            organization_id=vp_test_org["id"],
            credential_template_id=mdl_mdoc_template["id"],
            claims=mdoc_claims,
        )
    offer_uri = result["credential_offer_uri"]

    with eudi_stage("mdoc-wallet-receipt"):
        issuance = await wallet_kit.run_preauth_issuance(offer_uri)
        assert issuance["success"], f"mDoc issuance failed: {issuance.get('error')}"
        assert issuance["credentialCount"] >= 1

    cred = issuance["credentials"][0]
    logger.info(
        "[VP] Issued mDoc credential: format=%s, length=%d",
        cred.get("format", "unknown"),
        len(cred["credential"]),
    )

    return {
        "credential": cred["credential"],
        "format": cred.get("format", "mso_mdoc"),
        "claims": mdoc_claims,
        "issuance_result": issuance,
    }


@pytest.fixture
async def vp_age_policy(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    sd_jwt_dl_template,
    vp_sd_jwt_trust_profile,
    vp_request_object_issuer_profile,
):
    """Create and activate an age verification policy for VP tests."""
    policy = await authenticated_gateway_client.create_presentation_policy(
        organization_id=vp_test_org["id"],
        name=f"VP Age 21+ ({uuid.uuid4().hex[:6]})",
        purpose="Verify holder is at least 21 years old",
        trust_profile_id=vp_sd_jwt_trust_profile["id"],
        credential_requirements=[
            {
                "credential_template_id": sd_jwt_dl_template["id"],
                "display_name": "Driver's License",
                "requested_claims": [
                    {
                        "claim_name": "age_over_21",
                        "display_name": "Age Over 21",
                        "required": True,
                        "accept_derived": False,
                    },
                ],
            },
        ],
    )
    policy = await authenticated_gateway_client.activate_presentation_policy(policy["id"])
    policy["_request_object_issuer_did"] = vp_request_object_issuer_profile["issuer_did"]
    return policy


@pytest.fixture
async def vp_identity_policy(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    sd_jwt_dl_template,
    vp_sd_jwt_trust_profile,
    vp_request_object_issuer_profile,
):
    """Create and activate an identity verification policy for VP tests."""
    policy = await authenticated_gateway_client.create_presentation_policy(
        organization_id=vp_test_org["id"],
        name=f"VP Identity ({uuid.uuid4().hex[:6]})",
        purpose="Verify holder identity",
        trust_profile_id=vp_sd_jwt_trust_profile["id"],
        credential_requirements=[
            {
                "credential_template_id": sd_jwt_dl_template["id"],
                "display_name": "Driver's License",
                "requested_claims": [
                    {
                        "claim_name": "given_name",
                        "display_name": "Given Name",
                        "required": True,
                        "accept_derived": False,
                    },
                    {
                        "claim_name": "family_name",
                        "display_name": "Family Name",
                        "required": True,
                        "accept_derived": False,
                    },
                    {
                        "claim_name": "birth_date",
                        "display_name": "Birth Date",
                        "required": True,
                        "accept_derived": False,
                    },
                ],
            },
        ],
    )
    policy = await authenticated_gateway_client.activate_presentation_policy(policy["id"])
    policy["_request_object_issuer_did"] = vp_request_object_issuer_profile["issuer_did"]
    return policy


@pytest.fixture
async def vp_mdoc_policy(
    authenticated_gateway_client: GatewayClient,
    vp_test_org,
    vp_mdoc_resources,
    mdl_mdoc_template,
    vp_request_object_issuer_profile,
):
    """Create and activate an mDoc mDL verification policy."""
    policy = await authenticated_gateway_client.create_presentation_policy(
        organization_id=vp_test_org["id"],
        name=f"VP mDL mDoc ({uuid.uuid4().hex[:6]})",
        purpose="Verify mDL via mDoc",
        trust_profile_id=vp_mdoc_resources["trust_profile_id"],
        holder_binding={
            "required": True,
            "binding_methods": ["DEVICE_KEY"],
            "proof_profiles": ["OID4VP_VERIFIABLE_PRESENTATION"],
            "proof_freshness": {
                "challenge_required": True,
                "audience_binding_required": True,
                "replay_detection_required": True,
            },
        },
        credential_requirements=[
            {
                "credential_template_id": mdl_mdoc_template["id"],
                "display_name": "Mobile Driver's License",
                "requested_claims": [
                    {
                        "claim_name": "given_name",
                        "display_name": "Given Name",
                        "required": True,
                        "accept_derived": False,
                    },
                    {
                        "claim_name": "family_name",
                        "display_name": "Family Name",
                        "required": True,
                        "accept_derived": False,
                    },
                    {
                        "claim_name": "birth_date",
                        "display_name": "Birth Date",
                        "required": True,
                        "accept_derived": False,
                    },
                ],
            },
        ],
    )
    policy = await authenticated_gateway_client.activate_presentation_policy(policy["id"])
    policy["_request_object_issuer_did"] = vp_request_object_issuer_profile["issuer_did"]
    policy["_trust_profile_id"] = vp_mdoc_resources["trust_profile_id"]
    return policy


# ═══════════════════════════════════════════════════════════════════════════
# Authorization Request Structure
# ═══════════════════════════════════════════════════════════════════════════


class TestOID4VPAuthorizationRequest:
    """Verify Marty's OID4VP authorization request is well-formed.

    The EUDI Wallet Kit validates the authorization request JWT structure.
    These tests ensure the request_uri, JWT payload, and presentation
    definition conform to OID4VP 1.0 Final.
    """

    @pytest.mark.asyncio
    async def test_verification_flow_returns_request_uri(
        self,
        authenticated_gateway_client: GatewayClient,
        vp_age_policy,
    ):
        """Starting a verification flow produces an openid4vp:// request URI."""
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )

        assert "instance_id" in flow, f"Missing instance_id: {flow}"
        assert "request_uri" in flow, f"Missing request_uri: {flow}"

        request_uri = flow["request_uri"]
        assert request_uri.startswith("openid4vp://"), f"Expected openid4vp:// scheme, got: {request_uri}"
        logger.info("[VP] Flow started: instance=%s", flow["instance_id"])

    @pytest.mark.asyncio
    async def test_authorization_request_jwt_structure(
        self,
        authenticated_gateway_client: GatewayClient,
        vp_age_policy,
    ):
        """Authorization request JWT has required OID4VP fields."""
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        instance_id = flow["instance_id"]

        # Fetch the authorization request (decoded JWT payload)
        auth_req = await authenticated_gateway_client.get_verification_request(instance_id)

        # OID4VP 1.0 Final §5: required fields
        assert auth_req.get("response_type") == "vp_token"
        assert auth_req.get("response_mode") == "direct_post"
        assert auth_req.get("client_id"), "Missing client_id"
        assert auth_req.get("nonce"), "Missing nonce"
        assert auth_req.get("response_uri"), "Missing response_uri"

        # OID4VP 1.0 Final uses a client identifier prefix. The old separate
        # client_id_scheme parameter is intentionally absent.
        assert "client_id_scheme" not in auth_req
        assert auth_req["client_id"].startswith("x509_hash:"), (
            f"EUDI runs must use the HAIP x509_hash client identifier: {auth_req['client_id']}"
        )

        logger.info(
            "[VP] Auth request: client_id=%s, nonce=%s, response_mode=%s",
            auth_req["client_id"],
            auth_req["nonce"],
            auth_req["response_mode"],
        )

    @pytest.mark.asyncio
    async def test_authorization_request_has_credential_query(
        self,
        authenticated_gateway_client: GatewayClient,
        vp_age_policy,
    ):
        """Authorization request includes a DCQL query by default."""
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        auth_req = await authenticated_gateway_client.get_verification_request(flow["instance_id"])

        pd = auth_req.get("presentation_definition")
        dcql = auth_req.get("dcql_query")
        assert dcql, "Missing dcql_query"
        assert pd is None, "Default request should omit presentation_definition"
        assert "credentials" in dcql, "dcql_query missing credentials"
        assert len(dcql["credentials"]) >= 1, "dcql_query credentials empty"
        logger.info(
            "[VP] DCQL query: credentials=%d",
            len(dcql["credentials"]),
        )


# ═══════════════════════════════════════════════════════════════════════════
# SD-JWT VP Token Presentation
# ═══════════════════════════════════════════════════════════════════════════


class TestOID4VPSdJwtPresentation:
    """Full OID4VP flow: issue SD-JWT → present to verifier.

    These tests prove the complete verifiable presentation cycle:
    SD-JWT VC issuance via EUDI wallet kit → VP token construction
    with KB-JWT → form-encoded direct_post to Marty → verification.
    """

    @pytest.mark.asyncio
    async def test_official_library_resolves_and_dispatches_sd_jwt(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential,
        vp_age_policy,
        record_property,
    ):
        """The pinned EUDI OID4VP library resolves and dispatches the real request."""
        record_property("evidence_id", "eudi.oid4vp.haip.resolve-dispatch.v1")
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
            oid4vp_profile="haip",
            request_uri_method="get",
        )
        request_uri = flow.get("request_uri", "")
        assert request_uri.startswith("openid4vp://"), request_uri
        outer = parse_qs(urlparse(request_uri).query, keep_blank_values=True)
        assert len(outer.get("client_id", [])) == 1, outer
        assert outer["client_id"][0].startswith("x509_hash:"), outer
        assert len(outer.get("request_uri", [])) == 1, outer
        # OID4VP's default GET retrieval is represented by omission; only POST
        # places request_uri_method in the outer authorization request.
        assert "request_uri_method" not in outer, outer

        signed_request = await authenticated_gateway_client.get_verification_request(flow["instance_id"])
        assert signed_request["client_id"] == outer["client_id"][0]
        assert signed_request["response_mode"] == "direct_post.jwt"
        assert signed_request["response_type"] == "vp_token"

        result = await wallet_kit.submit_presentation(
            authorization_request_uri=request_uri,
            credential=issued_sd_jwt_credential["credential"],
        )
        assert result["success"], result.get("error")
        assert result["responseMode"] == "direct_post.jwt"
        assert result["verifierAccepted"] is True

    @pytest.mark.asyncio
    async def test_unbound_credential_is_rejected_before_presentation(
        self,
        wallet_kit: EUDIWalletKitClient,
        record_property,
    ):
        """A credential without its issuance proof key cannot get a fake KB-JWT."""
        record_property(
            "evidence_id",
            "eudi.sd-jwt.missing-holder-binding-key.v1",
        )
        with pytest.raises(EUDIWalletHarnessError, match="HTTP 422") as failure:
            await wallet_kit.build_vp_token(
                credential="unbound.header.signature~",
                audience="did:web:verifier.example",
                nonce="negative-holder-binding-test",
            )
        assert "wallet-harness-missing-holder-binding-key" in str(failure.value)

    @pytest.mark.asyncio
    async def test_replayed_response_is_rejected_by_production_callback(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential: dict[str, Any],
        vp_age_policy: dict[str, Any],
        record_property: Callable[[str, object], None],
    ) -> None:
        """A byte-identical accepted response cannot complete the flow twice."""
        record_property("evidence_id", "eudi.oid4vp.replayed-response.v1")
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        auth_req = await authenticated_gateway_client.get_verification_request(flow["instance_id"])
        vp_token = await wallet_kit.build_vp_token(
            credential=issued_sd_jwt_credential["credential"],
            audience=auth_req["client_id"],
            nonce=auth_req["nonce"],
        )
        submission = _presentation_submission_for_request(auth_req, "dc+sd-jwt")
        first = await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=vp_token,
            presentation_submission=submission,
            state=auth_req.get("state", flow["instance_id"]),
        )
        assert first["success"] is True, first.get("responseStatus")
        # The wallet-facing callback deliberately exposes no relying-party
        # decision details. Confirm acceptance through the authenticated
        # result API instead of teaching the test to depend on an internal
        # response shape.
        callback = _verifier_response_body(first)
        assert "decision" not in callback
        assert "verified_claims" not in callback
        accepted = await authenticated_gateway_client.get_verification_decision(flow["instance_id"])
        assert accepted["status"] == "COMPLETED"
        assert accepted["result"] == "passed"
        assert accepted["decision"] == "allow"

        replay = await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=vp_token,
            presentation_submission=submission,
            state=auth_req.get("state", flow["instance_id"]),
        )
        assert replay["success"] is False
        assert replay["verifierAccepted"] is False
        assert 400 <= replay["responseStatus"] < 500
        replay_callback = _verifier_response_body(replay)
        assert "decision" not in replay_callback
        assert "verified_claims" not in replay_callback

    @pytest.mark.asyncio
    async def test_tampered_holder_signature_is_denied_by_production_verifier(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential: dict[str, Any],
        vp_age_policy: dict[str, Any],
        record_property: Callable[[str, object], None],
    ) -> None:
        """Mutation after official-library signing must produce a deny decision."""
        record_property("evidence_id", "eudi.oid4vp.invalid-signature.v1")
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        auth_req = await authenticated_gateway_client.get_verification_request(flow["instance_id"])
        valid_token = await wallet_kit.build_vp_token(
            credential=issued_sd_jwt_credential["credential"],
            audience=auth_req["client_id"],
            nonce=auth_req["nonce"],
        )
        tampered_token = _tamper_key_binding_signature(valid_token)
        assert tampered_token != valid_token, "eudi-invariant-tamper-mutated-token"

        result = await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=tampered_token,
            presentation_submission=_presentation_submission_for_request(
                auth_req,
                "dc+sd-jwt",
            ),
            state=auth_req.get("state", flow["instance_id"]),
        )
        # The wallet-facing callback exposes only a protocol-safe error. The
        # detailed cryptographic decision is available exclusively through
        # the authenticated relying-party result API.
        # The compatibility facade reports transport success from the callback
        # HTTP status; it cannot observe the authenticated relying-party
        # decision. A protocol-safe callback may therefore be either 2xx with
        # a stored deny or 4xx with a retryable flow.
        callback_status = result.get("responseStatus")
        assert isinstance(callback_status, int) and 200 <= callback_status < 500, (
            "eudi-invariant-tamper-callback-status"
        )
        response_body = result.get("responseBody")
        if isinstance(response_body, str) and response_body:
            # Error callbacks are allowed to be empty or non-JSON, but they
            # must never disclose the verifier's internal decision/claims.
            assert '"decision"' not in response_body, "eudi-invariant-tamper-public-decision-leak"
            assert '"verified_claims"' not in response_body, "eudi-invariant-tamper-public-claims-leak"

        try:
            decision = await authenticated_gateway_client.get_verification_decision(flow["instance_id"])
        except GatewayClientError as exc:
            # Rejecting an invalid wallet response before finalization leaves
            # the flow retryable and therefore has no final result resource.
            # Only that explicit not-finalized response is acceptable here.
            if exc.status_code not in {404, 409}:
                raise AssertionError("eudi-invariant-tamper-result-lookup") from exc
            assert 400 <= callback_status < 500, "eudi-invariant-tamper-pending-callback-status"
            flow_state = await authenticated_gateway_client.get_verification_result(flow["instance_id"])
            assert flow_state["status"] in {
                "pending",
                "waiting",
                "created",
                "active",
                "AWAITING_WALLET",
            }, "eudi-invariant-tamper-retryable-state"
        else:
            # Implementations that finalize a cryptographic rejection must
            # expose a deny—not an allow—through the authenticated RP API.
            assert decision["status"] == "COMPLETED", "eudi-invariant-tamper-final-status"
            final_decision = str(decision.get("decision", "")).strip().lower()
            decision_category = (
                final_decision.replace("_", "-")
                if final_decision in {"allow", "deny", "manual_review", "reject", "rejected"}
                else "unknown"
            )
            assert final_decision == "deny", f"eudi-invariant-tamper-final-decision-{decision_category}"
            assert decision["verified_claims"] == {}, "eudi-invariant-tamper-final-claims"

    @pytest.mark.asyncio
    async def test_expired_request_is_rejected_during_official_resolution(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential: dict[str, Any],
        vp_age_policy: dict[str, Any],
        record_property: Callable[[str, object], None],
    ) -> None:
        """The official EUDI resolver cannot use an already-expired request."""
        record_property("evidence_id", "eudi.oid4vp.expired-request.v1")
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
            expiry_minutes=1,
        )

        # Exercise the real production clock and persisted expiry boundary.
        # The public API deliberately rejects zero- or negative-duration
        # requests, so manufacturing an already-expired request would bypass
        # the contract this interoperability lane is meant to validate.
        observed = await wait_for_public_expiry(authenticated_gateway_client, flow["expires_at"])
        record_property("request_expires_at", flow["expires_at"])
        record_property("expiry_observed_http_date", observed.isoformat())

        result = await wallet_kit.submit_presentation(
            authorization_request_uri=flow["request_uri"],
            credential=issued_sd_jwt_credential["credential"],
        )
        # The harness endpoint itself remains healthy (HTTP 200) and returns a
        # public-safe official-library outcome. The EUDI resolver failed before
        # it could build or dispatch a presentation.
        assert result["success"] is False
        assert result["verifierAccepted"] is False
        assert result["responseStatus"] is None
        assert str(result.get("error") or "").startswith("presentation-resolve-")

    @pytest.mark.asyncio
    async def test_sd_jwt_vp_direct_post(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential,
        vp_age_policy,
    ):
        """Issue SD-JWT VC, build VP token with KB-JWT, direct-post to verifier."""
        credential = issued_sd_jwt_credential["credential"]

        # Start verification flow
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        instance_id = flow["instance_id"]

        # Parse authorization request to get nonce, client_id, response_uri, state
        auth_req = await authenticated_gateway_client.get_verification_request(instance_id)
        nonce = auth_req["nonce"]
        client_id = auth_req["client_id"]
        response_uri = auth_req["response_uri"]
        state = auth_req.get("state", instance_id)

        logger.info(
            "[VP] Auth request parsed: client_id=%s, nonce=%s",
            client_id,
            nonce,
        )

        # Build VP token using the wallet harness (adds KB-JWT with nonce binding)
        vp_token = await wallet_kit.build_vp_token(
            credential=credential,
            audience=client_id,
            nonce=nonce,
            credential_format="dc+sd-jwt",
        )
        assert vp_token, "VP token is empty"
        assert "~" in vp_token, "VP token should contain SD-JWT disclosures"

        logger.info("[VP] VP token built: length=%d", len(vp_token))

        presentation_submission = _presentation_submission_for_request(
            auth_req,
            "dc+sd-jwt",
        )

        # Direct-post VP token to Marty's submit endpoint (form-encoded)
        result = await wallet_kit.direct_post_presentation(
            response_uri=response_uri,
            vp_token=vp_token,
            presentation_submission=presentation_submission,
            state=state,
        )

        logger.info(
            "[VP] Direct-post result: success=%s, status=%s, body=%s",
            result.get("success"),
            result.get("responseStatus"),
            str(result.get("responseBody", ""))[:200],
        )

        assert result["success"], (
            f"Direct-post failed: {result.get('error')} "
            f"(status={result.get('responseStatus')}, "
            f"body={(result.get('responseBody') or '')[:500]})"
        )

    @pytest.mark.asyncio
    async def test_sd_jwt_vp_identity_claims(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential,
        vp_identity_policy,
    ):
        """Present SD-JWT VC with identity claims (name + DOB) to verifier."""
        credential = issued_sd_jwt_credential["credential"]

        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_identity_policy["id"],
            organization_id=vp_identity_policy["organization_id"],
            issuer_did=vp_identity_policy["_request_object_issuer_did"],
        )
        instance_id = flow["instance_id"]

        auth_req = await authenticated_gateway_client.get_verification_request(instance_id)

        vp_token = await wallet_kit.build_vp_token(
            credential=credential,
            audience=auth_req["client_id"],
            nonce=auth_req["nonce"],
            credential_format="dc+sd-jwt",
        )

        presentation_submission = _presentation_submission_for_request(
            auth_req,
            "dc+sd-jwt",
        )

        result = await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=vp_token,
            presentation_submission=presentation_submission,
            state=auth_req.get("state", instance_id),
        )

        assert result["success"], (
            f"Identity VP failed: status={result.get('responseStatus')}, "
            f"body={(result.get('responseBody') or '')[:500]}"
        )

        logger.info("[VP] Identity presentation accepted")

    @pytest.mark.asyncio
    async def test_sd_jwt_vp_verification_result(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_sd_jwt_credential,
        vp_age_policy,
    ):
        """After VP submission, the verification result is retrievable."""
        credential = issued_sd_jwt_credential["credential"]

        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_age_policy["id"],
            organization_id=vp_age_policy["organization_id"],
            issuer_did=vp_age_policy["_request_object_issuer_did"],
        )
        instance_id = flow["instance_id"]

        auth_req = await authenticated_gateway_client.get_verification_request(instance_id)

        vp_token = await wallet_kit.build_vp_token(
            credential=credential,
            audience=auth_req["client_id"],
            nonce=auth_req["nonce"],
        )

        presentation_submission = _presentation_submission_for_request(
            auth_req,
            "dc+sd-jwt",
        )

        await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=vp_token,
            presentation_submission=presentation_submission,
            state=auth_req.get("state", instance_id),
        )

        # Poll for the verification result
        result = await authenticated_gateway_client.get_verification_result(instance_id)
        logger.info("[VP] Verification result: %s", json.dumps(result, indent=2)[:500])

        status = result.get("status", "").upper()
        assert status in (
            "COMPLETED",
            "VERIFIED",
            "SUCCESS",
            "APPROVED",
        ), f"Unexpected verification status: {status}"


# ═══════════════════════════════════════════════════════════════════════════
# mDoc/mDL Credential Issuance
# ═══════════════════════════════════════════════════════════════════════════


class TestMDocIssuance:
    """Verify mDoc/mDL credential issuance via the EUDI Wallet Kit.

    mDoc (ISO 18013-5) is the standard format for mobile driver's licenses.
    These tests verify that Marty can issue mDL credentials in mso_mdoc
    format and the EUDI wallet kit can receive them.

    """

    @pytest.mark.asyncio
    async def test_mdoc_credential_issuance(
        self,
        issued_mdoc_credential,
        record_property,
    ):
        """The EUDI OID4VCI client receives a signed, digest-bound ISO mDL."""
        record_property("evidence_id", "eudi.oid4vci.mdoc-issuance.v1")
        evidence = validate_issuer_signed_mdoc(
            issued_mdoc_credential["credential"],
            expected_doc_type="org.iso.18013.5.1.mDL",
            expected_namespace="org.iso.18013.5.1",
            expected_claims=issued_mdoc_credential["claims"],
        )
        logger.info(
            "[mDoc] Verified credential: docType=%s, cert=%s, length=%d",
            evidence["doc_type"],
            evidence["certificate_sha256"],
            len(issued_mdoc_credential["credential"]),
        )

    @pytest.mark.asyncio
    async def test_mdoc_credential_format(
        self,
        issued_mdoc_credential,
    ):
        """The independent parser rejects format labels as proof and inspects bytes."""
        evidence = validate_issuer_signed_mdoc(
            issued_mdoc_credential["credential"],
            expected_doc_type="org.iso.18013.5.1.mDL",
            expected_namespace="org.iso.18013.5.1",
            expected_claims=issued_mdoc_credential["claims"],
        )
        assert evidence["cose_algorithm"] == -7


# ═══════════════════════════════════════════════════════════════════════════
# mDoc/mDL VP Presentation
# ═══════════════════════════════════════════════════════════════════════════


class TestMDocPresentation:
    """mDoc/mDL presentation flow.

    Tests issuing an mDoc credential and presenting it back to Marty
    via the OID4VP direct_post flow.
    """

    @pytest.mark.asyncio
    async def test_mdoc_vp_direct_post(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        issued_mdoc_credential,
        vp_mdoc_policy,
        record_property,
    ):
        """Issue mDoc mDL, present to verifier via OID4VP direct-post."""
        record_property("evidence_id", "eudi.oid4vp.mdoc-device-response.v1")
        credential = issued_mdoc_credential["credential"]

        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=vp_mdoc_policy["id"],
            organization_id=vp_mdoc_policy["organization_id"],
            trust_profile_id=vp_mdoc_policy["_trust_profile_id"],
            issuer_did=vp_mdoc_policy["_request_object_issuer_did"],
        )
        request_uri = flow.get("request_uri", "")
        assert request_uri.startswith("openid4vp://"), request_uri

        result = await wallet_kit.submit_presentation(
            authorization_request_uri=request_uri,
            credential=credential,
        )

        logger.info(
            "[mDoc VP] Official resolve/dispatch result: success=%s, mode=%s",
            result.get("success"),
            result.get("responseMode"),
        )

        verification = None
        if result.get("success") is not True:
            with eudi_stage("mdoc-presentation-verification-result"):
                verification = await authenticated_gateway_client.get_verification_decision(flow["instance_id"])
        require_presentation_accepted(
            result,
            stage="mdoc-presentation",
            expected_mode="direct_post",
            verification_result=verification,
        )
        verification = verification or await authenticated_gateway_client.get_verification_decision(flow["instance_id"])
        assert verification["status"] == "COMPLETED", verification
        assert verification["result"] == "passed", verification
        assert verification["decision"] == "allow", verification
        assert verification["verified_claims"]["given_name"] == "Erika"
        assert verification["verified_claims"]["family_name"] == "Mustermann"


# ═══════════════════════════════════════════════════════════════════════════
# End-to-End: Issue + Present + Verify
# ═══════════════════════════════════════════════════════════════════════════


class TestEndToEndIssuanceAndPresentation:
    """Full lifecycle: credential issuance → wallet presentation → verification.

    These tests exercise the complete identity credential lifecycle
    using the same EUDI Wallet Kit libraries as the Reference Wallet.
    """

    @pytest.mark.asyncio
    async def test_sd_jwt_full_lifecycle(
        self,
        authenticated_gateway_client: GatewayClient,
        wallet_kit: EUDIWalletKitClient,
        vp_test_org,
        vp_sd_jwt_resources,
        vp_sd_jwt_trust_profile,
        vp_request_object_issuer_profile,
        record_property,
    ):
        """Issue, verify, revoke, and reject the exact same SD-JWT credential."""
        record_property("evidence_id", "marty.rust-revocation.sd-jwt-lifecycle.v1")
        # 1. Create credential template
        template = await authenticated_gateway_client.create_credential_template(
            activate=True,
            organization_id=vp_test_org["id"],
            name=f"Lifecycle Test ({uuid.uuid4().hex[:6]})",
            credential_type="IdentityCredential",
            vct="https://credentials.marty.dev/IdentityCredential",
            supported_formats=["sd_jwt_vc"],
            claims=[
                {"name": "given_name", "type": "string", "display_name": "Given Name"},
                {"name": "family_name", "type": "string", "display_name": "Family Name"},
                {"name": "birth_date", "type": "string", "display_name": "Birth Date"},
            ],
            **vp_sd_jwt_resources,
        )
        logger.info("[E2E] Template created: %s", template["id"])

        # 2. Issue credential
        issuance = await authenticated_gateway_client.issue_credential(
            organization_id=vp_test_org["id"],
            credential_template_id=template["id"],
            claims={
                "given_name": "Alice",
                "family_name": "Wonderland",
                "birth_date": "1995-06-15",
            },
        )
        offer_uri = issuance["credential_offer_uri"]
        logger.info("[E2E] Credential offer created")

        # 3. Receive credential via EUDI wallet kit
        wallet_result = await wallet_kit.run_preauth_issuance(offer_uri)
        assert wallet_result["success"], f"Issuance failed: {wallet_result.get('error')}"
        credential = wallet_result["credentials"][0]["credential"]
        status_entries = _sd_jwt_credential_status(credential)
        assert all(entry.get("statusListCredential") for entry in status_entries)
        assert all(str(entry.get("statusListIndex", "")).isdigit() for entry in status_entries)
        logger.info("[E2E] Credential received via EUDI wallet kit")

        # 4. Create and activate presentation policy
        policy = await authenticated_gateway_client.create_presentation_policy(
            organization_id=vp_test_org["id"],
            name=f"E2E Policy ({uuid.uuid4().hex[:6]})",
            purpose="End-to-end test",
            trust_profile_id=vp_sd_jwt_trust_profile["id"],
            freshness={"require_not_revoked": True},
            credential_requirements=[
                {
                    "credential_template_id": template["id"],
                    "display_name": "Identity Credential",
                    "requested_claims": [
                        {
                            "claim_name": "given_name",
                            "display_name": "Given Name",
                            "required": True,
                            "accept_derived": False,
                        },
                        {
                            "claim_name": "family_name",
                            "display_name": "Family Name",
                            "required": True,
                            "accept_derived": False,
                        },
                    ],
                },
            ],
        )
        policy = await authenticated_gateway_client.activate_presentation_policy(policy["id"])
        logger.info("[E2E] Policy created and activated: %s", policy["id"])

        # 5. Start verification flow
        flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=policy["id"],
            organization_id=policy["organization_id"],
            trust_profile_id=vp_sd_jwt_trust_profile["id"],
            issuer_did=vp_request_object_issuer_profile["issuer_did"],
        )
        instance_id = flow["instance_id"]
        logger.info("[E2E] Verification flow started: %s", instance_id)

        # 6. Parse authorization request
        auth_req = await authenticated_gateway_client.get_verification_request(instance_id)
        assert auth_req.get("response_type") == "vp_token"
        assert auth_req.get("nonce")

        # 7. Build VP token with KB-JWT via wallet harness
        vp_token = await wallet_kit.build_vp_token(
            credential=credential,
            audience=auth_req["client_id"],
            nonce=auth_req["nonce"],
        )
        logger.info("[E2E] VP token built: length=%d", len(vp_token))

        # 8. Direct-post to verifier
        presentation_submission = _presentation_submission_for_request(
            auth_req,
            "dc+sd-jwt",
        )

        post_result = await wallet_kit.direct_post_presentation(
            response_uri=auth_req["response_uri"],
            vp_token=vp_token,
            presentation_submission=presentation_submission,
            state=auth_req.get("state", instance_id),
        )
        assert post_result["success"], f"VP direct-post failed: {(post_result.get('responseBody') or '')[:500]}"
        logger.info("[E2E] VP token accepted by verifier")

        # 9. Require the verifier to check the published status-list entry.
        result = await authenticated_gateway_client.get_verification_decision(instance_id)
        logger.info(
            "[E2E] Verification result: status=%s",
            result.get("status"),
        )

        assert result["status"] == "COMPLETED", result
        assert result["result"] == "passed", result
        assert result["decision"] == "allow", result
        assert any(
            item.get("revocation_checked") is True
            for item in result.get("credential_results", [])
        ), result

        active_status = await authenticated_gateway_client.get_revocation_status(
            issuance["id"],
            organization_id=vp_test_org["id"],
        )
        assert (
            active_status.get("revoked") is False
            or str(active_status.get("status", "")).lower() in {"active", "valid"}
        )

        # 10. Revoke through issuance -> canonical Rust revocation service.
        revoked = await authenticated_gateway_client.revoke_credential(
            issuance_id=issuance["id"],
            reason="Pre-v1 Rust deletion lifecycle evidence",
            organization_id=vp_test_org["id"],
        )
        assert (
            str(revoked.get("status", "")).lower() == "revoked"
            or "revoked" in str(revoked).lower()
        )
        revoked_status = await authenticated_gateway_client.get_revocation_status(
            issuance["id"],
            organization_id=vp_test_org["id"],
        )
        assert (
            revoked_status.get("revoked") is True
            or str(revoked_status.get("status", "")).lower() == "revoked"
        )

        # 11. Present the same immutable credential in a fresh OID4VP session.
        revoked_flow = await authenticated_gateway_client.start_registered_verification_flow(
            presentation_policy_id=policy["id"],
            organization_id=policy["organization_id"],
            trust_profile_id=vp_sd_jwt_trust_profile["id"],
            issuer_did=vp_request_object_issuer_profile["issuer_did"],
        )
        revoked_auth_req = await authenticated_gateway_client.get_verification_request(
            revoked_flow["instance_id"]
        )
        revoked_vp_token = await wallet_kit.build_vp_token(
            credential=credential,
            audience=revoked_auth_req["client_id"],
            nonce=revoked_auth_req["nonce"],
        )
        await wallet_kit.direct_post_presentation(
            response_uri=revoked_auth_req["response_uri"],
            vp_token=revoked_vp_token,
            presentation_submission=_presentation_submission_for_request(
                revoked_auth_req,
                "dc+sd-jwt",
            ),
            state=revoked_auth_req.get("state", revoked_flow["instance_id"]),
        )

        # 12. The verifier must fail closed based on checked status evidence.
        denied = await authenticated_gateway_client.get_verification_decision(
            revoked_flow["instance_id"]
        )
        assert denied["status"] in {"COMPLETED", "FAILED"}, denied
        assert denied["result"] == "failed", denied
        assert denied["decision"] == "deny", denied
        assert "revok" in denied.get("decision_reason", "").lower(), denied
        denied_credentials = denied.get("credential_results", [])
        assert any(item.get("revocation_checked") is True for item in denied_credentials), denied
        assert any(item.get("not_revoked") is False for item in denied_credentials), denied
        assert any(item.get("satisfied") is False for item in denied_credentials), denied
        assert "credential_revoked" in denied.get("error_codes", []), denied

        logger.info(
            "[E2E] Rust revocation lifecycle passed: issue -> status check -> "
            "allow -> revoke -> status check -> deny"
        )
