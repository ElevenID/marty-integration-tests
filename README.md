# Marty OSS Integration Tests

This repository tests the public Marty credential stack through its gateway.
Standalone runs consume signed, digest-pinned release artifacts. Application
release CI calls the same official interoperability workflow with an attested
candidate manifest before publication. The harness checks out the deployment
adapter at the source revision associated with the stack under test.

## What it tests

- Gateway and service health
- Organization and credential-template operations
- OpenID4VCI issuance and OpenID4VP presentation
- Trust, policy, flow, deployment, and revocation behavior
- Headless-wallet and interoperability flows
- Browser contracts against the released Marty UI
- Rust issuance runtime and migration image identity
- The governed Credentials compatibility surface, retaining released Credentials `v0.1.71`
  as the immutable Python oracle and exact Rust `v1.1.208` as a provenance-verified negative
  control for its known unscoped session transaction ID. The pre-KMS published Rust
  transaction is archived as [historical evidence](docs/VERIFIER_RELEASED_TRANSACTION.md);
  the current Rust verifier receives fresh, public KMS-issued input during exact-image
  stack-release qualification.

Billing, Square, subscription plans, and product-catalog tests live in the private commerce overlay and are intentionally excluded.

## Fast developer checks

CI uses Ubuntu 26.04 on AMD64. With Python 3.11 or newer in a virtual environment,
run the unit suite without starting Docker or a live identity provider.

```bash
python -m pip install -e ".[dev]"
pytest -n 2 --dist=worksteal tests/unit/ -q
```

## Smoke-test the signed public stack

Use the Python environment above. Install Docker with Compose v2, GNU Make,
and an authenticated GitHub CLI. The default pin points to the [published Marty stack][pinned-release].
Verify and stage its exact manifest, then let Compose acquire the pinned images
used by the smoke stack.

```bash
python scripts/official_stack_release.py materialize \
  --pin conformance/stack-under-test.json \
  --output-dir work/pinned-stack \
  --metadata-output work/pinned-stack/stack-metadata.json
export COMPOSE_PROJECT_NAME=marty-gateway-smoke
make start STACK_MANIFEST=work/pinned-stack/stack-manifest.json
pytest tests/oss_stack/test_public_stack.py -q
make stop
```

The smoke file checks Gateway health, public service health, OpenID4VCI issuer
and authorization-server metadata, the UI response, and the public OpenAPI
route boundary. The default Gateway address is `http://127.0.0.1:28000`.

The manifest binds the UI, Services, Migrations, OpenBao DIDComm, and Keycloak
images by digest. The smoke stack uses the discovery-only OIDC fixture described
below. Issuance and its own migration service use the Services image.
The separate stack-wide migration service uses the Migrations image.
`make start` renders `.env.stack` from the verified manifest and waits for
Compose health. The renderer checks the schema and digest-only image references.
The release helper performs cryptographic verification.

See the [signed harness releases](https://github.com/ElevenID/marty-integration-tests/releases)
and the conformance section below for the seven official interoperability lanes
and their evidence.

## UI contracts

The default Compose stack exposes the released UI at `http://127.0.0.1:23000`. To use another running release artifact, set `MARTY_UI_URL`.

```bash
pip install -e ".[dev,e2e]"
python -m playwright install chromium
pytest tests/integration/ui/test_post_login_console_contract.py -v
```

Screenshots, videos, and optional GIFs are written to `reports/ui-contracts/`.

## CLI tests

Install the released CLI package globally, or point to an equivalent installed executable:

```bash
npm install --global @elevenid/marty-cli
export MARTY_CLI_BIN=marty  # optional when already on PATH
pytest tests/integration/gateway/test_cli_wallet_flows.py -v
```

The harness creates an isolated temporary config directory and never reads the developer's Marty credentials.

## Conformance

The local command below runs ElevenID-owned OID4VCI product regressions against
the public stack. It is useful fast feedback, but it is not imported official
suite evidence. Crate-level cryptographic and mdoc conformance remains in
`marty-core`, where it is tested by that component's own CI.

```bash
make conformance-local
```

The fast regression is strict: a failure fails the command. Current OID4VP,
HAIP, and mdoc coverage comes from the separately pinned, unmodified OpenID
Foundation runner and the released browser product-path smoke. See
[conformance/README.md](conformance/README.md) for the official issuer plan,
evidence handling, certification switch, and the single monthly draft-PR
review of every official suite pin.

Release CI runs seven lanes in parallel on disposable Linux stacks. The
lanes cover OpenID4VCI issuance, three OpenID4VP variants, HAIP, W3C VC v2
and EUDI reference interoperability. Each uploads a sanitized summary. The
application release gate evaluates those summaries against the exact candidate
and retains the upstream results alongside its own qualification decision.
See the [official interoperability workflow](.github/workflows/official-interoperability.yml)
for the lane definitions.

## Configuration

- `docker-compose.yml` defines the public service topology.
- `config/base-images.json` pins PostgreSQL and Redis by digest.
- `.env.stack` is generated from the signed stack manifest.
- Environment-specific non-secret overrides may be supplied by the caller.

The artifact-only smoke stack uses a pinned, discovery-only OIDC fixture so
Auth can prove its fail-closed discovery and JWKS startup contract without a
private identity provider. It does not claim login coverage. Governed public
boundary lanes exercise operator login against a real OIDC provider.
Artifact-stack probes always select both public Compose files. When the stack
was started with a custom Compose project, set `MARTY_OSS_STACK_PROJECT` to the
same project name before running `tests/oss_stack`.

Public CI must use standard GitHub-hosted runners and must not receive repository secrets for pull requests from forks.

The `Credentials verifier artifact` workflow is separately labeled ElevenID-owned
product-security evidence. It verifies the exact released image, SBOM, source commit,
tag, and provenance before applying its real PostgreSQL migrations and exercising its
purpose-scoped VDS-NC canonical decision path. It does not replace the UI stack's
`/v1/verify` orchestration service and is not official conformance or certification.

## Release controls

Tag publication requires protected-main ancestry, complete draft/published-release
absence and all seven existing official interoperability lanes. Write-scoped jobs
retain the `release` environment. Publication creates a new release with all
assets; it cannot adopt or update an existing draft. Corrections use a new version.

After accepting the preflight workflow on main, exercise the actual Actions token
before tagging the next version:

```bash
gh workflow run release-preflight.yml --repo ElevenID/marty-integration-tests \
  --ref main -f fixture_tag=v1.2.91
```

The fixture tag must already exist and have no release. The probe creates one
uniquely marked, asset-free draft, requires lookup to identify and refuse that
exact draft, and removes it only while its identity, body, tag and draft state
remain unchanged. It verifies the existing tag before and after; no assets are
uploaded or published. A bounded wait allows delayed lookup visibility, while
foreign identities and lookup errors fail immediately. The receipt retains the
owner nonce and any known ID for recovery; changed or preexisting drafts remain
untouched. Inspect the receipt and independently verify cleanup and the tag ref
before proceeding. This preflight does not qualify the pinned platform or replace
any official lane. The failed v1.2.91 tag remains unchanged; a corrected suite
release still requires a qualified platform pin and a fresh version.

Standalone lookup requires user push visibility and exhaustive paginated draft
listing. Actions jobs use explicit trusted-workflow context with declared
`contents:write`; the user-role `permissions.push` field is not an installation
token permission check. Development dependencies include PyYAML so workflow
structure and environment/official-lane requirements are tested without the
optional browser suite.

## Contributing

The released-verifier harness keeps orchestration and evidence/provenance checks
in `scripts/credentials_verifier_artifact.py`. Bounded file reads, identity-change
checks, and raw tar/PAX resource limits live in
`scripts/credentials_verifier_artifact_io.py`. The entrypoint re-exports the
existing helper names; CLI commands and evidence schemas are unchanged. Changes
to either file trigger the same artifact qualification workflow.

Add tests under `tests/integration/`, reuse existing fixtures, and mark optional wallet or interoperability suites with their existing pytest markers. New public tests must remain runnable without private checkouts, commerce services, customer data, or organization credentials.

See `CONTRIBUTING.md`, `SECURITY.md`, and `SUPPORT.md` for project policies.

## License

MIT

## External connectors

See the [external connector boundary](docs/external-connector-boundary.md) for
platform test ownership and the separately owned connector qualification TODO.

[pinned-release]: https://github.com/ElevenID/marty-ui/releases/tag/v1.1.304
