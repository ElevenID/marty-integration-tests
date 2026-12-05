"""Select the verification API for the attested historical release control."""
from __future__ import annotations

from collections.abc import Mapping

PUBLISHED_CONTROL_ENV = "MARTY_PUBLISHED_VERIFICATION_CONTROL"
PUBLISHED_CONTROL_RELEASE = "v1.1.274"
PUBLISHED_CONTROL_COMMIT = "3ff1328d163f2dca38e369f17bda77b6334808eb"
PUBLISHED_CONTROL_MANIFEST = "sha256:9044ab6a4cb139a6c36de69ecb3f66287859e4ca1fec2b21b8849dab477d004d"


def uses_published_verification_control(metadata: Mapping[str, object]) -> bool:
    """Check the exact signed release identity after verifying materialization."""
    return (
        metadata.get("qualification_context") in (None, "PUBLISHED_RELEASE")
        and metadata.get("published_release") is not False
        and metadata.get("repository") == "ElevenID/marty-ui"
        and metadata.get("release_tag") == PUBLISHED_CONTROL_RELEASE
        and metadata.get("marty_commit") == PUBLISHED_CONTROL_COMMIT
        and metadata.get("manifest_sha256") == PUBLISHED_CONTROL_MANIFEST
    )
