#!/usr/bin/env python3
"""Resolve the current checkout name of the reviewed application repository."""

import json
import subprocess
import sys

APPLICATION_REPOSITORY_ID = 1140864197
APPLICATION_NAMES = ("ElevenID/marty-ui", "ElevenID/application")


def resolve_application_repository() -> str:
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", f"repositories/{APPLICATION_REPOSITORY_ID}"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    repository = json.loads(result.stdout)
    if not isinstance(repository, dict) or repository.get("id") != APPLICATION_REPOSITORY_ID:
        raise ValueError("GitHub returned a different application repository ID")
    name = repository.get("full_name")
    owner = repository.get("owner")
    if (
        name not in APPLICATION_NAMES
        or not isinstance(owner, dict)
        or owner.get("login") != "ElevenID"
        or repository.get("archived") is not False
    ):
        raise ValueError("GitHub returned an unapproved application repository")
    return name


def main() -> int:
    try:
        print(resolve_application_repository())
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"Could not resolve application checkout: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
