#!/usr/bin/env python3
"""Render legacy main-branch protection pinned to a deployed GitHub App ID."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
GENERATION_SPEC = importlib.util.spec_from_file_location(
    "ambush_assurance_generation_for_branch_protection",
    PACKAGE_ROOT / "generation.py",
)
if GENERATION_SPEC is None or GENERATION_SPEC.loader is None:
    raise RuntimeError("cannot load the exact assurance generation helper")
GENERATION_MODULE = importlib.util.module_from_spec(GENERATION_SPEC)
GENERATION_SPEC.loader.exec_module(GENERATION_MODULE)
GenerationError = GENERATION_MODULE.GenerationError
generation_check_name = GENERATION_MODULE.generation_check_name
generation_check_name_for_digest = GENERATION_MODULE.generation_check_name_for_digest


def payload(
    app_id: int,
    *,
    package_root: Path = PACKAGE_ROOT,
    prior_generation: str | None = None,
) -> dict[str, object]:
    if app_id <= 0:
        raise ValueError("GitHub App ID must be positive")
    check_name = generation_check_name(package_root=package_root)
    checks: list[dict[str, object]] = []
    if prior_generation is not None:
        try:
            prior_check_name = generation_check_name_for_digest(prior_generation)
        except GenerationError as error:
            raise ValueError(f"prior generation is invalid: {error}") from error
        if prior_check_name == check_name:
            raise ValueError("prior generation must differ from the current generation")
        checks.append({"context": prior_check_name, "app_id": app_id})
    checks.append({"context": check_name, "app_id": app_id})
    return {
        "required_status_checks": {
            "strict": True,
            "contexts": [],
            "checks": checks,
        },
        "enforce_admins": True,
        "required_pull_request_reviews": {
            "dismissal_restrictions": {},
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
            "required_approving_review_count": 0,
            "require_last_push_approval": False,
            "bypass_pull_request_allowances": {},
        },
        "restrictions": None,
        "required_linear_history": False,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "block_creations": False,
        "required_conversation_resolution": True,
        "lock_branch": False,
        "allow_fork_syncing": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-id", required=True, type=int)
    parser.add_argument(
        "--prior-generation",
        help="64-hex digest of G1; emits a no-gap G1+G2 bridge payload",
    )
    arguments = parser.parse_args()
    try:
        document = payload(
            arguments.app_id,
            prior_generation=arguments.prior_generation,
        )
    except ValueError as error:
        parser.error(str(error))
    json.dump(document, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
