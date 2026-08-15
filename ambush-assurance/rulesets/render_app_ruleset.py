#!/usr/bin/env python3
"""Render the exact Ambush main ruleset pinned to a deployed GitHub App ID."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
GENERATION_SPEC = importlib.util.spec_from_file_location(
    "ambush_assurance_generation_for_ruleset",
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
    required_checks: list[dict[str, object]] = []
    if prior_generation is not None:
        try:
            prior_check_name = generation_check_name_for_digest(prior_generation)
        except GenerationError as error:
            raise ValueError(f"prior generation is invalid: {error}") from error
        if prior_check_name == check_name:
            raise ValueError("prior generation must differ from the current generation")
        required_checks.append(
            {"context": prior_check_name, "integration_id": app_id}
        )
    required_checks.append({"context": check_name, "integration_id": app_id})
    return {
        "name": "Ambush externally anchored assurance",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {
            "ref_name": {
                "include": ["refs/heads/main"],
                "exclude": [],
            }
        },
        "rules": [
            {
                "type": "pull_request",
                "parameters": {
                    "allowed_merge_methods": ["merge", "squash", "rebase"],
                    "dismiss_stale_reviews_on_push": True,
                    "require_code_owner_review": False,
                    "require_last_push_approval": False,
                    "required_approving_review_count": 0,
                    "required_review_thread_resolution": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "do_not_enforce_on_create": False,
                    "required_status_checks": required_checks,
                    "strict_required_status_checks_policy": True,
                },
            },
        ],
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
