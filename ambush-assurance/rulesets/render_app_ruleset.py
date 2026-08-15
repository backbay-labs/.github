#!/usr/bin/env python3
"""Render the exact Ambush main ruleset pinned to a deployed GitHub App ID."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT))
from generation import generation_check_name  # noqa: E402


def payload(app_id: int, *, package_root: Path = PACKAGE_ROOT) -> dict[str, object]:
    if app_id <= 0:
        raise ValueError("GitHub App ID must be positive")
    check_name = generation_check_name(package_root=package_root)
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
                    "require_last_push_approval": True,
                    "required_approving_review_count": 1,
                    "required_review_thread_resolution": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [
                        {
                            "context": check_name,
                            "integration_id": app_id,
                        }
                    ],
                    "strict_required_status_checks_policy": True,
                },
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-id", required=True, type=int)
    arguments = parser.parse_args()
    try:
        document = payload(arguments.app_id)
    except ValueError as error:
        parser.error(str(error))
    json.dump(document, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
