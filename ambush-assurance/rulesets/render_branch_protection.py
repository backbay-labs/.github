#!/usr/bin/env python3
"""Render legacy main-branch protection pinned to a deployed GitHub App ID."""

from __future__ import annotations

import argparse
import json
import sys


def payload(app_id: int) -> dict[str, object]:
    if app_id <= 0:
        raise ValueError("GitHub App ID must be positive")
    return {
        "required_status_checks": {
            "strict": True,
            "contexts": [],
            "checks": [
                {
                    "context": "ambush-external-assurance",
                    "app_id": app_id,
                }
            ],
        },
        "enforce_admins": True,
        "required_pull_request_reviews": {
            "dismissal_restrictions": {},
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
            "required_approving_review_count": 1,
            "require_last_push_approval": True,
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
