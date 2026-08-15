from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ambush_app_ruleset", PACKAGE_ROOT / "rulesets/render_app_ruleset.py"
)
assert SPEC is not None and SPEC.loader is not None
ruleset = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ruleset
SPEC.loader.exec_module(ruleset)
BRANCH_SPEC = importlib.util.spec_from_file_location(
    "ambush_branch_protection", PACKAGE_ROOT / "rulesets/render_branch_protection.py"
)
assert BRANCH_SPEC is not None and BRANCH_SPEC.loader is not None
branch_protection = importlib.util.module_from_spec(BRANCH_SPEC)
sys.modules[BRANCH_SPEC.name] = branch_protection
BRANCH_SPEC.loader.exec_module(branch_protection)


class AppRulesetTests(unittest.TestCase):
    def test_payload_requires_pr_and_exact_app_owned_check(self) -> None:
        document = ruleset.payload(4242)

        self.assertEqual(document["enforcement"], "active")
        self.assertEqual(document["bypass_actors"], [])
        self.assertEqual(document["conditions"]["ref_name"]["include"], ["refs/heads/main"])
        pull_request, status_checks = document["rules"]
        self.assertEqual(pull_request["type"], "pull_request")
        self.assertEqual(pull_request["parameters"]["required_approving_review_count"], 1)
        self.assertTrue(pull_request["parameters"]["require_last_push_approval"])
        self.assertEqual(status_checks["type"], "required_status_checks")
        self.assertTrue(status_checks["parameters"]["strict_required_status_checks_policy"])
        self.assertEqual(
            status_checks["parameters"]["required_status_checks"],
            [{"context": "ambush-external-assurance", "integration_id": 4242}],
        )

    def test_manifest_is_minimal_and_has_no_user_oauth(self) -> None:
        import json

        manifest = json.loads((PACKAGE_ROOT / "github-app-manifest.json").read_bytes())
        self.assertEqual(manifest["default_events"], ["pull_request", "workflow_run"])
        self.assertFalse(manifest["public"])
        self.assertFalse(manifest["request_oauth_on_install"])
        self.assertEqual(
            manifest["default_permissions"],
            {
                "actions": "read",
                "checks": "write",
                "contents": "read",
                "pull_requests": "read",
                "statuses": "write",
            },
        )

    def test_legacy_branch_protection_is_also_app_pinned(self) -> None:
        document = branch_protection.payload(4242)

        self.assertTrue(document["enforce_admins"])
        self.assertEqual(
            document["required_status_checks"],
            {
                "strict": True,
                "contexts": [],
                "checks": [{"context": "ambush-external-assurance", "app_id": 4242}],
            },
        )
        self.assertEqual(
            document["required_pull_request_reviews"]["required_approving_review_count"], 1
        )


if __name__ == "__main__":
    unittest.main()
