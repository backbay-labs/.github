from __future__ import annotations

import fnmatch
import importlib.util
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ambush_app_ruleset", PACKAGE_ROOT / "rulesets/render_app_ruleset.py"
)
assert SPEC is not None and SPEC.loader is not None
ruleset = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ruleset
SPEC.loader.exec_module(ruleset)
import generation  # noqa: E402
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
        required_checks = status_checks["parameters"]["required_status_checks"]
        self.assertEqual(len(required_checks), 1)
        self.assertEqual(required_checks[0]["integration_id"], 4242)
        context = required_checks[0]["context"]
        self.assertRegex(context, r"^ambush-external-assurance / g-[0-9a-f]{64}$")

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
            },
        )

    def test_legacy_branch_protection_is_also_app_pinned(self) -> None:
        document = branch_protection.payload(4242)
        expected_context = ruleset.payload(4242)["rules"][1]["parameters"][
            "required_status_checks"
        ][0]["context"]

        self.assertTrue(document["enforce_admins"])
        self.assertEqual(
            document["required_status_checks"],
            {
                "strict": True,
                "contexts": [],
                "checks": [{"context": expected_context, "app_id": 4242}],
            },
        )
        self.assertEqual(
            document["required_pull_request_reviews"]["required_approving_review_count"], 1
        )

    def test_required_context_rotates_for_each_external_assurance_generation_input(self) -> None:
        package_files = (
            "policy.toml",
            "transitions.toml",
            "check.py",
            "service.py",
            "generation.py",
            "canonical/ci.yml",
            "github-app-manifest.json",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "repository/ambush-assurance"
            generation_files = {
                **{relative: (PACKAGE_ROOT / relative, root / relative) for relative in package_files},
                "Dockerfile": (PACKAGE_ROOT.parent / "Dockerfile", root.parent / "Dockerfile"),
                "railway.toml": (
                    PACKAGE_ROOT.parent / "railway.toml",
                    root.parent / "railway.toml",
                ),
                ".dockerignore": (
                    PACKAGE_ROOT.parent / ".dockerignore",
                    root.parent / ".dockerignore",
                ),
            }
            for source, destination in generation_files.values():
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)

            original = ruleset.payload(4242, package_root=root)
            original_context = original["rules"][1]["parameters"]["required_status_checks"][0][
                "context"
            ]
            self.assertNotEqual(original_context, "ambush-external-assurance")
            self.assertEqual(
                branch_protection.payload(4242, package_root=root)["required_status_checks"][
                    "checks"
                ][0]["context"],
                original_context,
            )

            for relative, (_, path) in generation_files.items():
                with self.subTest(relative=relative):
                    original_bytes = path.read_bytes()
                    path.write_bytes(original_bytes + b"\n# next reviewed generation\n")
                    rotated = ruleset.payload(4242, package_root=root)
                    rotated_context = rotated["rules"][1]["parameters"][
                        "required_status_checks"
                    ][0]["context"]
                    self.assertNotEqual(rotated_context, original_context)
                    self.assertNotIn(
                        original_context,
                        [
                            check["context"]
                            for check in rotated["rules"][1]["parameters"][
                                "required_status_checks"
                            ]
                        ],
                    )
                    path.write_bytes(original_bytes)

    def test_docker_image_generation_contract_is_executable_and_context_complete(self) -> None:
        repository_root = PACKAGE_ROOT.parent
        expected_sources = {
            "policy.toml": PACKAGE_ROOT / "policy.toml",
            "transitions.toml": PACKAGE_ROOT / "transitions.toml",
            "check.py": PACKAGE_ROOT / "check.py",
            "service.py": PACKAGE_ROOT / "service.py",
            "generation.py": PACKAGE_ROOT / "generation.py",
            "canonical/ci.yml": PACKAGE_ROOT / "canonical/ci.yml",
            "github-app-manifest.json": PACKAGE_ROOT / "github-app-manifest.json",
            "Dockerfile": repository_root / "Dockerfile",
            "railway.toml": repository_root / "railway.toml",
            ".dockerignore": repository_root / ".dockerignore",
        }
        self.assertEqual(set(generation.GENERATION_FILES), set(expected_sources))
        self.assertTrue(all(path.is_file() and not path.is_symlink() for path in expected_sources.values()))

        ignored_patterns = [
            line.strip()
            for line in (repository_root / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        context_paths = {
            label: (
                f"ambush-assurance/{label}"
                if label not in {"Dockerfile", "railway.toml", ".dockerignore"}
                else label
            )
            for label in expected_sources
        }
        for label, context_path in context_paths.items():
            with self.subTest(label=label):
                self.assertFalse(
                    any(
                        not pattern.startswith("!")
                        and (
                            fnmatch.fnmatchcase(context_path, pattern)
                            or context_path == pattern.rstrip("/")
                            or context_path.startswith(pattern.rstrip("/") + "/")
                        )
                        for pattern in ignored_patterns
                    ),
                    f"mandatory image generation input is excluded: {context_path}",
                )

        dockerfile = (repository_root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY Dockerfile railway.toml .dockerignore /app/", dockerfile)
        self.assertIn("COPY ambush-assurance/ /app/ambush-assurance/", dockerfile)
        self.assertIn("from generation import generation_digest; generation_digest()", dockerfile)


if __name__ == "__main__":
    unittest.main()
