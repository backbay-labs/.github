from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ambush_external_assurance", PACKAGE_ROOT / "check.py")
assert SPEC is not None and SPEC.loader is not None
assurance = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = assurance
SPEC.loader.exec_module(assurance)


INVARIANT_A = "POLICY-ALPHA-DENIES"
INVARIANT_B = "RUNTIME-BETA-REFUSES"
INVARIANT_C = "RUNTIME-GAMMA-REFUSES"
OMISSION_A = "OMIT-RUNTIME-ALPHA-NONDECISION"
PINNED_SHELL = (
    "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash "
    "--noprofile --norc -e -o pipefail {0}"
)


def _workflow(*, mapping_job_extra: str = "", mapping_step_extra: str = "") -> str:
    return (
        "name: CI\non: [pull_request]\njobs:\n"
        f"  mapping-contract:\n    name: mapping-contract (${{{{ github.sha }}}})\n"
        f"{mapping_job_extra}    runs-on: ubuntu-24.04\n    steps:\n"
        "      - name: Checkout\n"
        "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "        with:\n          persist-credentials: false\n"
        f"      - name: Mapping gate\n{mapping_step_extra}        shell: {PINNED_SHELL}\n"
        "        run: tools/check-mapping.sh\n"
        "  negative-registry-contract:\n"
        "    name: negative-registry-contract (${{ github.sha }})\n"
        "    runs-on: ubuntu-24.04\n    steps:\n"
        "      - name: Checkout\n"
        "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "        with:\n          persist-credentials: false\n"
        f"      - name: Negative registry gate\n        shell: {PINNED_SHELL}\n"
        "        run: tools/check-negative-registry.sh\n"
    )


def _toml_array(values: set[str]) -> str:
    return "[" + ", ".join(json.dumps(value) for value in sorted(values)) + "]"


class GitFixture:
    def __init__(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repository = self.root / "ambush"
        self.repository.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Assurance Fixture")
        self.git("config", "user.email", "assurance-fixture@example.invalid")
        self.policy_path = self.root / "policy.toml"
        self.transitions_path = self.root / "transitions.toml"

    def close(self) -> None:
        self.temporary.cleanup()

    def git(self, *arguments: str) -> str:
        completed = subprocess.run(
            ["/usr/bin/git", "-C", str(self.repository), *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return completed.stdout.strip()

    def write(self, relative_path: str, contents: str, *, executable: bool = False) -> None:
        destination = self.repository / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(contents, encoding="utf-8")
        if executable:
            destination.chmod(destination.stat().st_mode | stat.S_IXUSR)

    def write_semantics(self, invariants: set[str], omissions: set[str]) -> None:
        rows = "\n".join(f"| `{identifier}` | trusted fixture |" for identifier in sorted(invariants))
        self.write(
            "docs/assurance/MAPPING.md",
            "# Fixture map\n\n| Invariant | Meaning |\n| --- | --- |\n" + rows + "\n",
        )
        registry = "schema_version = 1\n"
        for identifier in sorted(invariants):
            registry += f"\n[[entry]]\ninvariant = {json.dumps(identifier)}\n"
        self.write("docs/assurance/negative-registry.toml", registry)
        omission_document = "schema_version = 1\n"
        for identifier in sorted(omissions):
            omission_document += (
                f"\n[[omission]]\nid = {json.dumps(identifier)}\n"
                'owner = "fixture"\nreason = "fixture"\nclearing_condition = "fixture"\n'
            )
        self.write("docs/assurance/omissions.toml", omission_document)
        self.write(
            "docs/assurance/universe.toml",
            "schema_version = 1\n"
            f"invariant_count = {len(invariants)}\n"
            f"omission_count = {len(omissions)}\n"
            f"required_invariants = {_toml_array(invariants)}\n"
            f"required_omissions = {_toml_array(omissions)}\n",
        )
        self.write("tools/check-mapping.sh", "#!/usr/bin/env bash\nexit 0\n", executable=True)
        self.write("tools/check-negative-registry.sh", "#!/usr/bin/env bash\nexit 0\n", executable=True)
        self.write(
            ".github/workflows/ci.yml",
            _workflow(),
        )

    def write_policy(self, invariants: set[str], omissions: set[str]) -> None:
        workflow = (self.repository / ".github/workflows/ci.yml").read_bytes()
        canonical_workflow = self.root / "canonical/ci.yml"
        if not canonical_workflow.exists():
            canonical_workflow.parent.mkdir(parents=True, exist_ok=True)
            canonical_workflow.write_bytes(workflow)
        reviewed_workflow = canonical_workflow.read_bytes()
        mapping_script = (self.repository / "tools/check-mapping.sh").read_bytes()
        negative_script = (self.repository / "tools/check-negative-registry.sh").read_bytes()
        self.policy_path.write_text(
            "schema_version = 1\n"
            'repository = "backbay-labs/ambush"\n'
            "repository_id = 1205258890\n\n"
            "[artifacts]\n"
            'mapping = "docs/assurance/MAPPING.md"\n'
            'universe = "docs/assurance/universe.toml"\n'
            'negative_registry = "docs/assurance/negative-registry.toml"\n'
            'omissions = "docs/assurance/omissions.toml"\n\n'
            "[protection]\n"
            'protected_prefixes = [".github/workflows", "docs/assurance", '
            '"tools/check-mapping.sh", "tools/check-negative-registry.sh"]\n'
            'reserved_check_contexts = ["ambush-external-assurance"]\n\n'
            "[minimum]\n"
            f"invariants = {_toml_array(invariants)}\n"
            f"omissions = {_toml_array(omissions)}\n\n"
            "[execution]\n"
            'workflow_path = ".github/workflows/ci.yml"\n'
            'canonical_workflow_path = "canonical/ci.yml"\n'
            f'workflow_sha256 = "{hashlib.sha256(reviewed_workflow).hexdigest()}"\n'
            'mapping_script_path = "tools/check-mapping.sh"\n'
            f'mapping_script_sha256 = "{hashlib.sha256(mapping_script).hexdigest()}"\n'
            'mapping_job_name = "mapping-contract"\n'
            'mapping_command = "tools/check-mapping.sh"\n'
            f'mapping_shell = {json.dumps(PINNED_SHELL)}\n'
            'negative_script_path = "tools/check-negative-registry.sh"\n'
            f'negative_script_sha256 = "{hashlib.sha256(negative_script).hexdigest()}"\n'
            'negative_job_name = "negative-registry-contract"\n'
            'negative_command = "tools/check-negative-registry.sh"\n'
            f'negative_shell = {json.dumps(PINNED_SHELL)}\n',
            encoding="utf-8",
        )
        self.transitions_path.write_text("schema_version = 3\n", encoding="utf-8")

    def write_transition(
        self,
        *,
        base_commit: str,
        head_commit: str,
        remove_invariants: set[str],
        add_invariants: set[str],
        remove_omissions: set[str] | None = None,
        add_omissions: set[str] | None = None,
        pull_request: int = 17,
        policy_digest: str | None = None,
    ) -> None:
        digest = policy_digest or hashlib.sha256(self.policy_path.read_bytes()).hexdigest()
        self.transitions_path.write_text(
            "schema_version = 3\n\n"
            "[[transition]]\n"
            'id = "fixture-reviewed-rename"\n'
            "repository_id = 1205258890\n"
            f"pull_request = {pull_request}\n"
            f"base_commit = {json.dumps(base_commit)}\n"
            f"head_commit = {json.dumps(head_commit)}\n"
            f"policy_digest = {json.dumps(digest)}\n"
            'expires_at = "2099-01-01T00:00:00Z"\n'
            'reason = "Reviewed stable-ID rename fixture."\n'
            'review = "https://github.com/backbay-labs/.github/pull/999"\n'
            f"remove_invariants = {_toml_array(remove_invariants)}\n"
            f"add_invariants = {_toml_array(add_invariants)}\n"
            f"remove_omissions = {_toml_array(remove_omissions or set())}\n"
            f"add_omissions = {_toml_array(add_omissions or set())}\n",
            encoding="utf-8",
        )

    def write_bootstrap(
        self,
        *,
        base_commit: str,
        head_commit: str,
        expires_at: str = "2099-01-01T00:00:00Z",
        pull_request: int = 17,
        policy_digest: str | None = None,
    ) -> None:
        digest = policy_digest or hashlib.sha256(self.policy_path.read_bytes()).hexdigest()
        self.transitions_path.write_text(
            "schema_version = 3\n\n"
            "[[bootstrap]]\n"
            'id = "fixture-initial-floor"\n'
            "repository_id = 1205258890\n"
            f"pull_request = {pull_request}\n"
            f"base_commit = {json.dumps(base_commit)}\n"
            f"head_commit = {json.dumps(head_commit)}\n"
            f"policy_digest = {json.dumps(digest)}\n"
            f"expires_at = {json.dumps(expires_at)}\n"
            'reason = "Establish the first externally reviewed semantic floor."\n'
            'review = "https://github.com/backbay-labs/.github/pull/999"\n',
            encoding="utf-8",
        )

    def remove_semantic_ledger(self) -> None:
        self.git(
            "rm",
            "-r",
            "docs/assurance",
            "tools/check-mapping.sh",
            "tools/check-negative-registry.sh",
        )

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-m", message, "--no-gpg-sign")
        return self.git("rev-parse", "HEAD")

    def verify(
        self,
        base: str,
        candidate: str,
        *,
        pull_request: int = 17,
    ) -> assurance.VerificationResult:
        return assurance.verify(
            policy=assurance.load_policy(self.policy_path),
            transitions=assurance.load_authorizations(self.transitions_path),
            base_repository=self.repository,
            base_revision=base,
            candidate_repository=self.repository,
            candidate_revision=candidate,
            repository_id=1205258890,
            pull_request=pull_request,
            now=dt.datetime(2026, 8, 15, tzinfo=dt.timezone.utc),
        )


class ExternalAssuranceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = GitFixture()
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        self.fixture.write_policy({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        self.base = self.fixture.commit("base semantic universe")

    def tearDown(self) -> None:
        self.fixture.close()

    def test_monotonic_addition_passes_without_function_digests(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("add invariant")

        result = self.fixture.verify(self.base, candidate)

        self.assertEqual(result.added_invariants, frozenset({INVARIANT_C}))
        self.assertIsNone(result.authorization_id)

    def test_exact_bootstrap_establishes_first_externally_reviewed_floor(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("establish reviewed semantic floor")
        self.fixture.write_bootstrap(base_commit=empty_base, head_commit=candidate)

        result = self.fixture.verify(empty_base, candidate)

        self.assertEqual(result.authorization_kind, "bootstrap")
        self.assertEqual(result.authorization_id, "fixture-initial-floor")
        self.assertEqual(result.base, assurance.SemanticSets(frozenset(), frozenset()))

    def test_missing_base_ledger_fails_without_exact_bootstrap(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("establish unreviewed semantic floor")

        with self.assertRaisesRegex(assurance.VerificationError, "required protected path is missing"):
            self.fixture.verify(empty_base, candidate)

    def test_bootstrap_cannot_be_reused_for_another_head(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("establish reviewed semantic floor")
        self.fixture.write_bootstrap(base_commit=empty_base, head_commit="f" * 40)

        with self.assertRaisesRegex(assurance.VerificationError, "required protected path is missing"):
            self.fixture.verify(empty_base, candidate)

    def test_bootstrap_rejects_partial_base_ledger(self) -> None:
        self.fixture.remove_semantic_ledger()
        self.fixture.write("docs/assurance/legacy.md", "partial ledger\n")
        partial_base = self.fixture.commit("partial semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("establish reviewed semantic floor")
        self.fixture.write_bootstrap(base_commit=partial_base, head_commit=candidate)

        with self.assertRaisesRegex(assurance.VerificationError, "partial protected semantic ledger"):
            self.fixture.verify(partial_base, candidate)

    def test_bootstrap_rejects_candidate_above_or_below_exact_floor(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics(
            {INVARIANT_A, INVARIANT_B, INVARIANT_C}, {OMISSION_A}
        )
        candidate = self.fixture.commit("establish expanded semantic floor")
        self.fixture.write_bootstrap(base_commit=empty_base, head_commit=candidate)

        with self.assertRaisesRegex(assurance.VerificationError, "does not exactly establish"):
            self.fixture.verify(empty_base, candidate)

    def test_expired_bootstrap_fails_before_reading_absent_base_ledger(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("establish reviewed semantic floor")
        self.fixture.write_bootstrap(
            base_commit=empty_base,
            head_commit=candidate,
            expires_at="2026-08-15T00:00:00Z",
        )

        with self.assertRaisesRegex(assurance.VerificationError, "trusted bootstrap.*expired"):
            self.fixture.verify(empty_base, candidate)

    def test_spent_bootstrap_does_not_affect_later_monotonic_change(self) -> None:
        self.fixture.remove_semantic_ledger()
        empty_base = self.fixture.commit("base before semantic ledger")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        established = self.fixture.commit("establish reviewed semantic floor")
        self.fixture.write_bootstrap(base_commit=empty_base, head_commit=established)
        self.fixture.verify(empty_base, established)
        self.fixture.write_semantics(
            {INVARIANT_A, INVARIANT_B, INVARIANT_C}, {OMISSION_A}
        )
        candidate = self.fixture.commit("extend established floor")

        result = self.fixture.verify(established, candidate)

        self.assertIsNone(result.authorization_id)
        self.assertEqual(result.added_invariants, frozenset({INVARIANT_C}))

    def test_coherent_local_checker_map_registry_and_universe_rewrite_cannot_authorize_removal(self) -> None:
        self.fixture.write_semantics({INVARIANT_A}, {OMISSION_A})
        self.fixture.write("tools/check-mapping.sh", "#!/usr/bin/env bash\necho forged-pass\nexit 0\n")
        self.fixture.write("tools/check-negative-registry.sh", "#!/usr/bin/env bash\nexit 0\n")
        self.fixture.write(
            "docs/assurance/candidate-authorization.toml",
            f"authorized_removed_invariants = [{json.dumps(INVARIANT_B)}]\n",
        )
        candidate = self.fixture.commit("coherent candidate-owned rewrite")

        with self.assertRaisesRegex(assurance.VerificationError, "externally pinned|external transition"):
            self.fixture.verify(self.base, candidate)

    def test_same_name_actions_check_spoof_is_rejected(self) -> None:
        self.fixture.write(
            ".github/workflows/spoof.yml",
            "name: forged\non: [pull_request]\njobs:\n  forged:\n"
            "    name: ambush-external-assurance\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: true\n",
        )
        candidate = self.fixture.commit("add same-name forged check")

        with self.assertRaisesRegex(assurance.VerificationError, "reserved externally anchored check context"):
            self.fixture.verify(self.base, candidate)

    def test_deletion_or_rename_fails_without_external_transition(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("rename stable invariant ID")

        with self.assertRaisesRegex(assurance.VerificationError, INVARIANT_B):
            self.fixture.verify(self.base, candidate)

    def test_reviewed_commit_and_policy_bound_transition_authorizes_exact_rename(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("reviewed stable invariant rename")
        self.fixture.write_transition(
            base_commit=self.base,
            head_commit=candidate,
            remove_invariants={INVARIANT_B},
            add_invariants={INVARIANT_C},
        )

        result = self.fixture.verify(self.base, candidate)

        self.assertEqual(result.authorization_id, "fixture-reviewed-rename")

    def test_transition_cannot_be_reused_for_another_base(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_B, INVARIANT_C}, {OMISSION_A})
        newer_base = self.fixture.commit("newer additive base")
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("rename from newer base")
        self.fixture.write_transition(
            base_commit=self.base,
            head_commit=candidate,
            remove_invariants={INVARIANT_B},
            add_invariants={INVARIANT_C},
        )

        with self.assertRaisesRegex(assurance.VerificationError, "without an external transition"):
            self.fixture.verify(newer_base, candidate)

    def test_transition_authority_does_not_depend_on_pr_number_for_same_commits(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("reviewed stable invariant rename")
        self.fixture.write_transition(
            base_commit=self.base,
            head_commit=candidate,
            remove_invariants={INVARIANT_B},
            add_invariants={INVARIANT_C},
            pull_request=17,
        )

        result = self.fixture.verify(self.base, candidate, pull_request=999)

        self.assertEqual(result.authorization_id, "fixture-reviewed-rename")

    def test_transition_cannot_be_reused_for_another_head_or_policy_digest(self) -> None:
        self.fixture.write_semantics({INVARIANT_A, INVARIANT_C}, {OMISSION_A})
        candidate = self.fixture.commit("reviewed stable invariant rename")
        self.fixture.write_transition(
            base_commit=self.base,
            head_commit="f" * 40,
            remove_invariants={INVARIANT_B},
            add_invariants={INVARIANT_C},
        )
        with self.assertRaisesRegex(assurance.VerificationError, "without an external transition"):
            self.fixture.verify(self.base, candidate)

        self.fixture.write_transition(
            base_commit=self.base,
            head_commit=candidate,
            policy_digest="0" * 64,
            remove_invariants={INVARIANT_B},
            add_invariants={INVARIANT_C},
        )
        with self.assertRaisesRegex(assurance.VerificationError, "without an external transition"):
            self.fixture.verify(self.base, candidate)

    def test_symlink_on_protected_artifact_is_rejected(self) -> None:
        universe = self.fixture.repository / "docs/assurance/universe.toml"
        universe.unlink()
        universe.symlink_to("MAPPING.md")
        candidate = self.fixture.commit("replace universe with symlink")

        with self.assertRaisesRegex(assurance.VerificationError, "symlink"):
            self.fixture.verify(self.base, candidate)

    def test_submodule_gitlink_on_protected_artifact_is_rejected(self) -> None:
        self.fixture.git("rm", "docs/assurance/universe.toml")
        self.fixture.git(
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{self.base},docs/assurance/universe.toml",
        )
        self.fixture.git("commit", "-m", "replace universe with gitlink", "--no-gpg-sign")
        candidate = self.fixture.git("rev-parse", "HEAD")

        with self.assertRaisesRegex(assurance.VerificationError, "submodule|gitlink"):
            self.fixture.verify(self.base, candidate)

    def test_candidate_executable_is_never_run(self) -> None:
        sentinel = self.fixture.root / "candidate-code-ran"
        self.fixture.write(
            "candidate-owned.sh",
            f"#!/usr/bin/env bash\nprintf compromised > {sentinel}\n",
            executable=True,
        )
        candidate = self.fixture.commit("add malicious executable bytes")

        self.fixture.verify(self.base, candidate)

        self.assertFalse(sentinel.exists())

    def test_even_externally_hashed_gate_job_cannot_be_conditional(self) -> None:
        self.fixture.write(
            ".github/workflows/ci.yml",
            _workflow(mapping_job_extra="    if: false\n"),
        )
        self.fixture.write_policy({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("externally hashed but conditional mapping gate")

        with self.assertRaisesRegex(assurance.VerificationError, "canonical reviewed workflow bytes"):
            self.fixture.verify(self.base, candidate)

    def test_policy_hash_repin_cannot_authorize_noncanonical_workflow_modifiers(self) -> None:
        mutations = {
            "spaced conditional": _workflow(mapping_job_extra="    if : ${{ false }}\n"),
            "job container": _workflow(mapping_job_extra="    container: attacker/image\n"),
            "checkout ref": _workflow().replace(
                "          persist-credentials: false\n",
                "          persist-credentials: false\n          ref: attacker\n",
                1,
            ),
            "working directory": _workflow(mapping_step_extra="        working-directory: /tmp\n"),
            "YAML merge": _workflow(mapping_job_extra="    <<: *attacker\n"),
        }
        for label, workflow in mutations.items():
            with self.subTest(label=label):
                self.fixture.write(".github/workflows/ci.yml", workflow)
                self.fixture.write_policy({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
                candidate = self.fixture.commit(f"noncanonical workflow: {label}")
                with self.assertRaisesRegex(
                    assurance.VerificationError, "canonical reviewed workflow bytes"
                ):
                    self.fixture.verify(self.base, candidate)

    def test_even_externally_hashed_gate_step_cannot_continue_on_error(self) -> None:
        self.fixture.write(
            ".github/workflows/ci.yml",
            _workflow(mapping_step_extra="        continue-on-error: true\n"),
        )
        self.fixture.write_policy({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        candidate = self.fixture.commit("externally hashed but nonblocking mapping gate")

        with self.assertRaisesRegex(assurance.VerificationError, "canonical reviewed workflow bytes"):
            self.fixture.verify(self.base, candidate)

    def test_duplicate_gate_command_on_another_workflow_surface_is_rejected(self) -> None:
        self.fixture.write(
            ".github/workflows/duplicate.yml",
            "name: Duplicate\non: [pull_request]\njobs:\n  duplicate:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: tools/check-mapping.sh\n",
        )
        candidate = self.fixture.commit("duplicate mapping workflow surface")

        with self.assertRaisesRegex(assurance.VerificationError, "exactly one workflow surface"):
            self.fixture.verify(self.base, candidate)

    def test_pinned_gate_script_must_remain_executable(self) -> None:
        mapping = self.fixture.repository / "tools/check-mapping.sh"
        mapping.chmod(0o644)
        candidate = self.fixture.commit("remove mapping gate executable mode")

        with self.assertRaisesRegex(assurance.VerificationError, "executable mode 100755"):
            self.fixture.verify(self.base, candidate)

    def test_local_git_adapter_has_fail_closed_output_cap(self) -> None:
        snapshot = assurance.GitSnapshot(self.fixture.repository, self.base, "fixture")
        with mock.patch.object(assurance, "MAX_LOCAL_GIT_OUTPUT_BYTES", 64):
            with self.assertRaisesRegex(assurance.VerificationError, "output limit"):
                snapshot.read_regular_blob("docs/assurance/MAPPING.md")


class PackageContractTests(unittest.TestCase):
    def test_reference_policy_contains_59_invariants_and_5_omissions(self) -> None:
        policy = assurance.load_policy(PACKAGE_ROOT / "policy.toml")
        self.assertEqual(len(policy.minimum.invariants), 59)
        self.assertEqual(len(policy.minimum.omissions), 5)
        self.assertEqual(
            policy.execution.workflow_sha256,
            "d2efb24c6c1c167c40483e6b1587c16dc9e8e6439a44ecd6b81d9d2557f55d4c",
        )
        self.assertEqual(policy.execution.mapping_job_name, "mapping-contract")
        self.assertEqual(policy.execution.negative_job_name, "negative-registry-contract")

    def test_workflow_uses_pull_request_and_no_privileged_trigger_or_secret(self) -> None:
        workflow = (PACKAGE_ROOT.parent / ".github/workflows/ambush-assurance.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("pull_request:", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertIn("contents: read", workflow)
        self.assertNotIn("secrets.", workflow)
        self.assertNotIn("persist-credentials: true", workflow)
        self.assertIn("CANDIDATE_SHA: ${{ github.event.pull_request.head.sha }}", workflow)
        self.assertNotIn("refs/pull/", workflow)
        self.assertEqual(workflow.count("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"), 3)


if __name__ == "__main__":
    unittest.main()
