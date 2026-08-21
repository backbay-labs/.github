#!/usr/bin/env python3
"""Externally anchored, bytes-only assurance verifier for backbay-labs/ambush.

The verifier trusts only this program, its policy files, and the approved base
commit supplied by the required workflow.  Candidate files are parsed as data;
no candidate program, workflow, hook, action, build script, or test is run.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from typing import Iterable, Mapping, Protocol, Sequence


HEX_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
WORKFLOW_JOB_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
SEMANTIC_ID = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")
MAP_ROW = re.compile(rb"^\|\s*`([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)`\s*\|")
REGULAR_MODES = frozenset({"100644", "100755"})
LOCAL_GIT_TIMEOUT_SECONDS = 15.0
MAX_LOCAL_GIT_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_CANONICAL_WORKFLOW_BYTES = 2 * 1024 * 1024


class VerificationError(RuntimeError):
    """A fail-closed policy or candidate violation."""


@dataclasses.dataclass(frozen=True)
class TreeEntry:
    mode: str
    object_type: str
    object_id: str
    path: str


@dataclasses.dataclass(frozen=True)
class SemanticSets:
    invariants: frozenset[str]
    omissions: frozenset[str]


@dataclasses.dataclass(frozen=True)
class Policy:
    repository: str
    repository_id: int
    artifacts: Mapping[str, str]
    protected_prefixes: tuple[str, ...]
    reserved_check_contexts: tuple[bytes, ...]
    minimum: SemanticSets
    execution: "ExecutionPolicy"
    policy_digest: str


@dataclasses.dataclass(frozen=True)
class ExecutionPolicy:
    workflow_path: str
    canonical_workflow_path: str
    canonical_workflow: bytes
    workflow_sha256: str
    mapping_script_path: str
    mapping_script_sha256: str
    mapping_job_name: str
    mapping_command: str
    mapping_shell: str
    negative_script_path: str
    negative_script_sha256: str
    negative_job_name: str
    negative_command: str
    negative_shell: str


@dataclasses.dataclass(frozen=True)
class Transition:
    transition_id: str
    repository_id: int
    pull_request: int | None
    base_commit: str
    head_commit: str
    policy_digest: str
    expires_at: dt.datetime
    remove_invariants: frozenset[str]
    add_invariants: frozenset[str]
    remove_omissions: frozenset[str]
    add_omissions: frozenset[str]
    reason: str
    review: str


@dataclasses.dataclass(frozen=True)
class Bootstrap:
    bootstrap_id: str
    repository_id: int
    pull_request: int | None
    base_commit: str
    head_commit: str
    policy_digest: str
    expires_at: dt.datetime
    reason: str
    review: str


Authorization = Transition | Bootstrap


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    base: SemanticSets
    candidate: SemanticSets
    added_invariants: frozenset[str]
    added_omissions: frozenset[str]
    authorization_kind: str | None
    authorization_id: str | None
    authorization_expires_at: dt.datetime | None


class Snapshot(Protocol):
    """Immutable byte-reader contract shared by local Git and GitHub APIs."""

    label: str
    revision: str

    def entries(self, paths: Sequence[str]) -> dict[str, TreeEntry]: ...

    def read_regular_blob(self, path: str) -> bytes: ...

    def regular_blob_mode(self, path: str) -> str: ...

    def reject_special_entries(self, prefixes: Sequence[str]) -> None: ...

    def blobs_under(self, prefix: str) -> Iterable[tuple[str, bytes]]: ...


def _fail(message: str) -> VerificationError:
    return VerificationError(message)


def _require_sha(value: str, label: str) -> str:
    if not HEX_SHA.fullmatch(value):
        raise _fail(f"{label} must be a full 40-character hexadecimal commit SHA")
    return value.lower()


def _git_executable() -> str:
    executable = shutil.which("git", path="/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
    if executable is None:
        raise _fail("git was not found in the fixed trusted executable search path")
    return executable


class GitSnapshot:
    """Read immutable Git objects without checking out or executing their bytes."""

    def __init__(self, repository: Path, revision: str, label: str) -> None:
        self.repository = repository.resolve(strict=True)
        self.revision = _require_sha(revision, f"{label} revision")
        self.label = label
        if not self.repository.is_dir():
            raise _fail(f"{label} repository is not a directory: {self.repository}")
        object_type = self._git("cat-file", "-t", self.revision).decode("ascii", "strict").strip()
        if object_type != "commit":
            raise _fail(f"{label} revision is {object_type!r}, not a commit")

    def _git(self, *arguments: str) -> bytes:
        environment = {
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "LC_ALL": "C",
            "LANG": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
        }
        command = [
            _git_executable(),
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.pager=cat",
            "-c",
            "pager.branch=false",
            "-C",
            os.fspath(self.repository),
            *arguments,
        ]
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=environment,
        )
        assert process.stdout is not None and process.stderr is not None
        streams = {process.stdout: bytearray(), process.stderr: bytearray()}
        selector = selectors.DefaultSelector()
        for stream in streams:
            selector.register(stream, selectors.EVENT_READ)
        deadline = time.monotonic() + LOCAL_GIT_TIMEOUT_SECONDS
        total = 0
        failure: VerificationError | None = None
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    failure = _fail(f"{self.label}: trusted git object read exceeded its timeout")
                    break
                events = selector.select(remaining)
                if not events:
                    failure = _fail(f"{self.label}: trusted git object read exceeded its timeout")
                    break
                for key, _ in events:
                    stream = key.fileobj
                    chunk = os.read(stream.fileno(), min(65536, MAX_LOCAL_GIT_OUTPUT_BYTES - total + 1))
                    if not chunk:
                        selector.unregister(stream)
                        continue
                    total += len(chunk)
                    if total > MAX_LOCAL_GIT_OUTPUT_BYTES:
                        failure = _fail(
                            f"{self.label}: trusted git object read exceeded its output limit"
                        )
                        break
                    streams[stream].extend(chunk)
                if failure is not None:
                    break
        finally:
            selector.close()
        if failure is not None:
            process.kill()
            process.stdout.close()
            process.stderr.close()
            process.wait(timeout=1)
            raise failure
        try:
            return_code = process.wait(
                timeout=max(0.001, deadline - time.monotonic())
            )
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.stdout.close()
            process.stderr.close()
            process.wait(timeout=1)
            raise _fail(f"{self.label}: trusted git object read exceeded its timeout") from error
        stdout = bytes(streams[process.stdout])
        stderr = bytes(streams[process.stderr])
        process.stdout.close()
        process.stderr.close()
        if return_code != 0:
            diagnostic = stderr.decode("utf-8", "replace").strip()
            raise _fail(f"{self.label}: trusted git object read failed: {diagnostic}")
        return stdout

    def entries(self, paths: Sequence[str]) -> dict[str, TreeEntry]:
        for path in paths:
            _validate_policy_path(path)
        raw = self._git("ls-tree", "-rz", "--full-tree", self.revision, "--", *paths)
        entries: dict[str, TreeEntry] = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            metadata, separator, raw_path = record.partition(b"\t")
            if not separator:
                raise _fail(f"{self.label}: malformed git ls-tree record")
            try:
                mode, object_type, object_id = metadata.decode("ascii", "strict").split(" ")
                path = raw_path.decode("utf-8", "strict")
            except (UnicodeDecodeError, ValueError) as error:
                raise _fail(f"{self.label}: non-canonical protected tree entry: {error}") from error
            if path in entries:
                raise _fail(f"{self.label}: duplicate protected tree path {path!r}")
            entries[path] = TreeEntry(mode, object_type, object_id, path)
        return entries

    def read_regular_blob(self, path: str) -> bytes:
        entries = self.entries([path])
        entry = entries.get(path)
        if entry is None:
            raise _fail(f"{self.label}: required protected path is missing: {path}")
        if entry.mode == "120000":
            raise _fail(f"{self.label}: protected path is a symlink: {path}")
        if entry.mode == "160000" or entry.object_type == "commit":
            raise _fail(f"{self.label}: protected path is a submodule/gitlink: {path}")
        if entry.mode not in REGULAR_MODES or entry.object_type != "blob":
            raise _fail(
                f"{self.label}: protected path must be a regular blob, got "
                f"mode={entry.mode} type={entry.object_type}: {path}"
            )
        return self._git("cat-file", "blob", entry.object_id)

    def regular_blob_mode(self, path: str) -> str:
        entries = self.entries([path])
        entry = entries.get(path)
        if entry is None or entry.mode not in REGULAR_MODES or entry.object_type != "blob":
            raise _fail(f"{self.label}: protected path is not a regular blob: {path}")
        return entry.mode

    def reject_special_entries(self, prefixes: Sequence[str]) -> None:
        entries = self.entries(prefixes)
        for entry in entries.values():
            if entry.mode == "120000":
                raise _fail(f"{self.label}: symlink is forbidden under protected path: {entry.path}")
            if entry.mode == "160000" or entry.object_type == "commit":
                raise _fail(
                    f"{self.label}: submodule/gitlink is forbidden under protected path: {entry.path}"
                )

    def blobs_under(self, prefix: str) -> Iterable[tuple[str, bytes]]:
        for entry in self.entries([prefix]).values():
            if entry.object_type != "blob" or entry.mode not in REGULAR_MODES:
                continue
            yield entry.path, self._git("cat-file", "blob", entry.object_id)


def _validate_policy_path(path: str) -> None:
    if not path or path.startswith("/") or "\0" in path:
        raise _fail(f"policy contains an unsafe repository path: {path!r}")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise _fail(f"policy contains a non-canonical repository path: {path!r}")


def _load_toml_bytes(contents: bytes, label: str) -> dict[str, object]:
    try:
        return tomllib.loads(contents.decode("utf-8", "strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise _fail(f"{label}: invalid UTF-8 TOML: {error}") from error


def _string_list(value: object, label: str, *, prefix: str | None = None) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _fail(f"{label} must be an array of strings")
    result = tuple(value)
    if len(result) != len(set(result)):
        raise _fail(f"{label} contains duplicate IDs")
    for item in result:
        if not SEMANTIC_ID.fullmatch(item):
            raise _fail(f"{label} contains a malformed semantic ID: {item!r}")
        if prefix is not None and not item.startswith(prefix):
            raise _fail(f"{label} contains an ID without required prefix {prefix!r}: {item!r}")
    return result


def _required_table(document: Mapping[str, object], key: str, label: str) -> Mapping[str, object]:
    value = document.get(key)
    if not isinstance(value, dict):
        raise _fail(f"{label}.{key} must be a TOML table")
    return value


def load_policy(path: Path) -> Policy:
    policy_bytes = path.read_bytes()
    document = _load_toml_bytes(policy_bytes, os.fspath(path))
    if document.get("schema_version") != 1:
        raise _fail("external policy schema_version must equal 1")
    repository = document.get("repository")
    repository_id = document.get("repository_id")
    if not isinstance(repository, str) or not repository:
        raise _fail("external policy repository must be a non-empty string")
    if not isinstance(repository_id, int) or isinstance(repository_id, bool) or repository_id <= 0:
        raise _fail("external policy repository_id must be a positive integer")

    artifact_table = _required_table(document, "artifacts", "policy")
    artifact_names = ("mapping", "universe", "negative_registry", "omissions")
    artifacts: dict[str, str] = {}
    for name in artifact_names:
        value = artifact_table.get(name)
        if not isinstance(value, str):
            raise _fail(f"policy.artifacts.{name} must be a string")
        _validate_policy_path(value)
        artifacts[name] = value
    if len(set(artifacts.values())) != len(artifacts):
        raise _fail("policy artifact paths must be distinct")

    protection = _required_table(document, "protection", "policy")
    prefixes = protection.get("protected_prefixes")
    if not isinstance(prefixes, list) or not all(isinstance(item, str) for item in prefixes):
        raise _fail("policy.protection.protected_prefixes must be an array of strings")
    for prefix in prefixes:
        _validate_policy_path(prefix.rstrip("/"))
    reserved = protection.get("reserved_check_contexts")
    if not isinstance(reserved, list) or not all(isinstance(item, str) and item for item in reserved):
        raise _fail("policy.protection.reserved_check_contexts must be non-empty strings")

    minimum = _required_table(document, "minimum", "policy")
    minimum_invariants = frozenset(_string_list(minimum.get("invariants"), "policy.minimum.invariants"))
    minimum_omissions = frozenset(
        _string_list(minimum.get("omissions"), "policy.minimum.omissions", prefix="OMIT-")
    )
    if minimum_invariants & minimum_omissions:
        raise _fail("external policy invariant and omission ID sets overlap")

    execution_table = _required_table(document, "execution", "policy")

    def execution_string(key: str) -> str:
        value = execution_table.get(key)
        if not isinstance(value, str) or not value:
            raise _fail(f"policy.execution.{key} must be a non-empty string")
        return value

    workflow_path = execution_string("workflow_path")
    canonical_workflow_path = execution_string("canonical_workflow_path")
    mapping_script_path = execution_string("mapping_script_path")
    negative_script_path = execution_string("negative_script_path")
    for execution_path in (workflow_path, mapping_script_path, negative_script_path):
        _validate_policy_path(execution_path)
    if not workflow_path.startswith(".github/workflows/") or not workflow_path.endswith(
        (".yml", ".yaml")
    ):
        raise _fail("policy.execution.workflow_path must be a workflow YAML path")
    if canonical_workflow_path != "canonical/ci.yml":
        raise _fail("policy.execution.canonical_workflow_path must equal 'canonical/ci.yml'")

    workflow_sha256 = execution_string("workflow_sha256")
    mapping_script_sha256 = execution_string("mapping_script_sha256")
    negative_script_sha256 = execution_string("negative_script_sha256")
    for label, digest in (
        ("workflow_sha256", workflow_sha256),
        ("mapping_script_sha256", mapping_script_sha256),
        ("negative_script_sha256", negative_script_sha256),
    ):
        if not HEX_SHA256.fullmatch(digest):
            raise _fail(f"policy.execution.{label} must be a lowercase SHA-256 digest")
    mapping_job_name = execution_string("mapping_job_name")
    negative_job_name = execution_string("negative_job_name")
    mapping_command = execution_string("mapping_command")
    negative_command = execution_string("negative_command")
    mapping_shell = execution_string("mapping_shell")
    negative_shell = execution_string("negative_shell")
    if mapping_job_name == negative_job_name:
        raise _fail("mapping and negative-registry execution jobs must be distinct")
    if not WORKFLOW_JOB_ID.fullmatch(mapping_job_name) or not WORKFLOW_JOB_ID.fullmatch(
        negative_job_name
    ):
        raise _fail("execution job names must also be canonical workflow job IDs")
    if mapping_command != mapping_script_path or negative_command != negative_script_path:
        raise _fail("each externally pinned gate command must be exactly its executable script path")
    canonical_path = path.parent / canonical_workflow_path
    try:
        canonical_metadata = canonical_path.lstat()
    except OSError as error:
        raise _fail("external canonical workflow fixture is unavailable") from error
    if not stat.S_ISREG(canonical_metadata.st_mode):
        raise _fail("external canonical workflow fixture must be a regular file")
    if canonical_metadata.st_size > MAX_CANONICAL_WORKFLOW_BYTES:
        raise _fail("external canonical workflow fixture exceeds its size limit")
    canonical_workflow = canonical_path.read_bytes()
    if len(canonical_workflow) != canonical_metadata.st_size:
        raise _fail("external canonical workflow fixture changed while it was read")
    if hashlib.sha256(canonical_workflow).hexdigest() != workflow_sha256:
        raise _fail("policy workflow_sha256 is not derived from the canonical workflow fixture")
    return Policy(
        repository=repository,
        repository_id=repository_id,
        artifacts=artifacts,
        protected_prefixes=tuple(prefixes),
        reserved_check_contexts=tuple(item.encode("utf-8") for item in reserved),
        minimum=SemanticSets(minimum_invariants, minimum_omissions),
        execution=ExecutionPolicy(
            workflow_path=workflow_path,
            canonical_workflow_path=canonical_workflow_path,
            canonical_workflow=canonical_workflow,
            workflow_sha256=workflow_sha256,
            mapping_script_path=mapping_script_path,
            mapping_script_sha256=mapping_script_sha256,
            mapping_job_name=mapping_job_name,
            mapping_command=mapping_command,
            mapping_shell=mapping_shell,
            negative_script_path=negative_script_path,
            negative_script_sha256=negative_script_sha256,
            negative_job_name=negative_job_name,
            negative_command=negative_command,
            negative_shell=negative_shell,
        ),
        policy_digest=hashlib.sha256(policy_bytes).hexdigest(),
    )


def _utc_timestamp(value: object, label: str) -> dt.datetime:
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as error:
            raise _fail(f"{label} must be an RFC3339 timestamp") from error
    else:
        raise _fail(f"{label} must be an RFC3339 timestamp")
    if parsed.tzinfo is None:
        raise _fail(f"{label} must include a timezone")
    return parsed.astimezone(dt.timezone.utc)


def load_authorizations(path: Path) -> tuple[Authorization, ...]:
    document = _load_toml_bytes(path.read_bytes(), os.fspath(path))
    if document.get("schema_version") != 3:
        raise _fail("authorization policy schema_version must equal 3")
    raw_transitions = document.get("transition", [])
    if not isinstance(raw_transitions, list):
        raise _fail("authorization policy transition must be an array of tables")
    raw_bootstraps = document.get("bootstrap", [])
    if not isinstance(raw_bootstraps, list):
        raise _fail("authorization policy bootstrap must be an array of tables")
    authorizations: list[Authorization] = []
    seen_ids: set[str] = set()
    seen_targets: set[tuple[int, str, str, str]] = set()

    def common_fields(
        raw: dict[str, object], label: str
    ) -> tuple[str, int, int | None, str, str, str, dt.datetime, str, str]:
        authorization_id = raw.get("id")
        repository_id = raw.get("repository_id")
        pull_request = raw.get("pull_request")
        base_commit = raw.get("base_commit")
        head_commit = raw.get("head_commit")
        policy_digest = raw.get("policy_digest")
        reason = raw.get("reason")
        review = raw.get("review")
        if not isinstance(authorization_id, str) or not authorization_id:
            raise _fail(f"{label}.id must be a non-empty string")
        if authorization_id in seen_ids:
            raise _fail(f"duplicate authorization ID: {authorization_id}")
        seen_ids.add(authorization_id)
        if not isinstance(repository_id, int) or isinstance(repository_id, bool) or repository_id <= 0:
            raise _fail(f"{label}.repository_id must be a positive integer")
        if pull_request is not None and (
            not isinstance(pull_request, int)
            or isinstance(pull_request, bool)
            or pull_request <= 0
        ):
            raise _fail(f"{label}.pull_request, when present, must be a positive audit integer")
        if not isinstance(base_commit, str):
            raise _fail(f"{label}.base_commit must be a full commit SHA")
        base_commit = _require_sha(base_commit, f"{label}.base_commit")
        if not isinstance(head_commit, str):
            raise _fail(f"{label}.head_commit must be a full commit SHA")
        head_commit = _require_sha(head_commit, f"{label}.head_commit")
        if not isinstance(policy_digest, str) or not HEX_SHA256.fullmatch(policy_digest):
            raise _fail(f"{label}.policy_digest must be a lowercase SHA-256 digest")
        if not isinstance(reason, str) or not reason.strip():
            raise _fail(f"{label}.reason must be non-empty review prose")
        if not isinstance(review, str) or not review.strip():
            raise _fail(f"{label}.review must name an external review record")
        key = (repository_id, base_commit, head_commit, policy_digest)
        if key in seen_targets:
            raise _fail(
                "multiple authorizations target repository/base/head/policy tuple "
                f"{key}"
            )
        seen_targets.add(key)
        return (
            authorization_id,
            repository_id,
            pull_request,
            base_commit,
            head_commit,
            policy_digest,
            _utc_timestamp(raw.get("expires_at"), f"{label}.expires_at"),
            reason,
            review,
        )

    for index, raw in enumerate(raw_transitions):
        label = f"transition[{index}]"
        if not isinstance(raw, dict):
            raise _fail(f"{label} must be a table")
        (
            transition_id,
            repository_id,
            pull_request,
            base_commit,
            head_commit,
            policy_digest,
            expires_at,
            reason,
            review,
        ) = common_fields(raw, label)
        transition = Transition(
            transition_id=transition_id,
            repository_id=repository_id,
            pull_request=pull_request,
            base_commit=base_commit,
            head_commit=head_commit,
            policy_digest=policy_digest,
            expires_at=expires_at,
            remove_invariants=frozenset(
                _string_list(raw.get("remove_invariants", []), f"{label}.remove_invariants")
            ),
            add_invariants=frozenset(
                _string_list(raw.get("add_invariants", []), f"{label}.add_invariants")
            ),
            remove_omissions=frozenset(
                _string_list(raw.get("remove_omissions", []), f"{label}.remove_omissions", prefix="OMIT-")
            ),
            add_omissions=frozenset(
                _string_list(raw.get("add_omissions", []), f"{label}.add_omissions", prefix="OMIT-")
            ),
            reason=reason,
            review=review,
        )
        if not (transition.remove_invariants or transition.remove_omissions):
            raise _fail(f"{label} authorizes no non-monotonic change")
        if transition.remove_invariants & transition.add_invariants:
            raise _fail(f"{label} removes and adds the same invariant ID")
        if transition.remove_omissions & transition.add_omissions:
            raise _fail(f"{label} removes and adds the same omission ID")
        authorizations.append(transition)

    for index, raw in enumerate(raw_bootstraps):
        label = f"bootstrap[{index}]"
        if not isinstance(raw, dict):
            raise _fail(f"{label} must be a table")
        (
            bootstrap_id,
            repository_id,
            pull_request,
            base_commit,
            head_commit,
            policy_digest,
            expires_at,
            reason,
            review,
        ) = common_fields(raw, label)
        authorizations.append(
            Bootstrap(
                bootstrap_id=bootstrap_id,
                repository_id=repository_id,
                pull_request=pull_request,
                base_commit=base_commit,
                head_commit=head_commit,
                policy_digest=policy_digest,
                expires_at=expires_at,
                reason=reason,
                review=review,
            )
        )
    return tuple(authorizations)


def _ids_from_mapping(contents: bytes, label: str) -> tuple[str, ...]:
    ids = [match.group(1).decode("ascii") for line in contents.splitlines() if (match := MAP_ROW.match(line))]
    if not ids:
        raise _fail(f"{label}: no invariant rows found")
    if len(ids) != len(set(ids)):
        raise _fail(f"{label}: duplicate invariant rows")
    return tuple(ids)


def _ids_from_registry(contents: bytes, label: str) -> tuple[str, ...]:
    document = _load_toml_bytes(contents, label)
    entries = document.get("entry")
    if not isinstance(entries, list) or not entries:
        raise _fail(f"{label}: entry must be a non-empty array of tables")
    ids: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("invariant"), str):
            raise _fail(f"{label}: entry[{index}].invariant must be a string")
        ids.append(entry["invariant"])
    return _string_list(ids, f"{label}.entry.invariant")


def _ids_from_omissions(contents: bytes, label: str) -> tuple[str, ...]:
    document = _load_toml_bytes(contents, label)
    entries = document.get("omission")
    if not isinstance(entries, list):
        raise _fail(f"{label}: omission must be an array of tables")
    ids: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise _fail(f"{label}: omission[{index}].id must be a string")
        ids.append(entry["id"])
    return _string_list(ids, f"{label}.omission.id", prefix="OMIT-")


def _ids_from_universe(contents: bytes, label: str) -> SemanticSets:
    document = _load_toml_bytes(contents, label)
    invariants = _string_list(document.get("required_invariants"), f"{label}.required_invariants")
    omissions = _string_list(
        document.get("required_omissions"), f"{label}.required_omissions", prefix="OMIT-"
    )
    for count_key, actual in (("invariant_count", len(invariants)), ("omission_count", len(omissions))):
        declared = document.get(count_key)
        if declared != actual:
            raise _fail(f"{label}: {count_key} declares {declared!r}, actual count is {actual}")
    return SemanticSets(frozenset(invariants), frozenset(omissions))


def read_semantic_sets(snapshot: Snapshot, policy: Policy) -> SemanticSets:
    snapshot.reject_special_entries(policy.protected_prefixes)
    mapping = frozenset(
        _ids_from_mapping(snapshot.read_regular_blob(policy.artifacts["mapping"]), f"{snapshot.label}: mapping")
    )
    registry = frozenset(
        _ids_from_registry(
            snapshot.read_regular_blob(policy.artifacts["negative_registry"]),
            f"{snapshot.label}: negative registry",
        )
    )
    omissions = frozenset(
        _ids_from_omissions(
            snapshot.read_regular_blob(policy.artifacts["omissions"]), f"{snapshot.label}: omissions"
        )
    )
    universe = _ids_from_universe(
        snapshot.read_regular_blob(policy.artifacts["universe"]), f"{snapshot.label}: universe"
    )
    if mapping != registry:
        raise _fail(
            f"{snapshot.label}: mapping/negative-registry invariant sets differ: "
            f"mapping-only={sorted(mapping - registry)} registry-only={sorted(registry - mapping)}"
        )
    if mapping != universe.invariants:
        raise _fail(
            f"{snapshot.label}: candidate-controlled universe does not match mapped evidence: "
            f"mapping-only={sorted(mapping - universe.invariants)} "
            f"universe-only={sorted(universe.invariants - mapping)}"
        )
    if omissions != universe.omissions:
        raise _fail(
            f"{snapshot.label}: candidate-controlled omission universe does not match omission records: "
            f"records-only={sorted(omissions - universe.omissions)} "
            f"universe-only={sorted(universe.omissions - omissions)}"
        )
    if mapping & omissions:
        raise _fail(f"{snapshot.label}: IDs cannot be both invariants and omissions")
    return SemanticSets(mapping, omissions)


def reject_reserved_check_spoof(snapshot: Snapshot, policy: Policy) -> None:
    for prefix in policy.protected_prefixes:
        if prefix.rstrip("/") != ".github/workflows":
            continue
        for path, contents in snapshot.blobs_under(prefix):
            for context in policy.reserved_check_contexts:
                if context in contents:
                    decoded = context.decode("utf-8", "strict")
                    raise _fail(
                        f"{snapshot.label}: repository-local workflow {path} contains reserved externally "
                        f"anchored check context {decoded!r}"
                    )


def verify_execution_binding(snapshot: Snapshot, policy: Policy) -> None:
    execution = policy.execution
    workflow = snapshot.read_regular_blob(execution.workflow_path)
    if workflow != execution.canonical_workflow:
        raise _fail(
            f"{snapshot.label}: workflow does not match the external canonical reviewed workflow bytes"
        )
    if hashlib.sha256(workflow).hexdigest() != execution.workflow_sha256:
        raise _fail(f"{snapshot.label}: canonical CI workflow SHA-256 does not match")
    pinned = (
        (execution.mapping_script_path, execution.mapping_script_sha256, "mapping script"),
        (execution.negative_script_path, execution.negative_script_sha256, "negative-registry script"),
    )
    contents: dict[str, bytes] = {}
    for path, expected_digest, label in pinned:
        blob = snapshot.read_regular_blob(path)
        actual_digest = hashlib.sha256(blob).hexdigest()
        if actual_digest != expected_digest:
            raise _fail(f"{snapshot.label}: externally pinned {label} SHA-256 does not match")
        contents[path] = blob
    for script_path in (execution.mapping_script_path, execution.negative_script_path):
        if snapshot.regular_blob_mode(script_path) != "100755":
            raise _fail(f"{snapshot.label}: required gate script must have executable mode 100755")

    expected_commands = {
        execution.mapping_command: 0,
        execution.negative_command: 0,
    }
    for _, candidate_workflow in snapshot.blobs_under(".github/workflows"):
        for command in expected_commands:
            command_pattern = rb"(?m)^\s*(?:-\s*)?run:\s*" + re.escape(
                command.encode("utf-8")
            ) + rb"\s*$"
            expected_commands[command] += len(re.findall(command_pattern, candidate_workflow))
    for command, count in expected_commands.items():
        if count != 1:
            raise _fail(
                f"{snapshot.label}: required gate command {command!r} must appear on exactly "
                f"one workflow surface, found {count}"
            )


def _select_transition(
    authorizations: Sequence[Authorization],
    *,
    repository_id: int,
    base_commit: str,
    head_commit: str,
    policy_digest: str,
    now: dt.datetime,
) -> Transition | None:
    matches = [
        transition
        for transition in authorizations
        if isinstance(transition, Transition)
        and transition.repository_id == repository_id
        and transition.base_commit == base_commit
        and transition.head_commit == head_commit
        and transition.policy_digest == policy_digest
    ]
    if len(matches) > 1:
        raise _fail("multiple trusted transitions match this repository/base/head/policy tuple")
    if not matches:
        return None
    transition = matches[0]
    if transition.expires_at <= now:
        raise _fail(f"trusted transition {transition.transition_id!r} expired at {transition.expires_at.isoformat()}")
    return transition


def _select_bootstrap(
    authorizations: Sequence[Authorization],
    *,
    repository_id: int,
    base_commit: str,
    head_commit: str,
    policy_digest: str,
    now: dt.datetime,
) -> Bootstrap | None:
    matches = [
        bootstrap
        for bootstrap in authorizations
        if isinstance(bootstrap, Bootstrap)
        and bootstrap.repository_id == repository_id
        and bootstrap.base_commit == base_commit
        and bootstrap.head_commit == head_commit
        and bootstrap.policy_digest == policy_digest
    ]
    if len(matches) > 1:
        raise _fail("multiple trusted bootstraps match this repository/base/head/policy tuple")
    if not matches:
        return None
    bootstrap = matches[0]
    if bootstrap.expires_at <= now:
        raise _fail(
            f"trusted bootstrap {bootstrap.bootstrap_id!r} expired at "
            f"{bootstrap.expires_at.isoformat()}"
        )
    return bootstrap


def verify_bootstrap_base_absence(snapshot: Snapshot, policy: Policy) -> None:
    """Prove that an exact bootstrap base has no pre-existing semantic ledger."""

    snapshot.reject_special_entries(policy.protected_prefixes)
    semantic_parents = {
        path.rsplit("/", 1)[0] for path in policy.artifacts.values() if "/" in path
    }
    existing_semantic_entries = snapshot.entries(sorted(semantic_parents))
    if existing_semantic_entries:
        raise _fail(
            "bootstrap base contains a partial protected semantic ledger: "
            f"{sorted(existing_semantic_entries)}"
        )
    execution_paths = (
        policy.execution.mapping_script_path,
        policy.execution.negative_script_path,
    )
    existing_execution_entries = snapshot.entries(execution_paths)
    if existing_execution_entries:
        raise _fail(
            "bootstrap base contains a partial protected gate-script surface: "
            f"{sorted(existing_execution_entries)}"
        )


def verify_snapshots(
    *,
    policy: Policy,
    transitions: Sequence[Authorization],
    base: Snapshot,
    candidate: Snapshot,
    repository_id: int,
    pull_request: int,
    now: dt.datetime | None = None,
) -> VerificationResult:
    """Verify two immutable snapshots supplied by a trusted byte reader."""

    if repository_id != policy.repository_id:
        raise _fail(
            f"workflow repository ID {repository_id} does not match trusted policy ID {policy.repository_id}"
        )
    if pull_request <= 0:
        raise _fail("pull request number must be positive")
    now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    bootstrap = _select_bootstrap(
        transitions,
        repository_id=repository_id,
        base_commit=base.revision,
        head_commit=candidate.revision,
        policy_digest=policy.policy_digest,
        now=now,
    )
    candidate_sets = read_semantic_sets(candidate, policy)
    reject_reserved_check_spoof(candidate, policy)
    verify_execution_binding(candidate, policy)

    if bootstrap is not None:
        verify_bootstrap_base_absence(base, policy)
        missing_invariants = policy.minimum.invariants - candidate_sets.invariants
        extra_invariants = candidate_sets.invariants - policy.minimum.invariants
        missing_omissions = policy.minimum.omissions - candidate_sets.omissions
        extra_omissions = candidate_sets.omissions - policy.minimum.omissions
        if missing_invariants or extra_invariants or missing_omissions or extra_omissions:
            raise _fail(
                "bootstrap candidate does not exactly establish the externally reviewed semantic floor: "
                f"missing invariants={sorted(missing_invariants)} "
                f"extra invariants={sorted(extra_invariants)} "
                f"missing omissions={sorted(missing_omissions)} "
                f"extra omissions={sorted(extra_omissions)}"
            )
        empty = SemanticSets(frozenset(), frozenset())
        return VerificationResult(
            empty,
            candidate_sets,
            candidate_sets.invariants,
            candidate_sets.omissions,
            "bootstrap",
            bootstrap.bootstrap_id,
            bootstrap.expires_at,
        )

    base_sets = read_semantic_sets(base, policy)

    missing_minimum_invariants = policy.minimum.invariants - base_sets.invariants
    missing_minimum_omissions = policy.minimum.omissions - base_sets.omissions
    if missing_minimum_invariants or missing_minimum_omissions:
        raise _fail(
            "approved base is below the externally anchored semantic floor: "
            f"missing invariants={sorted(missing_minimum_invariants)} "
            f"missing omissions={sorted(missing_minimum_omissions)}"
        )

    removed_invariants = base_sets.invariants - candidate_sets.invariants
    removed_omissions = base_sets.omissions - candidate_sets.omissions
    added_invariants = candidate_sets.invariants - base_sets.invariants
    added_omissions = candidate_sets.omissions - base_sets.omissions
    transition = _select_transition(
        transitions,
        repository_id=repository_id,
        base_commit=base.revision,
        head_commit=candidate.revision,
        policy_digest=policy.policy_digest,
        now=now,
    )

    if not removed_invariants and not removed_omissions:
        if transition is not None:
            raise _fail(
                f"trusted transition {transition.transition_id!r} is present but this candidate uses no "
                "non-monotonic authorization"
            )
        return VerificationResult(
            base_sets,
            candidate_sets,
            added_invariants,
            added_omissions,
            None,
            None,
            None,
        )

    if transition is None:
        raise _fail(
            "candidate removes or renames base-owned semantic IDs without an external transition: "
            f"removed invariants={sorted(removed_invariants)} "
            f"removed omissions={sorted(removed_omissions)}"
        )
    if removed_invariants != transition.remove_invariants:
        raise _fail(
            f"transition {transition.transition_id!r} invariant removals do not exactly match candidate: "
            f"authorized={sorted(transition.remove_invariants)} actual={sorted(removed_invariants)}"
        )
    if removed_omissions != transition.remove_omissions:
        raise _fail(
            f"transition {transition.transition_id!r} omission removals do not exactly match candidate: "
            f"authorized={sorted(transition.remove_omissions)} actual={sorted(removed_omissions)}"
        )
    missing_authorized_invariants = transition.add_invariants - candidate_sets.invariants
    missing_authorized_omissions = transition.add_omissions - candidate_sets.omissions
    if missing_authorized_invariants or missing_authorized_omissions:
        raise _fail(
            f"transition {transition.transition_id!r} replacement IDs are missing: "
            f"invariants={sorted(missing_authorized_invariants)} "
            f"omissions={sorted(missing_authorized_omissions)}"
        )
    return VerificationResult(
        base_sets,
        candidate_sets,
        added_invariants,
        added_omissions,
        "transition",
        transition.transition_id,
        transition.expires_at,
    )


def verify(
    *,
    policy: Policy,
    transitions: Sequence[Authorization],
    base_repository: Path,
    base_revision: str,
    candidate_repository: Path,
    candidate_revision: str,
    repository_id: int,
    pull_request: int,
    now: dt.datetime | None = None,
) -> VerificationResult:
    base = GitSnapshot(base_repository, base_revision, "base")
    candidate = GitSnapshot(candidate_repository, candidate_revision, "candidate")
    return verify_snapshots(
        policy=policy,
        transitions=transitions,
        base=base,
        candidate=candidate,
        repository_id=repository_id,
        pull_request=pull_request,
        now=now,
    )


def _arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--transitions", type=Path, required=True)
    parser.add_argument("--repository-id", type=int, required=True)
    parser.add_argument("--pull-request", type=int, required=True)
    parser.add_argument("--base-repository", type=Path, required=True)
    parser.add_argument("--base-revision", required=True)
    parser.add_argument("--candidate-repository", type=Path, required=True)
    parser.add_argument("--candidate-revision", required=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _arguments(argv or sys.argv[1:])
    try:
        result = verify(
            policy=load_policy(arguments.policy),
            transitions=load_authorizations(arguments.transitions),
            base_repository=arguments.base_repository,
            base_revision=arguments.base_revision,
            candidate_repository=arguments.candidate_repository,
            candidate_revision=arguments.candidate_revision,
            repository_id=arguments.repository_id,
            pull_request=arguments.pull_request,
        )
    except (OSError, VerificationError) as error:
        print(f"external assurance: FAIL: {error}", file=sys.stderr)
        return 1
    print(
        "external assurance: OK: "
        f"base invariants={len(result.base.invariants)} omissions={len(result.base.omissions)}; "
        f"candidate invariants={len(result.candidate.invariants)} "
        f"omissions={len(result.candidate.omissions)}; "
        f"added invariants={sorted(result.added_invariants)}; "
        f"added omissions={sorted(result.added_omissions)}; "
        f"authorization="
        f"{result.authorization_kind + ':' + result.authorization_id if result.authorization_id else 'none'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
