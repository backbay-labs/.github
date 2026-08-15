#!/usr/bin/env python3
"""Stateless GitHub App webhook service for Ambush external assurance.

Only Python's standard library is used. Candidate Git objects are fetched as
bytes through GitHub's Git database API and parsed as data; no candidate code,
workflow, hook, checkout, archive, or executable is ever run.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

from check import (
    Policy,
    REGULAR_MODES,
    TreeEntry,
    VerificationError,
    _require_sha,
    _validate_policy_path,
    load_policy,
    load_transitions,
    verify_snapshots,
)


REPOSITORY = "backbay-labs/ambush"
REPOSITORY_ID = 1205258890
BASE_REF = "main"
CHECK_NAME = "ambush-external-assurance"
ALLOWED_ACTIONS = frozenset({"opened", "reopened", "synchronize"})
MAX_WEBHOOK_BYTES = 2 * 1024 * 1024
MAX_API_BYTES = 32 * 1024 * 1024
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40}$")


class ServiceError(RuntimeError):
    """Fail-closed request, authentication, or GitHub API error."""


class ApiError(ServiceError):
    def __init__(self, status: int) -> None:
        super().__init__(f"GitHub API request failed closed with HTTP {status}")
        self.status = status


@dataclasses.dataclass(frozen=True)
class Config:
    app_id: int
    webhook_secret: bytes
    private_key_pem: bytes
    api_url: str
    policy_path: Path
    transitions_path: Path
    port: int

    @classmethod
    def from_env(cls) -> "Config":
        package = Path(__file__).resolve().parent
        try:
            app_id = int(os.environ["GITHUB_APP_ID"])
            secret = os.environ["GITHUB_WEBHOOK_SECRET"].encode("utf-8")
            private_key = os.environ["GITHUB_APP_PRIVATE_KEY"].replace("\\n", "\n").encode("ascii")
            port = int(os.environ.get("PORT", "8080"))
        except (KeyError, UnicodeEncodeError, ValueError) as error:
            raise ServiceError(f"invalid required service configuration: {error}") from error
        if app_id <= 0 or not secret or not private_key or not (1 <= port <= 65535):
            raise ServiceError("app ID, webhook secret, private key, and port must be non-empty and valid")
        api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        parsed = urllib.parse.urlparse(api_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
            raise ServiceError("GITHUB_API_URL must be an absolute HTTP(S) origin or base path")
        return cls(
            app_id=app_id,
            webhook_secret=secret,
            private_key_pem=private_key,
            api_url=api_url,
            policy_path=Path(os.environ.get("ASSURANCE_POLICY_PATH", package / "policy.toml")),
            transitions_path=Path(
                os.environ.get("ASSURANCE_TRANSITIONS_PATH", package / "transitions.toml")
            ),
            port=port,
        )


class _DerReader:
    def __init__(self, contents: bytes) -> None:
        self.contents = contents
        self.offset = 0

    def read(self, expected_tag: int) -> bytes:
        if self.offset >= len(self.contents) or self.contents[self.offset] != expected_tag:
            raise ServiceError("unsupported or malformed RSA private key")
        self.offset += 1
        if self.offset >= len(self.contents):
            raise ServiceError("truncated RSA private key")
        first = self.contents[self.offset]
        self.offset += 1
        if first < 0x80:
            length = first
        else:
            length_bytes = first & 0x7F
            if length_bytes == 0 or length_bytes > 4 or self.offset + length_bytes > len(self.contents):
                raise ServiceError("invalid RSA private-key length")
            encoded = self.contents[self.offset : self.offset + length_bytes]
            if encoded[0] == 0:
                raise ServiceError("non-canonical RSA private-key length")
            self.offset += length_bytes
            length = int.from_bytes(encoded, "big")
            if length < 0x80:
                raise ServiceError("non-canonical RSA private-key length")
        end = self.offset + length
        if end > len(self.contents):
            raise ServiceError("truncated RSA private key")
        value = self.contents[self.offset : end]
        self.offset = end
        return value

    def integer(self) -> int:
        encoded = self.read(0x02)
        if not encoded or encoded[0] & 0x80:
            raise ServiceError("invalid RSA private-key integer")
        if len(encoded) > 1 and encoded[0] == 0 and not encoded[1] & 0x80:
            raise ServiceError("non-canonical RSA private-key integer")
        return int.from_bytes(encoded, "big")

    def require_end(self) -> None:
        if self.offset != len(self.contents):
            raise ServiceError("trailing bytes in RSA private key")


def _decode_private_key(pem: bytes) -> tuple[int, int]:
    try:
        text = pem.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise ServiceError("GitHub App private key must be ASCII PEM") from error
    match = re.fullmatch(
        r"-----BEGIN (RSA PRIVATE KEY|PRIVATE KEY)-----\s+([A-Za-z0-9+/=\s]+?)\s+"
        r"-----END \1-----",
        text,
        re.DOTALL,
    )
    if match is None:
        raise ServiceError("GitHub App private key must be unencrypted PKCS#1 or PKCS#8 PEM")
    try:
        der = base64.b64decode("".join(match.group(2).split()), validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ServiceError("GitHub App private key contains invalid base64") from error

    outer = _DerReader(der)
    sequence = outer.read(0x30)
    outer.require_end()
    reader = _DerReader(sequence)
    if match.group(1) == "PRIVATE KEY":
        if reader.integer() != 0:
            raise ServiceError("unsupported PKCS#8 private-key version")
        algorithm = reader.read(0x30)
        if algorithm not in {
            bytes.fromhex("06092a864886f70d010101"),
            bytes.fromhex("06092a864886f70d0101010500"),
        }:
            raise ServiceError("PKCS#8 key is not RSA")
        pkcs1 = reader.read(0x04)
        reader.require_end()
        inner = _DerReader(pkcs1)
        inner_sequence = inner.read(0x30)
        inner.require_end()
        reader = _DerReader(inner_sequence)
    if reader.integer() not in {0, 1}:
        raise ServiceError("unsupported RSA private-key version")
    modulus = reader.integer()
    public_exponent = reader.integer()
    private_exponent = reader.integer()
    if modulus.bit_length() < 2048 or public_exponent < 3 or private_exponent <= 0:
        raise ServiceError("GitHub App RSA private key must be at least 2048 bits")
    return modulus, private_exponent


def _b64url(contents: bytes) -> str:
    return base64.urlsafe_b64encode(contents).rstrip(b"=").decode("ascii")


def create_app_jwt(app_id: int, private_key_pem: bytes, now: int | None = None) -> str:
    issued = int(time.time() if now is None else now)
    header = _b64url(b'{"alg":"RS256","typ":"JWT"}')
    claims = json.dumps(
        {"iat": issued - 60, "exp": issued + 540, "iss": str(app_id)},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    signing_input = f"{header}.{_b64url(claims)}".encode("ascii")
    modulus, private_exponent = _decode_private_key(private_key_pem)
    modulus_bytes = (modulus.bit_length() + 7) // 8
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
        signing_input
    ).digest()
    padding_length = modulus_bytes - len(digest_info) - 3
    if padding_length < 8:
        raise ServiceError("RSA key is too small for RS256")
    encoded = b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), private_exponent, modulus).to_bytes(
        modulus_bytes, "big"
    )
    return f"{signing_input.decode('ascii')}.{_b64url(signature)}"


class GitHubApi:
    def __init__(self, config: Config) -> None:
        self.config = config

    def request_json(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        if not path.startswith("/"):
            raise ServiceError("GitHub API path must be absolute")
        encoded = None
        if body is not None:
            encoded = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        request = urllib.request.Request(
            self.config.api_url + path,
            data=encoded,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "backbay-ambush-external-assurance/1",
                "X-GitHub-Api-Version": "2026-03-10",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read(MAX_API_BYTES + 1)
                status = response.status
        except urllib.error.HTTPError as error:
            error.read(8193)
            raise ApiError(error.code) from error
        except (OSError, TimeoutError) as error:
            raise ServiceError(f"GitHub API transport failed: {error}") from error
        if len(raw) > MAX_API_BYTES:
            raise ServiceError("GitHub API response exceeded the fail-closed size limit")
        if status < 200 or status >= 300:
            raise ApiError(status)
        try:
            document = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ServiceError("GitHub API returned invalid JSON") from error
        if not isinstance(document, dict):
            raise ServiceError("GitHub API returned a non-object JSON response")
        return document

    def installation_token(self, installation_id: int) -> str:
        if installation_id <= 0:
            raise ServiceError("installation ID must be positive")
        jwt = create_app_jwt(self.config.app_id, self.config.private_key_pem)
        response = self.request_json(
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            token=jwt,
            body={
                "repositories": ["ambush"],
                "permissions": {
                    "actions": "read",
                    "checks": "write",
                    "contents": "read",
                    "pull_requests": "read",
                },
            },
        )
        token = response.get("token")
        if not isinstance(token, str) or not token:
            raise ServiceError("GitHub installation token response omitted token")
        return token


class GitHubSnapshot:
    """Immutable Git tree/blob snapshot backed by GitHub's Git database API."""

    def __init__(self, api: GitHubApi, token: str, revision: str, label: str) -> None:
        self.api = api
        self.token = token
        self.revision = _require_sha(revision, f"{label} revision")
        self.label = label
        encoded_repo = "/".join(urllib.parse.quote(part, safe="") for part in REPOSITORY.split("/"))
        commit = api.request_json(
            "GET", f"/repos/{encoded_repo}/git/commits/{self.revision}", token=token
        )
        if commit.get("sha") != self.revision:
            raise VerificationError(f"{label}: GitHub commit response is not bound to requested SHA")
        tree_object = commit.get("tree")
        if not isinstance(tree_object, dict) or not isinstance(tree_object.get("sha"), str):
            raise VerificationError(f"{label}: GitHub commit response omitted tree SHA")
        tree_sha = tree_object["sha"]
        if not HEX_OBJECT_ID.fullmatch(tree_sha):
            raise VerificationError(f"{label}: GitHub commit response has malformed tree SHA")
        response = api.request_json(
            "GET",
            f"/repos/{encoded_repo}/git/trees/{tree_sha}?recursive=1",
            token=token,
        )
        if response.get("sha") != tree_sha:
            raise VerificationError(f"{label}: GitHub tree response is not bound to requested SHA")
        if response.get("truncated") is not False:
            raise VerificationError(f"{label}: GitHub recursive tree is truncated or lacks false marker")
        raw_entries = response.get("tree")
        if not isinstance(raw_entries, list):
            raise VerificationError(f"{label}: GitHub tree response omitted tree array")
        entries: dict[str, TreeEntry] = {}
        for index, raw in enumerate(raw_entries):
            if not isinstance(raw, dict):
                raise VerificationError(f"{label}: tree entry {index} is not an object")
            path = raw.get("path")
            mode = raw.get("mode")
            object_type = raw.get("type")
            object_id = raw.get("sha")
            if not all(isinstance(value, str) for value in (path, mode, object_type, object_id)):
                raise VerificationError(f"{label}: tree entry {index} has invalid fields")
            assert isinstance(path, str) and isinstance(object_id, str)
            _validate_policy_path(path)
            if not HEX_OBJECT_ID.fullmatch(object_id):
                raise VerificationError(f"{label}: tree entry {path!r} has malformed object ID")
            if path in entries:
                raise VerificationError(f"{label}: duplicate tree path {path!r}")
            entries[path] = TreeEntry(str(mode), str(object_type), object_id, path)
        self._entries = entries
        self._blobs: dict[str, bytes] = {}

    def entries(self, paths: Sequence[str]) -> dict[str, TreeEntry]:
        selected: dict[str, TreeEntry] = {}
        for requested in paths:
            canonical = requested.rstrip("/")
            _validate_policy_path(canonical)
            prefix = canonical + "/"
            for path, entry in self._entries.items():
                if path == canonical or path.startswith(prefix):
                    selected[path] = entry
        return selected

    def _blob(self, object_id: str) -> bytes:
        if object_id in self._blobs:
            return self._blobs[object_id]
        encoded_repo = "/".join(urllib.parse.quote(part, safe="") for part in REPOSITORY.split("/"))
        response = self.api.request_json(
            "GET", f"/repos/{encoded_repo}/git/blobs/{object_id}", token=self.token
        )
        if response.get("sha") != object_id:
            raise VerificationError(f"{self.label}: blob response is not bound to requested SHA")
        if response.get("encoding") != "base64" or response.get("truncated") is True:
            raise VerificationError(f"{self.label}: blob {object_id} is truncated or not base64")
        content = response.get("content")
        size = response.get("size")
        if not isinstance(content, str) or not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise VerificationError(f"{self.label}: blob {object_id} response has invalid fields")
        try:
            compact = b"".join(content.encode("ascii").split())
            decoded = base64.b64decode(compact, validate=True)
        except (UnicodeEncodeError, ValueError, base64.binascii.Error) as error:
            raise VerificationError(f"{self.label}: blob {object_id} has invalid base64") from error
        if len(decoded) != size:
            raise VerificationError(
                f"{self.label}: blob {object_id} size mismatch: API={size} decoded={len(decoded)}"
            )
        self._blobs[object_id] = decoded
        return decoded

    def read_regular_blob(self, path: str) -> bytes:
        entry = self._entries.get(path)
        if entry is None:
            raise VerificationError(f"{self.label}: required protected path is missing: {path}")
        if entry.mode == "120000":
            raise VerificationError(f"{self.label}: protected path is a symlink: {path}")
        if entry.mode == "160000" or entry.object_type == "commit":
            raise VerificationError(f"{self.label}: protected path is a submodule/gitlink: {path}")
        if entry.mode not in REGULAR_MODES or entry.object_type != "blob":
            raise VerificationError(
                f"{self.label}: protected path must be a regular blob, got "
                f"mode={entry.mode} type={entry.object_type}: {path}"
            )
        return self._blob(entry.object_id)

    def regular_blob_mode(self, path: str) -> str:
        entry = self._entries.get(path)
        if entry is None or entry.mode not in REGULAR_MODES or entry.object_type != "blob":
            raise VerificationError(f"{self.label}: protected path is not a regular blob: {path}")
        return entry.mode

    def reject_special_entries(self, prefixes: Sequence[str]) -> None:
        for entry in self.entries(prefixes).values():
            if entry.mode == "120000":
                raise VerificationError(
                    f"{self.label}: symlink is forbidden under protected path: {entry.path}"
                )
            if entry.mode == "160000" or entry.object_type == "commit":
                raise VerificationError(
                    f"{self.label}: submodule/gitlink is forbidden under protected path: {entry.path}"
                )

    def blobs_under(self, prefix: str):
        for entry in self.entries([prefix]).values():
            if entry.object_type == "blob" and entry.mode in REGULAR_MODES:
                yield entry.path, self._blob(entry.object_id)


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ServiceError(f"webhook {label} must be an object")
    return value


def _positive_int(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ServiceError(f"webhook {label} must be a positive integer")
    return value


def _string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ServiceError(f"webhook {label} must be a non-empty string")
    return value


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_failure_summary(error: BaseException) -> str:
    """Return a fixed diagnostic category without echoing candidate/API bytes."""

    if isinstance(error, ApiError):
        return f"GitHub API request failed closed (HTTP {error.status})."
    if isinstance(error, VerificationError):
        return "Exact base/head bytes did not satisfy the externally anchored assurance policy."
    return "External assurance service failed closed before it could prove the policy."


class WebhookApplication:
    def __init__(self, config: Config, api: GitHubApi | None = None) -> None:
        self.config = config
        self.api = api or GitHubApi(config)
        self.policy: Policy = load_policy(config.policy_path)
        self.transitions = load_transitions(config.transitions_path)
        if self.policy.repository != REPOSITORY or self.policy.repository_id != REPOSITORY_ID:
            raise ServiceError("trusted policy is not bound to the hard-coded Ambush repository identity")

    def _check_runs_path(self, head_sha: str) -> str:
        query = urllib.parse.urlencode(
            {"check_name": CHECK_NAME, "filter": "all", "per_page": "100"}
        )
        return f"/repos/backbay-labs/ambush/commits/{head_sha}/check-runs?{query}"

    def _find_check(self, token: str, head_sha: str, external_id: str) -> int | None:
        response = self.api.request_json("GET", self._check_runs_path(head_sha), token=token)
        checks = response.get("check_runs")
        if not isinstance(checks, list):
            raise ServiceError("GitHub check-runs response omitted check_runs array")
        matches: list[int] = []
        for check in checks:
            if not isinstance(check, dict):
                raise ServiceError("GitHub check-runs response contains a non-object")
            app = check.get("app")
            check_id = check.get("id")
            if (
                check.get("name") == CHECK_NAME
                and check.get("external_id") == external_id
                and isinstance(app, dict)
                and app.get("id") == self.config.app_id
                and isinstance(check_id, int)
                and not isinstance(check_id, bool)
                and check_id > 0
            ):
                matches.append(check_id)
        if len(matches) > 1:
            raise ServiceError("multiple app-owned check runs share the deterministic external ID")
        return matches[0] if matches else None

    def _start_check(self, token: str, head_sha: str, external_id: str) -> int:
        check_id = self._find_check(token, head_sha, external_id)
        body: dict[str, object] = {
            "name": CHECK_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "started_at": _utc_now(),
            "external_id": external_id,
            "output": {
                "title": "Ambush external assurance is evaluating",
                "summary": "Reading exact base and head Git objects without executing candidate code.",
            },
        }
        if check_id is None:
            response = self.api.request_json(
                "POST", "/repos/backbay-labs/ambush/check-runs", token=token, body=body
            )
            created = response.get("id")
            if not isinstance(created, int) or isinstance(created, bool) or created <= 0:
                raise ServiceError("GitHub create-check response omitted a positive ID")
            return created
        update_body = dict(body)
        del update_body["head_sha"]
        self.api.request_json(
            "PATCH",
            f"/repos/backbay-labs/ambush/check-runs/{check_id}",
            token=token,
            body=update_body,
        )
        return check_id

    def _complete_check(
        self, token: str, check_id: int, head_sha: str, conclusion: str, title: str, summary: str
    ) -> None:
        self.api.request_json(
            "PATCH",
            f"/repos/backbay-labs/ambush/check-runs/{check_id}",
            token=token,
            body={
                "name": CHECK_NAME,
                "status": "completed",
                "conclusion": conclusion,
                "completed_at": _utc_now(),
                "output": {"title": title[:255], "summary": summary[:60000]},
            },
        )

    def _current_pr_matches(
        self, token: str, number: int, event_base: str, event_head: str
    ) -> bool:
        current = self.api.request_json(
            "GET", f"/repos/backbay-labs/ambush/pulls/{number}", token=token
        )
        base = _object(current.get("base"), "current pull_request.base")
        head = _object(current.get("head"), "current pull_request.head")
        base_repo = _object(base.get("repo"), "current pull_request.base.repo")
        current_base = _require_sha(_string(base.get("sha"), "current base.sha"), "current base SHA")
        current_head = _require_sha(_string(head.get("sha"), "current head.sha"), "current head SHA")
        return (
            current.get("state") == "open"
            and base.get("ref") == BASE_REF
            and base_repo.get("id") == REPOSITORY_ID
            and current_base == event_base
            and current_head == event_head
        )

    def _external_id(self, number: int, base_sha: str, head_sha: str) -> str:
        return f"ambush-assurance:{REPOSITORY_ID}:{number}:{base_sha}:{head_sha}"

    def _verify_static(self, token: str, number: int, base_sha: str, head_sha: str):
        base_snapshot = GitHubSnapshot(self.api, token, base_sha, "base")
        head_snapshot = GitHubSnapshot(self.api, token, head_sha, "candidate")
        return verify_snapshots(
            policy=self.policy,
            transitions=self.transitions,
            base=base_snapshot,
            candidate=head_snapshot,
            repository_id=REPOSITORY_ID,
            pull_request=number,
        )

    def _execution_jobs_succeeded(self, token: str, run_id: int) -> None:
        query = urllib.parse.urlencode({"filter": "latest", "per_page": "100"})
        response = self.api.request_json(
            "GET",
            f"/repos/backbay-labs/ambush/actions/runs/{run_id}/jobs?{query}",
            token=token,
        )
        jobs = response.get("jobs")
        total = response.get("total_count")
        if (
            not isinstance(jobs, list)
            or not isinstance(total, int)
            or isinstance(total, bool)
            or total != len(jobs)
            or total > 100
        ):
            raise VerificationError("workflow-run job inventory is missing, paginated, or malformed")
        required = (
            (self.policy.execution.mapping_job_name, "mapping"),
            (self.policy.execution.negative_job_name, "negative-registry"),
        )
        for name, label in required:
            matches = [job for job in jobs if isinstance(job, dict) and job.get("name") == name]
            if len(matches) != 1:
                raise VerificationError(
                    f"workflow run must contain exactly one externally pinned {label} job"
                )
            job = matches[0]
            if job.get("status") != "completed" or job.get("conclusion") != "success":
                raise VerificationError(
                    f"externally pinned {label} job was skipped, incomplete, or unsuccessful"
                )

    def _handle_pull_request(self, root: dict[str, object]) -> tuple[int, dict[str, object]]:
        action = _string(root.get("action"), "action")
        if action not in ALLOWED_ACTIONS:
            return 202, {"status": "ignored", "reason": "action"}
        repository = _object(root.get("repository"), "repository")
        if repository.get("id") != REPOSITORY_ID or repository.get("full_name") != REPOSITORY:
            return 202, {"status": "ignored", "reason": "repository"}
        number = _positive_int(root.get("number"), "number")
        pull_request = _object(root.get("pull_request"), "pull_request")
        base = _object(pull_request.get("base"), "pull_request.base")
        head = _object(pull_request.get("head"), "pull_request.head")
        base_repo = _object(base.get("repo"), "pull_request.base.repo")
        if base.get("ref") != BASE_REF or base_repo.get("id") != REPOSITORY_ID:
            return 202, {"status": "ignored", "reason": "base"}
        base_sha = _require_sha(_string(base.get("sha"), "base.sha"), "event base SHA")
        head_sha = _require_sha(_string(head.get("sha"), "head.sha"), "event head SHA")
        installation = _object(root.get("installation"), "installation")
        installation_id = _positive_int(installation.get("id"), "installation.id")

        try:
            token = self.api.installation_token(installation_id)
            if not self._current_pr_matches(token, number, base_sha, head_sha):
                return 202, {"status": "ignored", "reason": "stale-or-closed"}
            external_id = self._external_id(number, base_sha, head_sha)
            check_id = self._start_check(token, head_sha, external_id)
        except (ServiceError, VerificationError, OSError) as error:
            return 503, {"error": _safe_failure_summary(error)}

        try:
            result = self._verify_static(token, number, base_sha, head_sha)
            summary = (
                f"Static proof passed: base {len(result.base.invariants)} invariants and "
                f"{len(result.base.omissions)} omissions; head "
                f"{len(result.candidate.invariants)} invariants and "
                f"{len(result.candidate.omissions)} omissions. Waiting for the exact pinned "
                "pull_request workflow run and both required jobs."
            )
            self.api.request_json(
                "PATCH",
                f"/repos/backbay-labs/ambush/check-runs/{check_id}",
                token=token,
                body={
                    "name": CHECK_NAME,
                    "status": "in_progress",
                    "output": {
                        "title": "Static assurance passed; execution evidence pending",
                        "summary": summary,
                    },
                },
            )
            return 200, {"status": "in_progress", "head_sha": head_sha}
        except (ServiceError, VerificationError, OSError) as error:
            try:
                self._complete_check(
                    token,
                    check_id,
                    head_sha,
                    "failure",
                    "Ambush external assurance failed closed",
                    _safe_failure_summary(error),
                )
            except (ServiceError, VerificationError, OSError) as report_error:
                return 503, {"error": _safe_failure_summary(report_error)}
            return 200, {"status": "completed", "conclusion": "failure", "head_sha": head_sha}

    def _handle_workflow_run(self, root: dict[str, object]) -> tuple[int, dict[str, object]]:
        if root.get("action") != "completed":
            return 202, {"status": "ignored", "reason": "action"}
        repository = _object(root.get("repository"), "repository")
        if repository.get("id") != REPOSITORY_ID or repository.get("full_name") != REPOSITORY:
            return 202, {"status": "ignored", "reason": "repository"}
        run = _object(root.get("workflow_run"), "workflow_run")
        if run.get("path") != self.policy.execution.workflow_path:
            return 202, {"status": "ignored", "reason": "workflow-path"}
        if run.get("event") != "pull_request":
            return 202, {"status": "ignored", "reason": "run-event"}
        if run.get("status") != "completed":
            return 400, {"error": "completed workflow_run delivery has non-completed status"}
        run_id = _positive_int(run.get("id"), "workflow_run.id")
        head_sha = _require_sha(
            _string(run.get("head_sha"), "workflow_run.head_sha"), "workflow run head SHA"
        )
        pull_requests = run.get("pull_requests")
        if not isinstance(pull_requests, list) or len(pull_requests) != 1:
            return 202, {"status": "ignored", "reason": "ambiguous-pull-request"}
        run_pr = _object(pull_requests[0], "workflow_run.pull_requests[0]")
        number = _positive_int(run_pr.get("number"), "workflow_run pull request number")
        base = _object(run_pr.get("base"), "workflow_run pull request base")
        head = _object(run_pr.get("head"), "workflow_run pull request head")
        base_repo = _object(base.get("repo"), "workflow_run pull request base.repo")
        if base.get("ref") != BASE_REF or base_repo.get("id") != REPOSITORY_ID:
            return 202, {"status": "ignored", "reason": "base"}
        base_sha = _require_sha(_string(base.get("sha"), "workflow_run base.sha"), "run base SHA")
        pr_head_sha = _require_sha(
            _string(head.get("sha"), "workflow_run pull request head.sha"), "run PR head SHA"
        )
        if pr_head_sha != head_sha:
            return 202, {"status": "ignored", "reason": "head-binding"}
        installation = _object(root.get("installation"), "installation")
        installation_id = _positive_int(installation.get("id"), "installation.id")

        try:
            token = self.api.installation_token(installation_id)
            if not self._current_pr_matches(token, number, base_sha, head_sha):
                return 202, {"status": "ignored", "reason": "stale-or-closed"}
            external_id = self._external_id(number, base_sha, head_sha)
            check_id = self._find_check(token, head_sha, external_id)
            if check_id is None:
                return 202, {"status": "ignored", "reason": "static-check-missing"}
        except (ServiceError, VerificationError, OSError) as error:
            return 503, {"error": _safe_failure_summary(error)}

        conclusion = run.get("conclusion")
        if conclusion != "success":
            try:
                self._complete_check(
                    token,
                    check_id,
                    head_sha,
                    "failure",
                    "Pinned CI workflow did not succeed",
                    "The exact pull_request workflow run failed, was cancelled, or was skipped.",
                )
            except (ServiceError, VerificationError, OSError) as error:
                return 503, {"error": _safe_failure_summary(error)}
            return 200, {"status": "completed", "conclusion": "failure", "head_sha": head_sha}

        try:
            self._execution_jobs_succeeded(token, run_id)
            result = self._verify_static(token, number, base_sha, head_sha)
            summary = (
                "Exact pinned pull_request workflow and both distinct required jobs succeeded. "
                f"Static proof revalidated {len(result.candidate.invariants)} invariants and "
                f"{len(result.candidate.omissions)} omissions on the exact head."
            )
            self._complete_check(
                token,
                check_id,
                head_sha,
                "success",
                "Ambush external assurance passed",
                summary,
            )
            return 200, {"status": "completed", "conclusion": "success", "head_sha": head_sha}
        except (ServiceError, VerificationError, OSError) as error:
            try:
                self._complete_check(
                    token,
                    check_id,
                    head_sha,
                    "failure",
                    "Ambush external assurance failed closed",
                    _safe_failure_summary(error),
                )
            except (ServiceError, VerificationError, OSError) as report_error:
                return 503, {"error": _safe_failure_summary(report_error)}
            return 200, {"status": "completed", "conclusion": "failure", "head_sha": head_sha}

    def handle_webhook(self, headers: Mapping[str, str], body: bytes) -> tuple[int, dict[str, object]]:
        signature = headers.get("x-hub-signature-256", "")
        expected = "sha256=" + hmac.new(self.config.webhook_secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return 401, {"error": "invalid webhook signature"}
        if len(body) > MAX_WEBHOOK_BYTES:
            return 413, {"error": "webhook payload too large"}
        event = headers.get("x-github-event", "")
        delivery = headers.get("x-github-delivery", "")
        if event not in {"pull_request", "workflow_run"}:
            return 202, {"status": "ignored", "reason": "event"}
        if not delivery or len(delivery) > 200:
            return 400, {"error": "missing or invalid delivery ID"}
        try:
            payload = json.loads(body)
            root = _object(payload, "payload")
            if event == "pull_request":
                return self._handle_pull_request(root)
            return self._handle_workflow_run(root)
        except (ServiceError, VerificationError, UnicodeDecodeError, json.JSONDecodeError) as error:
            return 400, {"error": str(error)}


class _Handler(BaseHTTPRequestHandler):
    server_version = "AmbushAssurance/1"

    @property
    def application(self) -> WebhookApplication:
        return self.server.application  # type: ignore[attr-defined,no-any-return]

    def _send(self, status: int, document: Mapping[str, object]) -> None:
        encoded = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/webhook":
            self._send(404, {"error": "not found"})
            return
        if self.headers.get("Transfer-Encoding"):
            self._send(400, {"error": "transfer encoding is not accepted"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(400, {"error": "invalid content length"})
            return
        if length < 0 or length > MAX_WEBHOOK_BYTES:
            self._send(413, {"error": "webhook payload too large"})
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self._send(400, {"error": "truncated request body"})
            return
        headers = {key.lower(): value for key, value in self.headers.items()}
        status, document = self.application.handle_webhook(headers, body)
        self._send(status, document)

    def log_message(self, format_string: str, *arguments: object) -> None:
        sys.stderr.write(
            "%s - - [%s] %s\n"
            % (self.address_string(), self.log_date_time_string(), format_string % arguments)
        )


def main() -> int:
    try:
        config = Config.from_env()
        application = WebhookApplication(config)
    except (OSError, ServiceError, VerificationError) as error:
        print(f"ambush assurance service configuration failed: {error}", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("0.0.0.0", config.port), _Handler)
    server.application = application  # type: ignore[attr-defined]
    print(f"ambush assurance service listening on port {config.port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
