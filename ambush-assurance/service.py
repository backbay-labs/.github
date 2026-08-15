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
import socket
import sys
import threading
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
    verify_execution_binding,
    verify_snapshots,
)
from generation import CHECK_NAME_PREFIX, GenerationError, generation_digest


REPOSITORY = "backbay-labs/ambush"
REPOSITORY_ID = 1205258890
BASE_REF = "main"
CHECK_NAME = CHECK_NAME_PREFIX
ALLOWED_ACTIONS = frozenset({"opened", "reopened", "synchronize"})
MAX_WEBHOOK_BYTES = 2 * 1024 * 1024
MAX_API_BYTES = 32 * 1024 * 1024
MAX_API_PAGES = 1000
MAX_GITHUB_API_CALLS = 512
MAX_GITHUB_RESPONSE_BYTES = 128 * 1024 * 1024
MAX_GITHUB_TREE_ENTRIES = 200_000
MAX_GITHUB_BLOBS = 2048
MAX_GITHUB_DECODED_BLOB_BYTES = 64 * 1024 * 1024
MAX_GITHUB_WORK_SECONDS = 50.0
MAX_CHECK_WRITES = 32
MAX_CHECK_WRITE_RESPONSE_BYTES = 256 * 1024
MIN_TRANSITION_WRITE_TTL_SECONDS = 20.0
MAX_CONCURRENT_REQUESTS = 8
CONNECTION_QUEUE_SIZE = 32
HEADER_TIMEOUT_SECONDS = 3.0
BODY_TIMEOUT_SECONDS = 5.0
WRITE_TIMEOUT_SECONDS = 5.0
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40}$")


class ServiceError(RuntimeError):
    """Fail-closed request, authentication, or GitHub API error."""


class ApiError(ServiceError):
    def __init__(self, status: int) -> None:
        super().__init__(f"GitHub API request failed closed with HTTP {status}")
        self.status = status


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        request: urllib.request.Request,
        file_pointer: object,
        code: int,
        message: str,
        headers: object,
        new_url: str,
    ) -> None:
        return None


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ServiceError("GitHub API URL has an invalid port") from error
    if not parsed.scheme or parsed.hostname is None:
        raise ServiceError("GitHub API URL has no origin")
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return parsed.scheme.lower(), parsed.hostname.lower(), port


@dataclasses.dataclass
class GitHubWorkBudget:
    """One webhook's aggregate, fail-closed GitHub work allowance."""

    deadline: float
    max_api_calls: int
    max_response_bytes: int
    max_tree_entries: int
    max_blobs: int
    max_decoded_blob_bytes: int
    api_calls: int = 0
    response_bytes: int = 0
    tree_entries: int = 0
    blobs: int = 0
    decoded_blob_bytes: int = 0

    @classmethod
    def start(cls) -> "GitHubWorkBudget":
        return cls(
            deadline=time.monotonic() + MAX_GITHUB_WORK_SECONDS,
            max_api_calls=MAX_GITHUB_API_CALLS,
            max_response_bytes=MAX_GITHUB_RESPONSE_BYTES,
            max_tree_entries=MAX_GITHUB_TREE_ENTRIES,
            max_blobs=MAX_GITHUB_BLOBS,
            max_decoded_blob_bytes=MAX_GITHUB_DECODED_BLOB_BYTES,
        )

    def check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise ServiceError("request-scoped GitHub work deadline was exhausted")

    def timeout(self, maximum: float = 20.0) -> float:
        self.check_deadline()
        return max(0.001, min(maximum, self.deadline - time.monotonic()))

    def _consume(self, field: str, maximum: int, amount: int, label: str) -> None:
        if amount < 0:
            raise ServiceError("request-scoped GitHub work accounting was invalid")
        self.check_deadline()
        updated = int(getattr(self, field)) + amount
        if updated > maximum:
            raise ServiceError(f"request-scoped GitHub {label} budget was exhausted")
        setattr(self, field, updated)

    def consume_api_call(self) -> None:
        self._consume("api_calls", self.max_api_calls, 1, "API-call")

    def consume_response_bytes(self, amount: int) -> None:
        self._consume("response_bytes", self.max_response_bytes, amount, "response-byte")

    def consume_tree_entries(self, amount: int) -> None:
        self._consume("tree_entries", self.max_tree_entries, amount, "tree-entry")

    def consume_blob(self, decoded_bytes: int) -> None:
        self._consume("blobs", self.max_blobs, 1, "blob-count")
        self._consume(
            "decoded_blob_bytes",
            self.max_decoded_blob_bytes,
            decoded_bytes,
            "decoded-blob-byte",
        )

    def reserve_check_writes(self, count: int) -> None:
        if count < 0 or count > MAX_CHECK_WRITES:
            raise ServiceError("required-check convergence exceeds the bounded write limit")
        self._consume("api_calls", self.max_api_calls, count, "API-call")
        self._consume(
            "response_bytes",
            self.max_response_bytes,
            count * MAX_CHECK_WRITE_RESPONSE_BYTES,
            "response-byte",
        )


@dataclasses.dataclass(frozen=True)
class Config:
    app_id: int
    webhook_secret: bytes
    private_key_pem: bytes
    api_url: str
    policy_path: Path
    transitions_path: Path
    port: int
    allow_insecure_loopback: bool = False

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
        allow_insecure_loopback = (
            os.environ.get("ASSURANCE_ALLOW_INSECURE_LOOPBACK_TESTS", "") == "1"
        )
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
            allow_insecure_loopback=allow_insecure_loopback,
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
        parsed = urllib.parse.urlparse(config.api_url)
        valid_origin = (
            bool(parsed.netloc)
            and parsed.username is None
            and parsed.password is None
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
        loopback = parsed.hostname in {"127.0.0.1", "::1", "localhost"}
        if not valid_origin or not (
            parsed.scheme == "https"
            or (parsed.scheme == "http" and config.allow_insecure_loopback and loopback)
        ):
            raise ServiceError(
                "GITHUB_API_URL must use HTTPS; HTTP is allowed only for explicit loopback tests"
            )
        self._api_url = config.api_url.rstrip("/")
        self._origin = _url_origin(self._api_url)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _RejectRedirects(),
        )

    def request_value(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: Mapping[str, object] | None = None,
        budget: GitHubWorkBudget | None = None,
        prebudgeted: bool = False,
        response_limit: int | None = None,
    ) -> object:
        if not path.startswith("/") or path.startswith("//"):
            raise ServiceError("GitHub API path must be an absolute origin-relative path")
        encoded = None
        if body is not None:
            encoded = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        actual_response_limit = MAX_API_BYTES if response_limit is None else response_limit
        if actual_response_limit <= 0 or actual_response_limit > MAX_API_BYTES:
            raise ServiceError("GitHub API response limit is invalid")
        if budget is not None:
            budget.check_deadline()
            if not prebudgeted:
                budget.consume_api_call()
        request_url = self._api_url + path
        if _url_origin(request_url) != self._origin:
            raise ServiceError("GitHub API request escaped the configured origin")
        request = urllib.request.Request(
            request_url,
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
            timeout = budget.timeout() if budget is not None else 20
            with self._opener.open(request, timeout=timeout) as response:
                raw = response.read(actual_response_limit + 1)
                status = response.status
                final_url = response.geturl()
        except urllib.error.HTTPError as error:
            raw_error = error.read(min(actual_response_limit, 8192) + 1)
            if budget is not None and not prebudgeted:
                budget.consume_response_bytes(len(raw_error))
            if 300 <= error.code < 400:
                raise ServiceError("GitHub API redirect was rejected") from error
            raise ApiError(error.code) from error
        except (OSError, TimeoutError) as error:
            raise ServiceError(f"GitHub API transport failed: {error}") from error
        if len(raw) > actual_response_limit:
            raise ServiceError("GitHub API response exceeded the fail-closed size limit")
        if budget is not None and not prebudgeted:
            budget.consume_response_bytes(len(raw))
        if _url_origin(final_url) != self._origin:
            raise ServiceError("GitHub API response origin did not match the configured origin")
        if status < 200 or status >= 300:
            raise ApiError(status)
        try:
            document = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ServiceError("GitHub API returned invalid JSON") from error
        if budget is not None and not prebudgeted:
            budget.check_deadline()
        return document

    def request_json(
        self,
        method: str,
        path: str,
        *,
        token: str,
        body: Mapping[str, object] | None = None,
        budget: GitHubWorkBudget | None = None,
        prebudgeted: bool = False,
        response_limit: int | None = None,
    ) -> dict[str, object]:
        document = self.request_value(
            method,
            path,
            token=token,
            body=body,
            budget=budget,
            prebudgeted=prebudgeted,
            response_limit=response_limit,
        )
        if not isinstance(document, dict):
            raise ServiceError("GitHub API returned a non-object JSON response")
        return document

    def request_list(
        self, path: str, *, token: str, budget: GitHubWorkBudget
    ) -> list[object]:
        document = self.request_value("GET", path, token=token, budget=budget)
        if not isinstance(document, list):
            raise ServiceError("GitHub API returned a non-array JSON response")
        return document

    def installation_token(self, installation_id: int, budget: GitHubWorkBudget) -> str:
        if installation_id <= 0:
            raise ServiceError("installation ID must be positive")
        jwt = create_app_jwt(self.config.app_id, self.config.private_key_pem)
        response = self.request_json(
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            token=jwt,
            budget=budget,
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

    def __init__(
        self,
        api: GitHubApi,
        token: str,
        revision: str,
        label: str,
        budget: GitHubWorkBudget,
    ) -> None:
        self.api = api
        self.token = token
        self.budget = budget
        self.revision = _require_sha(revision, f"{label} revision")
        self.label = label
        encoded_repo = "/".join(urllib.parse.quote(part, safe="") for part in REPOSITORY.split("/"))
        commit = api.request_json(
            "GET",
            f"/repos/{encoded_repo}/git/commits/{self.revision}",
            token=token,
            budget=budget,
        )
        if commit.get("sha") != self.revision:
            raise VerificationError(f"{label}: GitHub commit response is not bound to requested SHA")
        raw_parents = commit.get("parents")
        if not isinstance(raw_parents, list):
            raise VerificationError(f"{label}: GitHub commit response omitted parent array")
        parents: list[str] = []
        for index, raw_parent in enumerate(raw_parents):
            if not isinstance(raw_parent, dict) or not isinstance(raw_parent.get("sha"), str):
                raise VerificationError(f"{label}: GitHub commit parent {index} is malformed")
            parents.append(_require_sha(raw_parent["sha"], f"{label} parent {index} SHA"))
        self.parents = tuple(parents)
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
            budget=budget,
        )
        if response.get("sha") != tree_sha:
            raise VerificationError(f"{label}: GitHub tree response is not bound to requested SHA")
        if response.get("truncated") is not False:
            raise VerificationError(f"{label}: GitHub recursive tree is truncated or lacks false marker")
        raw_entries = response.get("tree")
        if not isinstance(raw_entries, list):
            raise VerificationError(f"{label}: GitHub tree response omitted tree array")
        budget.consume_tree_entries(len(raw_entries))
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
            "GET",
            f"/repos/{encoded_repo}/git/blobs/{object_id}",
            token=self.token,
            budget=self.budget,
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
        self.budget.consume_blob(len(decoded))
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


@dataclasses.dataclass(frozen=True)
class PullRequestIdentity:
    number: int
    base_sha: str
    head_sha: str
    merge_sha: str
    head_ref: str
    head_repository_id: int
    head_owner: str


class WebhookApplication:
    def __init__(self, config: Config, api: GitHubApi | None = None) -> None:
        self.config = config
        self.ready = False
        _decode_private_key(config.private_key_pem)
        startup_jwt = create_app_jwt(config.app_id, config.private_key_pem)
        if len(startup_jwt.split(".")) != 3:
            raise ServiceError("GitHub App private key did not produce a valid JWT shape")
        self.api = api or GitHubApi(config)
        self.policy: Policy = load_policy(config.policy_path)
        self.transitions = load_transitions(config.transitions_path)
        if self.policy.repository != REPOSITORY or self.policy.repository_id != REPOSITORY_ID:
            raise ServiceError("trusted policy is not bound to the hard-coded Ambush repository identity")
        try:
            self.generation_digest = generation_digest(
                policy_path=config.policy_path,
                transitions_path=config.transitions_path,
            )
        except GenerationError as error:
            raise ServiceError(str(error)) from error
        self.check_name = f"{CHECK_NAME_PREFIX} / g-{self.generation_digest}"
        app_identity = self.api.request_json(
            "GET",
            "/app",
            token=startup_jwt,
            budget=GitHubWorkBudget.start(),
        )
        if app_identity.get("id") != config.app_id:
            raise ServiceError("GitHub App identity did not match GITHUB_APP_ID")
        self.ready = True

    def _check_runs_path(self, head_sha: str, page: int) -> str:
        query = urllib.parse.urlencode(
            {
                "check_name": self.check_name,
                "filter": "all",
                "per_page": "100",
                "page": str(page),
            }
        )
        return f"/repos/backbay-labs/ambush/commits/{head_sha}/check-runs?{query}"

    def _list_checks(
        self,
        token: str,
        head_sha: str,
        external_id: str,
        budget: GitHubWorkBudget,
    ) -> list[dict[str, object]]:
        all_checks: list[dict[str, object]] = []
        total: int | None = None
        page = 1
        seen_ids: set[int] = set()
        while total is None or len(all_checks) < total:
            if page > MAX_API_PAGES:
                raise ServiceError("GitHub check-runs pagination exceeded the safety limit")
            response = self.api.request_json(
                "GET",
                self._check_runs_path(head_sha, page),
                token=token,
                budget=budget,
            )
            page_total = response.get("total_count")
            checks = response.get("check_runs")
            if (
                not isinstance(page_total, int)
                or isinstance(page_total, bool)
                or page_total < 0
                or not isinstance(checks, list)
                or len(checks) > 100
            ):
                raise ServiceError("GitHub check-runs inventory is malformed")
            if total is None:
                total = page_total
            elif page_total != total:
                raise ServiceError("GitHub check-runs total_count changed during pagination")
            if not checks and len(all_checks) < total:
                raise ServiceError("GitHub check-runs pagination ended before total_count")
            for check in checks:
                if not isinstance(check, dict):
                    raise ServiceError("GitHub check-runs response contains a non-object")
                check_id = check.get("id")
                if (
                    not isinstance(check_id, int)
                    or isinstance(check_id, bool)
                    or check_id <= 0
                    or check_id in seen_ids
                ):
                    raise ServiceError("GitHub check-runs response contains an invalid duplicate ID")
                seen_ids.add(check_id)
                all_checks.append(check)
            if len(all_checks) > total:
                raise ServiceError("GitHub check-runs pages exceeded total_count")
            page += 1
        if total is None or len(all_checks) != total:
            raise ServiceError("GitHub check-runs inventory did not match total_count")

        matches: list[dict[str, object]] = []
        for check in all_checks:
            if not isinstance(check, dict):
                raise ServiceError("GitHub check-runs response contains a non-object")
            app = check.get("app")
            if (
                check.get("name") == self.check_name
                and check.get("external_id") == external_id
                and isinstance(app, dict)
                and app.get("id") == self.config.app_id
            ):
                matches.append(check)
        return matches

    def _success_body(self, summary: str, *, head_sha: str | None = None, external_id: str | None = None) -> dict[str, object]:
        body: dict[str, object] = {
            "name": self.check_name,
            "status": "completed",
            "conclusion": "success",
            "completed_at": _utc_now(),
            "output": {
                "title": "Ambush external assurance passed",
                "summary": summary[:60000],
            },
        }
        if head_sha is not None:
            body["head_sha"] = head_sha
        if external_id is not None:
            body["external_id"] = external_id
        return body

    def _publish_success(
        self,
        token: str,
        head_sha: str,
        external_id: str,
        summary: str,
        budget: GitHubWorkBudget,
        transition_expires_at: dt.datetime | None,
    ) -> None:
        matches = self._list_checks(token, head_sha, external_id, budget)
        if not matches:
            budget.reserve_check_writes(1)
            self._require_transition_write_window(transition_expires_at, budget)
            response = self.api.request_json(
                "POST",
                "/repos/backbay-labs/ambush/check-runs",
                token=token,
                body=self._success_body(summary, head_sha=head_sha, external_id=external_id),
                budget=budget,
                prebudgeted=True,
                response_limit=MAX_CHECK_WRITE_RESPONSE_BYTES,
            )
            created = response.get("id")
            if not isinstance(created, int) or isinstance(created, bool) or created <= 0:
                raise ServiceError("GitHub create-check response omitted a positive ID")
            return
        pending = [
            check
            for check in matches
            if check.get("status") != "completed" or check.get("conclusion") != "success"
        ]
        budget.reserve_check_writes(len(pending))
        for check in pending:
            self._require_transition_write_window(transition_expires_at, budget)
            check_id = _positive_int(check.get("id"), "check_run.id")
            self.api.request_json(
                "PATCH",
                f"/repos/backbay-labs/ambush/check-runs/{check_id}",
                token=token,
                body=self._success_body(summary),
                budget=budget,
                prebudgeted=True,
                response_limit=MAX_CHECK_WRITE_RESPONSE_BYTES,
            )

    def _require_transition_write_window(
        self,
        transition_expires_at: dt.datetime | None,
        budget: GitHubWorkBudget,
    ) -> None:
        if transition_expires_at is None:
            return
        now = dt.datetime.now(dt.timezone.utc)
        remaining_ttl = (transition_expires_at - now).total_seconds()
        bounded_write_seconds = budget.timeout(MIN_TRANSITION_WRITE_TTL_SECONDS)
        if remaining_ttl <= bounded_write_seconds:
            raise VerificationError(
                "trusted transition lacks enough unexpired TTL to issue the required check"
            )

    def _pull_request(
        self, token: str, number: int, budget: GitHubWorkBudget
    ) -> PullRequestIdentity:
        current = self.api.request_json(
            "GET",
            f"/repos/backbay-labs/ambush/pulls/{number}",
            token=token,
            budget=budget,
        )
        if current.get("state") != "open":
            raise VerificationError("pull request is not open")
        base = _object(current.get("base"), "current pull_request.base")
        head = _object(current.get("head"), "current pull_request.head")
        base_repo = _object(base.get("repo"), "current pull_request.base.repo")
        head_repo = _object(head.get("repo"), "current pull_request.head.repo")
        head_owner = _object(head_repo.get("owner"), "current pull_request.head.repo.owner")
        if base.get("ref") != BASE_REF or base_repo.get("id") != REPOSITORY_ID:
            raise VerificationError("pull request base is not the protected Ambush main branch")
        return PullRequestIdentity(
            number=number,
            base_sha=_require_sha(_string(base.get("sha"), "current base.sha"), "current base SHA"),
            head_sha=_require_sha(_string(head.get("sha"), "current head.sha"), "current head SHA"),
            merge_sha=_require_sha(
                _string(current.get("merge_commit_sha"), "current merge_commit_sha"),
                "current test merge SHA",
            ),
            head_ref=_string(head.get("ref"), "current head.ref"),
            head_repository_id=_positive_int(head_repo.get("id"), "current head.repo.id"),
            head_owner=_string(head_owner.get("login"), "current head.repo.owner.login"),
        )

    def _external_id(self, base_sha: str, head_sha: str) -> str:
        return (
            f"ambush-assurance:v3:{REPOSITORY_ID}:{base_sha}:{head_sha}:"
            f"{self.generation_digest}"
        )

    def _verify_context(
        self, token: str, pull_request: PullRequestIdentity, budget: GitHubWorkBudget
    ):
        base_snapshot = GitHubSnapshot(
            self.api, token, pull_request.base_sha, "base", budget
        )
        head_snapshot = GitHubSnapshot(
            self.api, token, pull_request.head_sha, "candidate", budget
        )
        merge_snapshot = GitHubSnapshot(
            self.api, token, pull_request.merge_sha, "test merge", budget
        )
        if merge_snapshot.parents != (pull_request.base_sha, pull_request.head_sha):
            raise VerificationError("test merge parents do not exactly bind base then head")
        result = verify_snapshots(
            policy=self.policy,
            transitions=self.transitions,
            base=base_snapshot,
            candidate=head_snapshot,
            repository_id=REPOSITORY_ID,
            pull_request=pull_request.number,
        )
        verify_execution_binding(merge_snapshot, self.policy)
        execution = self.policy.execution
        for path in (
            execution.workflow_path,
            execution.mapping_script_path,
            execution.negative_script_path,
        ):
            if (
                head_snapshot.regular_blob_mode(path) != merge_snapshot.regular_blob_mode(path)
                or head_snapshot.read_regular_blob(path) != merge_snapshot.read_regular_blob(path)
            ):
                raise VerificationError(
                    "test merge protected execution artifact differs from exact PR head"
                )
        return result

    def _execution_jobs_succeeded(
        self,
        token: str,
        run_id: int,
        run_attempt: int,
        merge_sha: str,
        budget: GitHubWorkBudget,
    ) -> None:
        jobs: list[dict[str, object]] = []
        total: int | None = None
        page = 1
        while total is None or len(jobs) < total:
            if page > MAX_API_PAGES:
                raise VerificationError("workflow-run job pagination exceeded the safety limit")
            query = urllib.parse.urlencode({"per_page": "100", "page": str(page)})
            response = self.api.request_json(
                "GET",
                f"/repos/backbay-labs/ambush/actions/runs/{run_id}/attempts/"
                f"{run_attempt}/jobs?{query}",
                token=token,
                budget=budget,
            )
            page_jobs = response.get("jobs")
            page_total = response.get("total_count")
            if (
                not isinstance(page_jobs, list)
                or len(page_jobs) > 100
                or not isinstance(page_total, int)
                or isinstance(page_total, bool)
                or page_total < 0
            ):
                raise VerificationError("workflow-run job inventory is malformed")
            if total is None:
                total = page_total
            elif total != page_total:
                raise VerificationError("workflow-run job total changed during pagination")
            if not page_jobs and len(jobs) < total:
                raise VerificationError("workflow-run job pages ended before total_count")
            for job in page_jobs:
                if not isinstance(job, dict) or job.get("run_attempt") != run_attempt:
                    raise VerificationError("workflow-run job is not bound to the exact run attempt")
                jobs.append(job)
            if len(jobs) > total:
                raise VerificationError("workflow-run job pages exceeded total_count")
            page += 1
        if total is None or len(jobs) != total:
            raise VerificationError("workflow-run job inventory did not match total_count")
        required = (
            (
                f"{self.policy.execution.mapping_job_name} ({merge_sha})",
                "mapping",
            ),
            (
                f"{self.policy.execution.negative_job_name} ({merge_sha})",
                "negative-registry",
            ),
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

    def _resolve_live_pull_requests(
        self,
        token: str,
        run: dict[str, object],
        head_sha: str,
        budget: GitHubWorkBudget,
    ) -> list[PullRequestIdentity]:
        head_repository = _object(run.get("head_repository"), "workflow run head_repository")
        head_owner = _object(
            head_repository.get("owner"), "workflow run head_repository.owner"
        )
        head_repository_id = _positive_int(
            head_repository.get("id"), "workflow run head_repository.id"
        )
        owner = _string(head_owner.get("login"), "workflow run head_repository.owner.login")
        branch = _string(run.get("head_branch"), "workflow run head_branch")
        numbers: set[int] = set()
        page = 1
        while True:
            if page > MAX_API_PAGES:
                raise ServiceError("GitHub pull request pagination exceeded the safety limit")
            query = urllib.parse.urlencode(
                {
                    "state": "open",
                    "base": BASE_REF,
                    "head": f"{owner}:{branch}",
                    "per_page": "100",
                    "page": str(page),
                }
            )
            candidates = self.api.request_list(
                f"/repos/backbay-labs/ambush/pulls?{query}",
                token=token,
                budget=budget,
            )
            if len(candidates) > 100:
                raise ServiceError("GitHub pull request page exceeded requested size")
            for candidate in candidates:
                candidate_object = _object(candidate, "pull request list entry")
                numbers.add(_positive_int(candidate_object.get("number"), "pull request number"))
            if len(candidates) < 100:
                break
            page += 1
        matches: list[PullRequestIdentity] = []
        for number in sorted(numbers):
            pull_request = self._pull_request(token, number, budget)
            if (
                pull_request.head_sha == head_sha
                and pull_request.head_repository_id == head_repository_id
                and pull_request.head_owner == owner
                and pull_request.head_ref == branch
            ):
                matches.append(pull_request)
        if not matches:
            raise VerificationError(
                "no live open pull request binds the exact run head repository, ref, and SHA"
            )
        contexts = {
            (match.base_sha, match.head_sha, match.merge_sha) for match in matches
        }
        if len(contexts) != 1:
            raise VerificationError("live pull requests expose ambiguous base/head/merge contexts")
        return matches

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
            budget = GitHubWorkBudget.start()
            token = self.api.installation_token(installation_id, budget)
            current = self._pull_request(token, number, budget)
            if current.base_sha != base_sha or current.head_sha != head_sha:
                return 202, {"status": "ignored", "reason": "stale-or-closed"}
            self._verify_context(token, current, budget)
            return 200, {"status": "validated", "head_sha": head_sha}
        except (ServiceError, VerificationError, OSError):
            return 202, {"status": "blocked", "reason": "verification"}

    def _handle_workflow_run(self, root: dict[str, object]) -> tuple[int, dict[str, object]]:
        if root.get("action") != "completed":
            return 202, {"status": "ignored", "reason": "action"}
        repository = _object(root.get("repository"), "repository")
        if repository.get("id") != REPOSITORY_ID or repository.get("full_name") != REPOSITORY:
            return 202, {"status": "ignored", "reason": "repository"}
        delivery_run = _object(root.get("workflow_run"), "workflow_run")
        run_id = _positive_int(delivery_run.get("id"), "workflow_run.id")
        run_attempt = _positive_int(
            delivery_run.get("run_attempt"), "workflow_run.run_attempt"
        )
        installation = _object(root.get("installation"), "installation")
        installation_id = _positive_int(installation.get("id"), "installation.id")

        try:
            budget = GitHubWorkBudget.start()
            token = self.api.installation_token(installation_id, budget)
            run = self.api.request_json(
                "GET",
                f"/repos/backbay-labs/ambush/actions/runs/{run_id}",
                token=token,
                budget=budget,
            )
            run_repository = _object(run.get("repository"), "workflow run repository")
            if (
                run.get("id") != run_id
                or run.get("run_attempt") != run_attempt
                or run_repository.get("id") != REPOSITORY_ID
                or run.get("path") != self.policy.execution.workflow_path
                or run.get("event") != "pull_request"
                or run.get("status") != "completed"
                or run.get("conclusion") != "success"
            ):
                raise VerificationError("exact queried workflow run is not an eligible success")
            for field in ("run_attempt", "path", "event", "status", "conclusion", "head_sha"):
                if delivery_run.get(field) != run.get(field):
                    raise VerificationError(
                        "workflow_run delivery does not match the exact queried run"
                    )
            head_sha = _require_sha(
                _string(run.get("head_sha"), "workflow run head_sha"),
                "workflow run PR head SHA",
            )
            pull_requests = self._resolve_live_pull_requests(
                token, run, head_sha, budget
            )
            pull_request = pull_requests[0]
            result = self._verify_context(token, pull_request, budget)
            self._execution_jobs_succeeded(
                token,
                run_id,
                run_attempt,
                pull_request.merge_sha,
                budget,
            )
            summary = (
                "Exact pinned pull_request workflow and both distinct required jobs succeeded. "
                f"Static proof revalidated {len(result.candidate.invariants)} invariants and "
                f"{len(result.candidate.omissions)} omissions on the exact head; the test merge "
                "bound the exact base/head and protected execution artifacts. "
                f"run_id={run_id} attempt={run_attempt} merge_sha={pull_request.merge_sha} "
                f"transition={result.transition_id or 'none'} "
                f"generation={self.generation_digest}"
            )
            self._publish_success(
                token,
                head_sha,
                self._external_id(pull_request.base_sha, head_sha),
                summary,
                budget,
                result.transition_expires_at,
            )
            return 200, {"status": "completed", "conclusion": "success", "head_sha": head_sha}
        except (ServiceError, VerificationError, OSError):
            return 202, {"status": "blocked", "reason": "verification"}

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
        delivery_marker = (
            hashlib.sha256(delivery.encode("utf-8", "replace")).hexdigest()[:12]
            if delivery
            else "missing"
        )
        try:
            payload = json.loads(body)
            root = _object(payload, "payload")
            if event == "pull_request":
                result = self._handle_pull_request(root)
            else:
                result = self._handle_workflow_run(root)
            print(
                f"webhook event={event} delivery={delivery_marker} result={result[1].get('status', 'error')}",
                file=sys.stderr,
            )
            return result
        except (ServiceError, VerificationError, UnicodeDecodeError, json.JSONDecodeError) as error:
            return 400, {"error": str(error)}


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server with a hard admission cap and short queue."""

    daemon_threads = True
    request_queue_size = CONNECTION_QUEUE_SIZE

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        max_workers: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        if max_workers <= 0:
            raise ValueError("max_workers must be positive")
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        self._worker_lock = threading.Lock()
        self.active_workers = 0
        self.peak_active_workers = 0
        self.worker_errors = 0
        super().__init__(server_address, handler_class)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._worker_slots.acquire(blocking=False):
            try:
                request.settimeout(WRITE_TIMEOUT_SECONDS)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        with self._worker_lock:
            self.active_workers += 1
            self.peak_active_workers = max(self.peak_active_workers, self.active_workers)
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._worker_lock:
                self.active_workers -= 1
            self._worker_slots.release()
            raise

    def process_request_thread(
        self, request: socket.socket, client_address: tuple[str, int]
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._worker_lock:
                self.active_workers -= 1
            self._worker_slots.release()

    def handle_error(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        with self._worker_lock:
            self.worker_errors += 1
        super().handle_error(request, client_address)


class _Handler(BaseHTTPRequestHandler):
    server_version = "AmbushAssurance/1"

    def setup(self) -> None:
        self._deadline_timer: threading.Timer | None = None
        self.request.settimeout(HEADER_TIMEOUT_SECONDS)
        super().setup()

    def _expire_connection(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _cancel_deadline(self) -> None:
        timer = self._deadline_timer
        self._deadline_timer = None
        if timer is not None:
            timer.cancel()

    def _arm_deadline(self, seconds: float) -> None:
        self._cancel_deadline()
        timer = threading.Timer(seconds, self._expire_connection)
        timer.daemon = True
        self._deadline_timer = timer
        timer.start()

    def handle_one_request(self) -> None:
        self._arm_deadline(HEADER_TIMEOUT_SECONDS)
        try:
            super().handle_one_request()
        except (OSError, TimeoutError):
            self.close_connection = True
        finally:
            self._cancel_deadline()

    @property
    def application(self) -> WebhookApplication:
        return self.server.application  # type: ignore[attr-defined,no-any-return]

    def _send(self, status: int, document: Mapping[str, object]) -> None:
        encoded = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._arm_deadline(WRITE_TIMEOUT_SECONDS)
        self.connection.settimeout(WRITE_TIMEOUT_SECONDS)
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(encoded)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError):
            self.close_connection = True
        finally:
            self._cancel_deadline()

    def do_GET(self) -> None:  # noqa: N802
        self._cancel_deadline()
        if self.path == "/healthz":
            self._send(200, {"status": "ok"})
        elif self.path == "/readyz" and getattr(self.application, "ready", False) is True:
            self._send(200, {"status": "ready"})
        elif self.path == "/readyz":
            self._send(503, {"status": "not-ready"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        self._cancel_deadline()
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
        self._arm_deadline(BODY_TIMEOUT_SECONDS)
        self.connection.settimeout(BODY_TIMEOUT_SECONDS)
        try:
            body = self.rfile.read(length)
        except (OSError, TimeoutError):
            self.close_connection = True
            return
        finally:
            self._cancel_deadline()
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
    server = BoundedThreadingHTTPServer(("0.0.0.0", config.port), _Handler)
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
