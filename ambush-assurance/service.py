#!/usr/bin/env python3
"""Stateless GitHub App webhook service for Ambush external assurance.

Only Python's standard library is used. Candidate Git objects are fetched as
bytes through GitHub's Git database API and parsed as data; no candidate code,
workflow, hook, checkout, archive, or executable is ever run.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import dataclasses
import datetime as dt
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import socket
import sys
import threading
import time
from typing import Callable, Iterator, Mapping, Sequence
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
MAX_WEBHOOK_BYTES = 2 * 1024 * 1024
MAX_API_BYTES = 8 * 1024 * 1024
MAX_API_PAGES = 1000
MAX_GITHUB_API_CALLS = 96
MIN_GITHUB_RATE_LIMIT_RESERVE = 1_000
MIN_GITHUB_INSTALLATION_RATE_LIMIT = 5_000
RATE_LIMIT_UNKNOWN_BLOCK_SECONDS = 3_600
MAX_RATE_LIMIT_RESET_FUTURE_SECONDS = 7_200
SECONDARY_RATE_LIMIT_MINIMUM_BACKOFF_SECONDS = 60
RATE_LIMIT_INDEFINITE_BLOCK_UNTIL = (1 << 63) - 1
READINESS_RETRY_INTERVAL_SECONDS = 60.0
MAX_GITHUB_RESPONSE_BYTES = 24 * 1024 * 1024
MAX_GITHUB_TREE_ENTRIES = 25_000
MAX_GITHUB_BLOBS = 512
MAX_GITHUB_DECODED_BLOB_BYTES = 8 * 1024 * 1024
MAX_GITHUB_WORK_SECONDS = 50.0
MAX_CHECK_WRITES = 32
MAX_CHECK_WRITE_RESPONSE_BYTES = 256 * 1024
MIN_TRANSITION_WRITE_TTL_SECONDS = 20.0
MAX_CONCURRENT_CONNECTIONS = 16
MAX_CONCURRENT_VERIFICATIONS = 2
MAX_QUEUED_VERIFICATIONS = 16
MAX_PENDING_PER_HEAD_REPOSITORY = 2
CONNECTION_QUEUE_SIZE = 64
EVICTION_HANDOFF_TIMEOUT_SECONDS = 0.25
HEADER_TIMEOUT_SECONDS = 1.0
BODY_TIMEOUT_SECONDS = 2.0
WRITE_TIMEOUT_SECONDS = 2.0
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40}$")
_GITHUB_TRANSPORT_LOCK = threading.Lock()


class ServiceError(RuntimeError):
    """Fail-closed request, authentication, or GitHub API error."""


class ApiError(ServiceError):
    def __init__(self, status: int) -> None:
        super().__init__(f"GitHub API request failed closed with HTTP {status}")
        self.status = status


class RateCapacityError(ServiceError):
    """A known GitHub rate circuit forbids accepting more durable work."""


class ReadinessIdentityError(ServiceError):
    """A remote identity response conflicts with the sealed configuration."""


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
        # GitHub's authoritative response headers close both the primary-reserve
        # and secondary-limit race for the next request. Keep that observation in
        # the same serialized transport critical section as its preflight.
        self._transport_lock = _GITHUB_TRANSPORT_LOCK
        self._rate_lock = threading.RLock()
        self._installation_tokens: dict[bytes, tuple[int, int]] = {}
        self._installation_rates: dict[int, dict[str, int | None]] = {}
        self._global_blocked_until = 0
        self._capacity_blocked_callback: Callable[[], None] | None = None

    def set_capacity_blocked_callback(self, callback: Callable[[], None]) -> None:
        with self._rate_lock:
            self._capacity_blocked_callback = callback

    def _notify_capacity_blocked_locked(self) -> None:
        callback = self._capacity_blocked_callback
        if callback is not None:
            callback()

    @staticmethod
    def _token_fingerprint(token: str) -> bytes:
        return hashlib.sha256(token.encode("utf-8")).digest()

    def _installation_scope(self, token: str) -> int | None:
        with self._rate_lock:
            registered = self._installation_tokens.get(self._token_fingerprint(token))
            return registered[0] if registered is not None else None

    @staticmethod
    def _new_installation_rate_state() -> dict[str, int | None]:
        return {
            "remaining": None,
            "reset": 0,
            "primary_blocked_until": 0,
            "secondary_blocked_until": 0,
        }

    def _assert_installation_rate_capacity_locked(
        self, installation_id: int, now: int, *, consume: bool
    ) -> None:
        state = self._installation_rates.get(installation_id)
        if state is None:
            return
        reset = int(state["reset"] or 0)
        primary_blocked_until = int(state["primary_blocked_until"] or 0)
        secondary_blocked_until = int(state["secondary_blocked_until"] or 0)
        if reset and now >= reset:
            state["remaining"] = None
            state["reset"] = 0
        if primary_blocked_until and now >= primary_blocked_until:
            state["primary_blocked_until"] = 0
            primary_blocked_until = 0
        if secondary_blocked_until and now >= secondary_blocked_until:
            state["secondary_blocked_until"] = 0
            secondary_blocked_until = 0
        if primary_blocked_until:
            self._notify_capacity_blocked_locked()
            raise RateCapacityError("GitHub API primary rate-limit circuit is open")
        if secondary_blocked_until:
            self._notify_capacity_blocked_locked()
            raise RateCapacityError("GitHub API secondary rate-limit circuit is open")
        remaining = state["remaining"]
        if remaining is not None:
            if int(remaining) <= MIN_GITHUB_RATE_LIMIT_RESERVE:
                self._notify_capacity_blocked_locked()
                raise RateCapacityError("GitHub API rate-limit reserve is exhausted")
            if consume:
                # Reserve this request locally before it is sent. Authoritative response
                # headers can only lower the process view, never raise it within a window.
                state["remaining"] = int(remaining) - 1

    def assert_installation_rate_capacity(self, installation_id: int) -> None:
        with self._rate_lock:
            self._assert_installation_rate_capacity_locked(
                installation_id, int(time.time()), consume=True
            )

    def _assert_global_rate_capacity_locked(self, now: int) -> None:
        if self._global_blocked_until and now < self._global_blocked_until:
            self._notify_capacity_blocked_locked()
            raise RateCapacityError("GitHub API global rate-limit circuit is open")
        if self._global_blocked_until and now >= self._global_blocked_until:
            self._global_blocked_until = 0

    def _assert_global_rate_capacity(self) -> None:
        with self._rate_lock:
            self._assert_global_rate_capacity_locked(int(time.time()))

    @contextmanager
    def admission_guard(self, installation_id: int | None) -> Iterator[None]:
        with self._rate_lock:
            now = int(time.time())
            self._assert_global_rate_capacity_locked(now)
            if installation_id is not None:
                self._assert_installation_rate_capacity_locked(
                    installation_id, now, consume=False
                )
            yield

    def _before_request(
        self, token: str, secondary_installation_id: int | None = None
    ) -> tuple[int | None, int | None]:
        self._assert_global_rate_capacity()
        token_installation_id = self._installation_scope(token)
        if (
            token_installation_id is not None
            and secondary_installation_id is not None
            and token_installation_id != secondary_installation_id
        ):
            raise ServiceError("GitHub API rate scope crossed installation identity")
        capacity_installation_id = token_installation_id or secondary_installation_id
        if capacity_installation_id is not None:
            self.assert_installation_rate_capacity(capacity_installation_id)
        # Only an authenticated installation token owns the primary core bucket.
        # App-JWT token minting may still open an installation-scoped secondary
        # circuit, but its primary headers must not poison installation capacity.
        return token_installation_id, capacity_installation_id

    def _block_primary_rate_requests(self, installation_id: int, until: int) -> None:
        with self._rate_lock:
            state = self._installation_rates.setdefault(
                installation_id,
                self._new_installation_rate_state(),
            )
            state["primary_blocked_until"] = max(
                int(state["primary_blocked_until"] or 0), until
            )
            self._notify_capacity_blocked_locked()

    def _block_secondary_rate_requests(
        self, installation_id: int | None, until: int
    ) -> None:
        if installation_id is not None:
            with self._rate_lock:
                state = self._installation_rates.setdefault(
                    installation_id,
                    self._new_installation_rate_state(),
                )
                state["secondary_blocked_until"] = max(
                    int(state["secondary_blocked_until"] or 0), until
                )
                self._notify_capacity_blocked_locked()
            return
        with self._rate_lock:
            self._global_blocked_until = max(self._global_blocked_until, until)
            self._notify_capacity_blocked_locked()

    def _observe_secondary_rate_limit(
        self,
        status: int,
        headers: Mapping[str, str],
        installation_id: int | None,
    ) -> bool:
        if status not in {403, 429}:
            return False
        now = int(time.time())
        retry_after_raw = headers.get("Retry-After")
        if retry_after_raw is not None:
            retry_after = str(retry_after_raw)
            if re.fullmatch(r"[0-9]{1,10}", retry_after) is None:
                until = RATE_LIMIT_INDEFINITE_BLOCK_UNTIL
            else:
                until = now + max(1, int(retry_after))
        elif headers.get("X-RateLimit-Remaining") == "0":
            reset_raw = headers.get("X-RateLimit-Reset")
            if (
                reset_raw is None
                or re.fullmatch(r"[0-9]+", str(reset_raw)) is None
            ):
                until = RATE_LIMIT_INDEFINITE_BLOCK_UNTIL
            else:
                reset = int(str(reset_raw))
                until = (
                    max(now + 1, reset)
                    if reset <= now + MAX_RATE_LIMIT_RESET_FUTURE_SECONDS
                    else RATE_LIMIT_INDEFINITE_BLOCK_UNTIL
                )
        else:
            until = now + SECONDARY_RATE_LIMIT_MINIMUM_BACKOFF_SECONDS
        self._block_secondary_rate_requests(installation_id, until)
        return True

    def _observe_rate_headers(
        self, headers: Mapping[str, str], installation_id: int | None
    ) -> None:
        now = int(time.time())
        resource_raw = headers.get("X-RateLimit-Resource")
        limit_raw = headers.get("X-RateLimit-Limit")
        remaining_raw = headers.get("X-RateLimit-Remaining")
        reset_raw = headers.get("X-RateLimit-Reset")
        if (
            resource_raw != "core"
            or limit_raw is None
            or remaining_raw is None
            or reset_raw is None
            or re.fullmatch(r"[0-9]+", str(limit_raw)) is None
            or re.fullmatch(r"[0-9]+", str(remaining_raw)) is None
            or re.fullmatch(r"[0-9]+", str(reset_raw)) is None
        ):
            if installation_id is not None:
                self._block_primary_rate_requests(
                    installation_id, now + RATE_LIMIT_UNKNOWN_BLOCK_SECONDS
                )
                raise RateCapacityError(
                    "GitHub API response omitted valid rate-limit headers"
                )
            raise ServiceError("GitHub API response omitted valid rate-limit headers")
        limit = int(str(limit_raw))
        remaining = int(str(remaining_raw))
        reset = int(str(reset_raw))
        if (
            limit <= 0
            or remaining > limit
            or reset < now - 60
            or reset > now + MAX_RATE_LIMIT_RESET_FUTURE_SECONDS
            or (
                installation_id is not None
                and limit < MIN_GITHUB_INSTALLATION_RATE_LIMIT
            )
        ):
            if installation_id is not None:
                self._block_primary_rate_requests(
                    installation_id, now + RATE_LIMIT_UNKNOWN_BLOCK_SECONDS
                )
                raise RateCapacityError(
                    "GitHub API response had an invalid rate-limit reset"
                )
            raise ServiceError("GitHub API response had an invalid rate-limit reset")
        if installation_id is None:
            return
        with self._rate_lock:
            state = self._installation_rates.setdefault(
                installation_id,
                self._new_installation_rate_state(),
            )
            current_reset = int(state["reset"] or 0)
            if current_reset and reset < current_reset:
                # A concurrent response from the prior window cannot lower or
                # reopen the already-observed current window.
                return
            if current_reset and reset > current_reset:
                if now < current_reset:
                    state["primary_blocked_until"] = max(
                        int(state["primary_blocked_until"] or 0),
                        now + RATE_LIMIT_UNKNOWN_BLOCK_SECONDS,
                    )
                    self._notify_capacity_blocked_locked()
                    raise RateCapacityError(
                        "GitHub API rate-limit window advanced before its reset"
                    )
                state["remaining"] = None
                state["reset"] = 0
            if remaining < MIN_GITHUB_RATE_LIMIT_RESERVE:
                current = state["remaining"]
                state["remaining"] = (
                    remaining
                    if current is None
                    else min(int(current), remaining)
                )
                state["reset"] = reset
                self._notify_capacity_blocked_locked()
                raise RateCapacityError(
                    "GitHub API response crossed the protected rate-limit reserve"
                )
            current = state["remaining"]
            state["remaining"] = (
                remaining
                if current is None
                else min(int(current), remaining)
            )
            state["reset"] = max(int(state["reset"] or 0), reset)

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
        secondary_installation_id: int | None = None,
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
        with self._transport_lock:
            if budget is not None:
                budget.check_deadline()
            return self._request_value_under_transport_lock(
                method,
                path,
                token=token,
                encoded=encoded,
                budget=budget,
                prebudgeted=prebudgeted,
                actual_response_limit=actual_response_limit,
                secondary_installation_id=secondary_installation_id,
            )

    def _request_value_under_transport_lock(
        self,
        method: str,
        path: str,
        *,
        token: str,
        encoded: bytes | None,
        budget: GitHubWorkBudget | None,
        prebudgeted: bool,
        actual_response_limit: int,
        secondary_installation_id: int | None,
    ) -> object:
        primary_scope, secondary_scope = self._before_request(
            token, secondary_installation_id
        )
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
                self._observe_secondary_rate_limit(
                    response.status, response.headers, secondary_scope
                )
                self._observe_rate_headers(response.headers, primary_scope)
                raw = response.read(actual_response_limit + 1)
                status = response.status
                final_url = response.geturl()
        except urllib.error.HTTPError as error:
            secondary_limited = self._observe_secondary_rate_limit(
                error.code, error.headers, secondary_scope
            )
            try:
                raw_error = error.read(min(actual_response_limit, 8192) + 1)
                if budget is not None and not prebudgeted:
                    budget.consume_response_bytes(len(raw_error))
                if 300 <= error.code < 400:
                    raise ServiceError("GitHub API redirect was rejected") from error
                self._observe_rate_headers(error.headers, primary_scope)
            except Exception as diagnostic_error:
                if secondary_limited:
                    raise RateCapacityError(
                        "GitHub API rejected the request while a rate circuit opened"
                    ) from diagnostic_error
                raise
            if secondary_limited:
                raise RateCapacityError(
                    "GitHub API rejected the request while a rate circuit opened"
                ) from error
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
        secondary_installation_id: int | None = None,
    ) -> dict[str, object]:
        document = self.request_value(
            method,
            path,
            token=token,
            body=body,
            budget=budget,
            prebudgeted=prebudgeted,
            response_limit=response_limit,
            secondary_installation_id=secondary_installation_id,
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
                "repository_ids": [REPOSITORY_ID],
                "permissions": {
                    "actions": "read",
                    "checks": "write",
                    "contents": "read",
                    "pull_requests": "read",
                },
            },
            secondary_installation_id=installation_id,
        )
        token = response.get("token")
        if not isinstance(token, str) or not token:
            raise ServiceError("GitHub installation token response omitted token")
        with self._rate_lock:
            fingerprint = self._token_fingerprint(token)
            registered = self._installation_tokens.get(fingerprint)
            if registered is not None and registered[0] != installation_id:
                raise ServiceError("installation token fingerprint crossed installation identity")
            self._installation_tokens[fingerprint] = (
                installation_id,
                1 if registered is None else registered[1] + 1,
            )
        return token

    def release_installation_token(self, token: str) -> None:
        fingerprint = self._token_fingerprint(token)
        with self._rate_lock:
            registered = self._installation_tokens.get(fingerprint)
            if registered is None:
                return
            installation_id, references = registered
            if references <= 1:
                del self._installation_tokens[fingerprint]
            else:
                self._installation_tokens[fingerprint] = (
                    installation_id,
                    references - 1,
                )

    def prove_installation_repository_capacity(
        self, installation_id: int, budget: GitHubWorkBudget
    ) -> None:
        token = self.installation_token(installation_id, budget)
        try:
            repository = self.request_json(
                "GET",
                "/repos/backbay-labs/ambush",
                token=token,
                budget=budget,
            )
        finally:
            self.release_installation_token(token)
        if (
            repository.get("id") != REPOSITORY_ID
            or repository.get("full_name") != REPOSITORY
        ):
            raise ReadinessIdentityError(
                "installation token did not resolve the exact Ambush repository"
            )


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


@dataclasses.dataclass(frozen=True)
class QueuedVerification:
    root: dict[str, object]
    delivery_marker: str
    key: tuple[int, int]
    head_repository_id: int
    installation_id: int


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
        self._work_queue: queue.Queue[QueuedVerification | object] = queue.Queue(
            maxsize=MAX_QUEUED_VERIFICATIONS
        )
        self._queue_sentinel = object()
        self._queue_lock = threading.Lock()
        self._queue_idle = threading.Condition(self._queue_lock)
        self._queue_pending = 0
        self._pending_keys: set[tuple[int, int]] = set()
        self._pending_by_head_repository: dict[int, int] = {}
        self._deferred_verifications: dict[tuple[int, int], QueuedVerification] = {}
        self._queue_started = False
        self._queue_accepting = True
        self._queue_closed = False
        self._verification_threads: list[threading.Thread] = []
        self._readiness_lock = threading.Lock()
        self._readiness_stop = threading.Event()
        self._readiness_thread: threading.Thread | None = None
        self._readiness_retryable = True
        self._capacity_block_epoch = 0
        self._capacity_proved_epoch = 0
        self._installation_id: int | None = None
        self._installation_recheck_thread: threading.Thread | None = None
        self._pending_installation_mismatches: set[int] = set()
        self._authenticated_stale_installations: set[int] = set()
        self.api.set_capacity_blocked_callback(self._rate_capacity_blocked)

    def _rate_capacity_blocked(self) -> None:
        with self._readiness_lock:
            self._capacity_block_epoch += 1
            self.ready = False
            self._readiness_retryable = True
        self.start_readiness_worker()

    def _probe_remote_identity(self, app_jwt: str) -> int:
        with self._readiness_lock:
            capacity_epoch = self._capacity_block_epoch
            require_capacity_proof = capacity_epoch > self._capacity_proved_epoch
        budget = GitHubWorkBudget.start()
        app_identity = self.api.request_json(
            "GET", "/app", token=app_jwt, budget=budget
        )
        if app_identity.get("id") != self.config.app_id:
            raise ReadinessIdentityError(
                "GitHub App identity did not match GITHUB_APP_ID"
            )
        repository_installation = self.api.request_json(
            "GET",
            "/repos/backbay-labs/ambush/installation",
            token=app_jwt,
            budget=budget,
        )
        installation_id = repository_installation.get("id")
        account = repository_installation.get("account")
        if (
            not isinstance(installation_id, int)
            or isinstance(installation_id, bool)
            or installation_id <= 0
            or repository_installation.get("app_id") != self.config.app_id
            or not isinstance(account, dict)
            or account.get("login") != "backbay-labs"
            or account.get("type") != "Organization"
            or repository_installation.get("suspended_at") is not None
        ):
            raise ReadinessIdentityError(
                "GitHub repository installation did not match Ambush and GITHUB_APP_ID"
            )
        if require_capacity_proof:
            self.api.prove_installation_repository_capacity(
                installation_id, budget
            )
        with self.api.admission_guard(installation_id):
            with self._readiness_lock:
                if self._capacity_block_epoch != capacity_epoch:
                    raise RateCapacityError(
                        "GitHub rate capacity changed during readiness proof"
                    )
                prior_installation_id = self._installation_id
                if (
                    prior_installation_id is not None
                    and prior_installation_id != installation_id
                ):
                    self._authenticated_stale_installations.clear()
                    self._authenticated_stale_installations.add(
                        prior_installation_id
                    )
                self._authenticated_stale_installations.update(
                    mismatch
                    for mismatch in self._pending_installation_mismatches
                    if mismatch != installation_id
                )
                self._pending_installation_mismatches.clear()
                self._installation_id = installation_id
                if require_capacity_proof:
                    self._capacity_proved_epoch = capacity_epoch
                self.ready = True
                self._readiness_retryable = False
        with self._queue_lock:
            self._resume_deferred_verifications_locked()
        return installation_id

    def refresh_readiness(self) -> bool:
        with self._readiness_lock:
            if self.ready:
                return True
            if not self._readiness_retryable:
                return False
            installation_id = self._installation_id
        try:
            if installation_id is not None:
                with self.api.admission_guard(installation_id):
                    pass
            app_jwt = create_app_jwt(
                self.config.app_id, self.config.private_key_pem
            )
            self._probe_remote_identity(app_jwt)
        except ReadinessIdentityError as error:
            with self._readiness_lock:
                self._readiness_retryable = False
            print(
                f"GitHub readiness identity failed closed type={type(error).__name__}",
                file=sys.stderr,
            )
            return False
        except ServiceError as error:
            print(
                f"GitHub readiness retry failed closed type={type(error).__name__}",
                file=sys.stderr,
            )
            return False
        return True

    def _readiness_worker(self) -> None:
        current = threading.current_thread()
        try:
            while not self._readiness_stop.is_set():
                if self.refresh_readiness():
                    return
                with self._readiness_lock:
                    if not self._readiness_retryable:
                        return
                if self._readiness_stop.wait(READINESS_RETRY_INTERVAL_SECONDS):
                    return
        finally:
            restart_readiness = False
            with self._readiness_lock:
                if self._readiness_thread is current:
                    self._readiness_thread = None
                    restart_readiness = (
                        not self.ready
                        and self._readiness_retryable
                        and not self._readiness_stop.is_set()
                    )
            if restart_readiness:
                self.start_readiness_worker()

    def start_readiness_worker(self) -> None:
        with self._readiness_lock:
            if self.ready or not self._readiness_retryable:
                return
            if self._readiness_thread is not None:
                return
            self._readiness_thread = threading.Thread(
                target=self._readiness_worker,
                name="ambush-assurance-readiness",
                daemon=True,
            )
            self._readiness_thread.start()

    def _installation_recheck_worker(self) -> None:
        current = threading.current_thread()
        capacity_blocked = False
        try:
            while not self._readiness_stop.is_set():
                try:
                    app_jwt = create_app_jwt(
                        self.config.app_id, self.config.private_key_pem
                    )
                    self._probe_remote_identity(app_jwt)
                    return
                except ReadinessIdentityError as error:
                    with self._readiness_lock:
                        self.ready = False
                        self._installation_id = None
                        self._readiness_retryable = False
                    print(
                        "GitHub installation recheck failed closed "
                        f"type={type(error).__name__}",
                        file=sys.stderr,
                    )
                    return
                except RateCapacityError:
                    capacity_blocked = True
                    return
                except ServiceError as error:
                    print(
                        "GitHub installation recheck will retry "
                        f"type={type(error).__name__}",
                        file=sys.stderr,
                    )
                    if self._readiness_stop.wait(READINESS_RETRY_INTERVAL_SECONDS):
                        return
        finally:
            restart_installation_recheck = False
            with self._readiness_lock:
                if self._installation_recheck_thread is current:
                    self._installation_recheck_thread = None
                    restart_installation_recheck = (
                        not capacity_blocked
                        and not self._readiness_stop.is_set()
                        and any(
                            mismatch != self._installation_id
                            and mismatch not in self._authenticated_stale_installations
                            for mismatch in self._pending_installation_mismatches
                        )
                    )
            if restart_installation_recheck:
                with self._readiness_lock:
                    pending = next(
                        (
                            mismatch
                            for mismatch in self._pending_installation_mismatches
                            if mismatch != self._installation_id
                            and mismatch not in self._authenticated_stale_installations
                        ),
                        None,
                    )
                if pending is not None:
                    self._schedule_installation_recheck(pending)

    def _schedule_installation_recheck(self, installation_id: int) -> None:
        with self._readiness_lock:
            if (
                installation_id == self._installation_id
                or installation_id in self._authenticated_stale_installations
            ):
                return
            self._pending_installation_mismatches.add(installation_id)
            if self._installation_recheck_thread is not None:
                return
            self._installation_recheck_thread = threading.Thread(
                target=self._installation_recheck_worker,
                name="ambush-assurance-installation-recheck",
                daemon=True,
            )
            self._installation_recheck_thread.start()

    def wait_for_installation_recheck(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            with self._readiness_lock:
                worker = self._installation_recheck_thread
            if worker is None:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            worker.join(min(remaining, 0.05))

    def _bind_installation(self, installation_id: int) -> None:
        with self._readiness_lock:
            identity_matches = self._installation_id == installation_id
            capacity_recovery_pending = (
                self._readiness_retryable
                and self._capacity_block_epoch > self._capacity_proved_epoch
            )
            bound = self.ready and identity_matches
            should_recheck = self.ready and not bound
        if not bound and identity_matches and capacity_recovery_pending:
            raise RateCapacityError(
                "accepted work is waiting for GitHub rate-capacity recovery"
            )
        if should_recheck:
            self._schedule_installation_recheck(installation_id)
        if not bound:
            raise VerificationError(
                "signed webhook installation ID differs from the ready Ambush installation"
            )

    def _start_verification_workers_locked(self) -> None:
        if self._queue_started:
            return
        self._queue_started = True
        for index in range(MAX_CONCURRENT_VERIFICATIONS):
            worker = threading.Thread(
                target=self._verification_worker,
                name=f"ambush-assurance-verifier-{index + 1}",
                daemon=True,
            )
            self._verification_threads.append(worker)
            worker.start()

    def _verification_worker(self) -> None:
        while True:
            item = self._work_queue.get()
            try:
                if item is self._queue_sentinel:
                    return
                assert isinstance(item, QueuedVerification)
                deferred = False
                try:
                    result = self._handle_workflow_run(
                        item.root, retain_on_capacity=True
                    )
                    outcome = str(result[1].get("status", "error"))
                    deferred = outcome == "deferred"
                except Exception as error:
                    outcome = "worker-error"
                    print(
                        f"workflow worker failed closed type={type(error).__name__}",
                        file=sys.stderr,
                    )
                print(
                    "webhook event=workflow_run "
                    f"delivery={item.delivery_marker} result={outcome}",
                    file=sys.stderr,
                )
            finally:
                if item is not self._queue_sentinel:
                    with self._queue_idle:
                        if deferred:
                            self._deferred_verifications[item.key] = item
                            self._resume_deferred_verifications_locked()
                        else:
                            self._pending_keys.discard(item.key)
                            head_pending = self._pending_by_head_repository.get(
                                item.head_repository_id, 0
                            )
                            if head_pending <= 1:
                                self._pending_by_head_repository.pop(
                                    item.head_repository_id, None
                                )
                            else:
                                self._pending_by_head_repository[item.head_repository_id] = (
                                    head_pending - 1
                                )
                            self._queue_pending -= 1
                            self._resume_deferred_verifications_locked()
                        self._queue_idle.notify_all()
                self._work_queue.task_done()

    def _resume_deferred_verifications_locked(self) -> None:
        if not self.ready or not self._queue_accepting:
            return
        for key, item in list(self._deferred_verifications.items()):
            try:
                self._work_queue.put_nowait(item)
            except queue.Full:
                return
            del self._deferred_verifications[key]

    def wait_for_deferred(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self._queue_idle:
            while not self._deferred_verifications:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._queue_idle.wait(remaining)
            return True

    def wait_for_idle(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self._queue_idle:
            while self._queue_pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._queue_idle.wait(remaining)
            return True

    def close(self, timeout: float = MAX_GITHUB_WORK_SECONDS + 5.0) -> bool:
        self._readiness_stop.set()
        readiness_thread = self._readiness_thread
        if readiness_thread is not None:
            readiness_thread.join(timeout)
        readiness_stopped = readiness_thread is None or not readiness_thread.is_alive()
        installation_recheck_thread = self._installation_recheck_thread
        if installation_recheck_thread is not None:
            installation_recheck_thread.join(timeout)
        installation_recheck_stopped = (
            installation_recheck_thread is None
            or not installation_recheck_thread.is_alive()
        )
        with self._queue_lock:
            if self._queue_closed:
                return (
                    readiness_stopped
                    and installation_recheck_stopped
                    and self._queue_pending == 0
                    and not any(worker.is_alive() for worker in self._verification_threads)
                )
            self._queue_accepting = False
            started = self._queue_started
        drained = self.wait_for_idle(timeout)
        if not started:
            return drained and readiness_stopped and installation_recheck_stopped
        if not drained:
            return False
        for _ in self._verification_threads:
            self._work_queue.put(self._queue_sentinel)
        deadline = time.monotonic() + timeout
        for worker in self._verification_threads:
            worker.join(max(0.0, deadline - time.monotonic()))
        stopped = not any(worker.is_alive() for worker in self._verification_threads)
        if stopped:
            with self._queue_lock:
                self._queue_closed = True
        return (
            drained
            and stopped
            and readiness_stopped
            and installation_recheck_stopped
        )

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

    def _handle_workflow_run(
        self,
        root: dict[str, object],
        *,
        retain_on_capacity: bool = False,
    ) -> tuple[int, dict[str, object]]:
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

        token: str | None = None
        try:
            self._bind_installation(installation_id)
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
        except RateCapacityError:
            if retain_on_capacity:
                return 202, {"status": "deferred", "reason": "capacity"}
            return 202, {"status": "blocked", "reason": "capacity"}
        except (ServiceError, VerificationError, OSError):
            return 202, {"status": "blocked", "reason": "verification"}
        finally:
            if token is not None:
                self.api.release_installation_token(token)

    def _verified_envelope(
        self, headers: Mapping[str, str], body: bytes
    ) -> QueuedVerification | tuple[int, dict[str, object]]:
        if len(body) > MAX_WEBHOOK_BYTES:
            return 413, {"error": "webhook payload too large"}
        signature = headers.get("x-hub-signature-256", "")
        expected = "sha256=" + hmac.new(self.config.webhook_secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return 401, {"error": "invalid webhook signature"}
        event = headers.get("x-github-event", "")
        delivery = headers.get("x-github-delivery", "")
        if event != "workflow_run":
            return 202, {"status": "ignored", "reason": "event"}
        delivery_marker = (
            hashlib.sha256(delivery.encode("utf-8", "replace")).hexdigest()[:12]
            if delivery
            else "missing"
        )
        try:
            payload = json.loads(body)
            root = _object(payload, "payload")
            workflow_run = _object(root.get("workflow_run"), "workflow_run")
            run_id = _positive_int(workflow_run.get("id"), "workflow_run.id")
            run_attempt = _positive_int(
                workflow_run.get("run_attempt"), "workflow_run.run_attempt"
            )
            head_repository = _object(
                workflow_run.get("head_repository"), "workflow_run.head_repository"
            )
            head_repository_id = _positive_int(
                head_repository.get("id"), "workflow_run.head_repository.id"
            )
            installation = _object(root.get("installation"), "installation")
            installation_id = _positive_int(
                installation.get("id"), "installation.id"
            )
        except (ServiceError, VerificationError, UnicodeDecodeError, json.JSONDecodeError) as error:
            return 400, {"error": str(error)}
        return QueuedVerification(
            root=root,
            delivery_marker=delivery_marker,
            key=(run_id, run_attempt),
            head_repository_id=head_repository_id,
            installation_id=installation_id,
        )

    def handle_webhook(self, headers: Mapping[str, str], body: bytes) -> tuple[int, dict[str, object]]:
        """Synchronous adapter for deterministic policy tests; HTTP uses enqueue_webhook."""
        envelope = self._verified_envelope(headers, body)
        if isinstance(envelope, tuple):
            return envelope  # type: ignore[return-value]
        result = self._handle_workflow_run(envelope.root)
        print(
            "webhook event=workflow_run "
            f"delivery={envelope.delivery_marker} result={result[1].get('status', 'error')}",
            file=sys.stderr,
        )
        return result

    def enqueue_webhook(
        self, headers: Mapping[str, str], body: bytes
    ) -> tuple[int, dict[str, object]]:
        envelope = self._verified_envelope(headers, body)
        if isinstance(envelope, tuple):
            return envelope  # type: ignore[return-value]
        installation_mismatch = False
        try:
            # The outer guard freezes rate state while readiness, installation
            # binding, and queue admission reach one linearization point.
            with self.api.admission_guard(None):
                with self._readiness_lock:
                    installation_id = self._installation_id
                    if not self.ready or installation_id is None:
                        return 503, {
                            "error": "assurance service is not ready; manually redeliver"
                        }
                    if envelope.installation_id != installation_id:
                        installation_mismatch = True
                if not installation_mismatch:
                    with self.api.admission_guard(installation_id):
                        with self._queue_lock:
                            if not self._queue_accepting:
                                return 503, {
                                    "error": "verification queue is closed; manually redeliver"
                                }
                            if envelope.key in self._pending_keys:
                                return 202, {"status": "queued"}
                            head_pending = self._pending_by_head_repository.get(
                                envelope.head_repository_id, 0
                            )
                            if head_pending >= MAX_PENDING_PER_HEAD_REPOSITORY:
                                return 503, {
                                    "error": "head repository verification limit reached; manually redeliver"
                                }
                            try:
                                self._work_queue.put_nowait(envelope)
                            except queue.Full:
                                return 503, {
                                    "error": "verification queue is full; manually redeliver"
                                }
                            self._pending_keys.add(envelope.key)
                            self._pending_by_head_repository[
                                envelope.head_repository_id
                            ] = head_pending + 1
                            self._queue_pending += 1
                            self._start_verification_workers_locked()
        except RateCapacityError:
            return 503, {"error": "assurance service is not ready; manually redeliver"}
        if installation_mismatch:
            # A signed delivery is not installation authority. Keep the remotely
            # authenticated binding live and schedule one deduplicated App-JWT
            # recheck outside the admission locks.
            self._schedule_installation_recheck(envelope.installation_id)
            return 202, {"status": "ignored", "reason": "installation"}
        return 202, {"status": "queued"}


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server with a hard admission cap and short queue."""

    daemon_threads = True
    request_queue_size = CONNECTION_QUEUE_SIZE

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        max_workers: int = MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        if max_workers <= 0:
            raise ValueError("max_workers must be positive")
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        self._worker_lock = threading.Lock()
        self._admitted: dict[socket.socket, bool] = {}
        self.active_workers = 0
        self.peak_active_workers = 0
        self.worker_errors = 0
        super().__init__(server_address, handler_class)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._worker_slots.acquire(blocking=False):
            oldest_incomplete: socket.socket | None = None
            with self._worker_lock:
                for admitted, complete in self._admitted.items():
                    if not complete:
                        oldest_incomplete = admitted
                        break
            if oldest_incomplete is not None:
                try:
                    oldest_incomplete.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            acquired = oldest_incomplete is not None and self._worker_slots.acquire(
                timeout=EVICTION_HANDOFF_TIMEOUT_SECONDS
            )
            if acquired:
                with self._worker_lock:
                    self._admitted[request] = False
                    self.active_workers += 1
                    self.peak_active_workers = max(
                        self.peak_active_workers, self.active_workers
                    )
                try:
                    super().process_request(request, client_address)
                except BaseException:
                    with self._worker_lock:
                        self._admitted.pop(request, None)
                        self.active_workers -= 1
                    self._worker_slots.release()
                    raise
                return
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
            self._admitted[request] = False
            self.active_workers += 1
            self.peak_active_workers = max(self.peak_active_workers, self.active_workers)
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._worker_lock:
                self._admitted.pop(request, None)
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
                self._admitted.pop(request, None)
                self.active_workers -= 1
            self._worker_slots.release()

    def mark_io_complete(self, request: socket.socket) -> None:
        with self._worker_lock:
            if request in self._admitted:
                self._admitted[request] = True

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
        marker = getattr(self.server, "mark_io_complete", None)
        if marker is not None:
            marker(self.request)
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
        status, document = self.application.enqueue_webhook(headers, body)
        marker = getattr(self.server, "mark_io_complete", None)
        if marker is not None:
            marker(self.request)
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
    application.start_readiness_worker()
    print(f"ambush assurance service listening on port {config.port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if not application.close():
            print("ambush assurance verification queue did not drain cleanly", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
