from __future__ import annotations

import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import io
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse
import urllib.request


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT))
import service  # noqa: E402


INVARIANT_A = "POLICY-ALPHA-DENIES"
INVARIANT_B = "RUNTIME-BETA-REFUSES"
OMISSION_A = "OMIT-RUNTIME-ALPHA-NONDECISION"
BASE_SHA = "a" * 40
HEAD_SHA = "b" * 40
MERGE_SHA = "d" * 40
RUN_ATTEMPT = 2
APP_ID = 4242
WEBHOOK_SECRET = b"fixture-webhook-secret"
MAPPING_SCRIPT = b"#!/bin/sh\nexit 0\n"
NEGATIVE_SCRIPT = b"#!/bin/sh\nexit 0\n"
PINNED_SHELL = (
    "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash "
    "--noprofile --norc -e -o pipefail {0}"
)
CI_WORKFLOW = (
    b"name: CI\non: [pull_request]\njobs:\n"
    b"  mapping-contract:\n"
    b"    name: mapping-contract (${{ github.sha }})\n"
    b"    runs-on: ubuntu-24.04\n    steps:\n"
    b"      - name: Checkout\n"
    b"        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    b"        with:\n          persist-credentials: false\n"
    b"      - name: Mapping gate\n"
    + f"        shell: {PINNED_SHELL}\n".encode()
    + b"        run: tools/check-mapping.sh\n"
    b"  negative-registry-contract:\n"
    b"    name: negative-registry-contract (${{ github.sha }})\n"
    b"    runs-on: ubuntu-24.04\n    steps:\n"
    b"      - name: Checkout\n"
    b"        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    b"        with:\n          persist-credentials: false\n"
    b"      - name: Negative registry gate\n"
    + f"        shell: {PINNED_SHELL}\n".encode()
    + b"        run: tools/check-negative-registry.sh\n"
)
TEST_RSA_PRIVATE_KEY = b"""-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAimN7kISkJg3n5ggSSShPF7+VJwIiZV/b5nXcj/KuPFzeIsB6
P4ebkBFfBAW7iLLyCUinF+D7AQoXaRBHcaAoFZLMGhXvkY7u2ZxbNzXy2P7EJpqW
YprpJMlrTchjaeo0PdUkzODcdVwGCVEwPFgO4pqpfbgxzEcGCguepCjfeVi1Otdx
wxTkPNQx+VKHAAQVUNrUKF/YV8qkrvXhPE3XZiHleDm03+IqZeG3LuYzjtChj44a
Ve33S2X3YqBFDD6/oV/4b5v8ZrUnvJsaPv5tPxDjMiroPLCWyqjrWXGyjQEKaday
1fnIWkgXgkV5qe1PNULqlGK4jqfVn//nODKZyQIDAQABAoIBAAUqLBADUUR9z54r
RjJug5AndWOyrdGye4ic9LW3GQdV8HDj1dQl5ZmBenYyGBMEmamcyWan3fpGlAPW
6JGuKFzQwRcGo02fg9zBe/qCJA1y6aNmsM7eiO23ai6pmEM5S0iU+jX+vN+Q5wVF
P0t7Plf47XMskwg0jN5GW331LAzxY2jkFfUwhUwDUj933yrlN+fw9icU/WTxfyQ5
XGWS42tmp0pzw00G7ELabfGVDC/9JS2TIlWpHwQdK/i8/BISoqyRHGQ3cGo6ozLX
kTzHyfy96hhWGy2WbIKaIX1/vOXgj6Z9pNneODtD4zDGjfQa0FPcRe1HDkR6iKmA
iUPNU1ECgYEAwe9GR1kZXI/CVk/7cTCIdzxtgilDXI7jJsG4OFRxABEYyBNyMdap
5ea7zTWFfSS0DJL9UCVkOq/jDGzA6gyNX+KnZO9lyX3dze27PPCXPqLdIzCXQw5i
BQGwZVB850lmGi2RpOX+bEd1FsD/R/4usF9lce0nyR8o3DhQ82eMqlECgYEAtq1q
y5V8kk8orJIa2UkaiM2EPtMzuMyKLFsPuZSi7Bqwks4HStozil8gY06XBOJP2dIa
mu2fMBhK+lsTdbwmDP+Y4TvAb5JybyYms7RRnnf/fIXNGvms5w8YaS+X5o6JjELH
0zSYnCTQeCzHoPrHWqPty5iDbMT9W1esx2AEofkCgYEAjRD2ZvmpmAm+C7icJqZt
7YWYBoDrTc1l75Aj512M4MaO5yI2A4ipBuECJG/VDMWA7lCRUBYSxRmhpy0IWncM
8v1UU/hLavhSOfO+KcK70UT4ZBt5O76fkBK9c8TLRhW+3jXdZjwiCDMmOYnjZ0O+
RG7vxKIEOaifuSiBwbvFtzECgYA6fOWfjxoWYh/cuN69yQkk2eBImSiLN3nZ38H2
Ih/TxmvYZPyyu5Aa8oAVK5lwp+D3Fa0NA52fMXf4FmbxoC7ypHdXTeE8F8Bp0+Y6
TTaArVzwiopz45K3W/7t1p4k5Ggnr035UnK2M5dHktbLtN9VJv1A3XDex2dy8mxQ
XW6+SQKBgQCznBetNAvTBa9/4M9rNzFMYIQgdLcTSk4ECiAdwVKjNvWBAhx3kwUe
0le4Um8vuBDFR38XVE+2mo1FYNa6PRPYJtIu6gKmmUD/E8whckgVTXtqlCVWPIwB
+T/WxyNkyMAMtD98oJVPZtxzNgwU84pTwpx2gHJ4vuApZVC112FgIw==
-----END RSA PRIVATE KEY-----
"""


def _toml_array(values: set[str]) -> str:
    return "[" + ", ".join(json.dumps(value) for value in sorted(values)) + "]"


def _semantic_files(invariants: set[str], omissions: set[str]) -> dict[str, bytes]:
    rows = "\n".join(f"| `{identifier}` | fixture |" for identifier in sorted(invariants))
    mapping = "# Map\n\n| Invariant | Meaning |\n| --- | --- |\n" + rows + "\n"
    registry = "schema_version = 1\n" + "".join(
        f"\n[[entry]]\ninvariant = {json.dumps(identifier)}\n" for identifier in sorted(invariants)
    )
    omission_document = "schema_version = 1\n" + "".join(
        f"\n[[omission]]\nid = {json.dumps(identifier)}\n"
        'owner = "fixture"\nreason = "fixture"\nclearing_condition = "fixture"\n'
        for identifier in sorted(omissions)
    )
    universe = (
        "schema_version = 1\n"
        f"invariant_count = {len(invariants)}\n"
        f"omission_count = {len(omissions)}\n"
        f"required_invariants = {_toml_array(invariants)}\n"
        f"required_omissions = {_toml_array(omissions)}\n"
    )
    return {
        "docs/assurance/MAPPING.md": mapping.encode(),
        "docs/assurance/negative-registry.toml": registry.encode(),
        "docs/assurance/omissions.toml": omission_document.encode(),
        "docs/assurance/universe.toml": universe.encode(),
        "tools/check-mapping.sh": MAPPING_SCRIPT,
        "tools/check-negative-registry.sh": NEGATIVE_SCRIPT,
        ".github/workflows/ci.yml": CI_WORKFLOW,
    }


class FakeGitHubState:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, object] | None]] = []
        self.blobs: dict[str, bytes] = {}
        self.trees: dict[str, dict[str, object]] = {}
        self.commit_trees: dict[str, str] = {}
        self.commit_parents: dict[str, list[str]] = {}
        self.checks: list[dict[str, object]] = []
        self.next_check_id = 1000
        self.current_base = BASE_SHA
        self.current_head = HEAD_SHA
        self.current_ref = "main"
        self.current_state = "open"
        self.current_merge = MERGE_SHA
        self.current_head_ref = "feature"
        self.current_head_repository = {"id": 222, "owner": {"login": "fork-owner"}}
        self.run_attempt = RUN_ATTEMPT
        self.run_path = ".github/workflows/ci.yml"
        self.run_event = "pull_request"
        self.run_status = "completed"
        self.run_conclusion = "success"
        self.run_head_sha = HEAD_SHA
        self.run_pull_requests: list[dict[str, object]] = []
        self.api_app_id = APP_ID
        self.app_failures = 0
        self.app_failure_status = 403
        self.app_retry_after: str | None = None
        self.api_installation_id = 99
        self.api_installation_app_id = APP_ID
        self.api_installation_account = {
            "login": "backbay-labs",
            "type": "Organization",
        }
        self.token_mint_failures = 0
        self.token_mint_failure_status = 403
        self.token_mint_retry_after: str | None = None
        self.rate_limit_resource: str | None = "core"
        self.rate_limit_limit: int | str | None = 5_000
        self.rate_limit_remaining: int | str | None = 4_999
        self.rate_limit_reset: int | str | None = int(time.time()) + 3_600
        self.empty_check_get_barrier: threading.Barrier | None = None
        self.empty_check_get_waiters = 0
        self.check_post_barrier: threading.Barrier | None = None
        self.check_total_override: int | None = None
        self.lock = threading.Lock()
        self.jobs: list[dict[str, object]] = [
            {
                "id": 1,
                "name": f"mapping-contract ({MERGE_SHA})",
                "status": "completed",
                "conclusion": "success",
                "run_attempt": RUN_ATTEMPT,
            },
            {
                "id": 2,
                "name": f"negative-registry-contract ({MERGE_SHA})",
                "status": "completed",
                "conclusion": "success",
                "run_attempt": RUN_ATTEMPT,
            },
        ]

    def add_tree(
        self, revision: str, files: dict[str, bytes], *, parents: list[str] | None = None
    ) -> None:
        tree: list[dict[str, object]] = []
        for path, contents in sorted(files.items()):
            object_id = hashlib.sha1(b"blob " + str(len(contents)).encode() + b"\0" + contents).hexdigest()
            self.blobs[object_id] = contents
            mode = "100755" if path in {
                "tools/check-mapping.sh",
                "tools/check-negative-registry.sh",
            } else "100644"
            tree.append(
                {"path": path, "mode": mode, "type": "blob", "sha": object_id, "size": len(contents)}
            )
        tree_sha = hashlib.sha1(revision.encode()).hexdigest()
        self.commit_trees[revision] = tree_sha
        self.commit_parents[revision] = list(parents or [])
        self.trees[tree_sha] = {"sha": tree_sha, "tree": tree, "truncated": False}


class FakeGitHubHandler(BaseHTTPRequestHandler):
    @property
    def state(self) -> FakeGitHubState:
        return self.server.state  # type: ignore[attr-defined,no-any-return]

    def _body(self) -> dict[str, object] | None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        return json.loads(raw) if raw else None

    def _send(
        self,
        status: int,
        document: object,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if self.state.rate_limit_resource is not None:
            self.send_header("X-RateLimit-Resource", self.state.rate_limit_resource)
        if self.state.rate_limit_limit is not None:
            self.send_header("X-RateLimit-Limit", str(self.state.rate_limit_limit))
        if self.state.rate_limit_remaining is not None:
            self.send_header("X-RateLimit-Remaining", str(self.state.rate_limit_remaining))
        if self.state.rate_limit_reset is not None:
            self.send_header("X-RateLimit-Reset", str(self.state.rate_limit_reset))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _dispatch(self, method: str) -> None:
        body = self._body()
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        self.state.requests.append((method, self.path, body))
        if method == "GET" and path == "/app":
            if self.headers.get("Authorization") != "Bearer test.jwt.signature":
                self._send(401, {"message": "wrong app JWT"})
            elif self.state.app_failures:
                self.state.app_failures -= 1
                headers = (
                    {"Retry-After": self.state.app_retry_after}
                    if self.state.app_retry_after is not None
                    else None
                )
                self._send(
                    self.state.app_failure_status,
                    {"message": "secondary rate limit"},
                    headers,
                )
            else:
                self._send(200, {"id": self.state.api_app_id, "slug": "fixture-app"})
            return
        if method == "GET" and path == "/repos/backbay-labs/ambush/installation":
            if self.headers.get("Authorization") != "Bearer test.jwt.signature":
                self._send(401, {"message": "wrong app JWT"})
            else:
                self._send(
                    200,
                    {
                        "id": self.state.api_installation_id,
                        "app_id": self.state.api_installation_app_id,
                        "account": self.state.api_installation_account,
                        "suspended_at": None,
                    },
                )
            return
        if (
            method == "POST"
            and path
            == f"/app/installations/{self.state.api_installation_id}/access_tokens"
        ):
            if self.state.token_mint_failures:
                self.state.token_mint_failures -= 1
                headers = (
                    {"Retry-After": self.state.token_mint_retry_after}
                    if self.state.token_mint_retry_after is not None
                    else None
                )
                self._send(
                    self.state.token_mint_failure_status,
                    {"message": "secondary rate limit"},
                    headers,
                )
                return
            self._send(201, {"token": "installation-token", "expires_at": "2099-01-01T00:00:00Z"})
            return
        if self.headers.get("Authorization") != "Bearer installation-token":
            self._send(401, {"message": "wrong installation token"})
            return
        if method == "GET" and path == "/repos/backbay-labs/ambush":
            self._send(
                200,
                {
                    "id": service.REPOSITORY_ID,
                    "full_name": service.REPOSITORY,
                },
            )
            return
        if method == "GET" and path == "/repos/backbay-labs/ambush/pulls/17":
            self._send(
                200,
                {
                    "state": self.state.current_state,
                    "base": {
                        "sha": self.state.current_base,
                        "ref": self.state.current_ref,
                        "repo": {"id": service.REPOSITORY_ID},
                    },
                    "head": {
                        "sha": self.state.current_head,
                        "ref": self.state.current_head_ref,
                        "repo": self.state.current_head_repository,
                    },
                    "merge_commit_sha": self.state.current_merge,
                },
            )
            return
        if method == "GET" and path == "/repos/backbay-labs/ambush/pulls":
            query = urllib.parse.parse_qs(parsed.query)
            page = int(query.get("page", ["1"])[0])
            pulls: list[dict[str, object]] = []
            if page == 1:
                pulls.append(
                    {
                        "number": 17,
                        "state": self.state.current_state,
                        "base": {
                            "sha": self.state.current_base,
                            "ref": self.state.current_ref,
                            "repo": {"id": service.REPOSITORY_ID},
                        },
                        "head": {
                            "sha": self.state.current_head,
                            "ref": self.state.current_head_ref,
                            "repo": self.state.current_head_repository,
                        },
                        "merge_commit_sha": self.state.current_merge,
                    }
                )
            self._send(
                200,
                pulls,
            )
            return
        commit_prefix = "/repos/backbay-labs/ambush/git/commits/"
        if method == "GET" and path.startswith(commit_prefix):
            revision = path.removeprefix(commit_prefix)
            tree_sha = self.state.commit_trees.get(revision)
            if tree_sha is None:
                self._send(404, {"message": "commit not found"})
            else:
                self._send(
                    200,
                    {
                        "sha": revision,
                        "tree": {"sha": tree_sha},
                        "parents": [
                            {"sha": parent} for parent in self.state.commit_parents[revision]
                        ],
                    },
                )
            return
        tree_prefix = "/repos/backbay-labs/ambush/git/trees/"
        if method == "GET" and path.startswith(tree_prefix):
            revision = path.removeprefix(tree_prefix)
            document = self.state.trees.get(revision)
            if document is None:
                self._send(404, {"message": "tree not found"})
            else:
                self._send(200, document)
            return
        blob_prefix = "/repos/backbay-labs/ambush/git/blobs/"
        if method == "GET" and path.startswith(blob_prefix):
            object_id = path.removeprefix(blob_prefix)
            contents = self.state.blobs.get(object_id)
            if contents is None:
                self._send(404, {"message": "blob not found"})
            else:
                self._send(
                    200,
                    {
                        "sha": object_id,
                        "encoding": "base64",
                        "content": base64.b64encode(contents).decode(),
                        "size": len(contents),
                    },
                )
            return
        if method == "GET" and path == "/repos/backbay-labs/ambush/actions/runs/777":
            self._send(
                200,
                {
                    "id": 777,
                    "run_attempt": self.state.run_attempt,
                    "path": self.state.run_path,
                    "event": self.state.run_event,
                    "status": self.state.run_status,
                    "conclusion": self.state.run_conclusion,
                    "head_sha": self.state.run_head_sha,
                    "head_branch": self.state.current_head_ref,
                    "head_repository": self.state.current_head_repository,
                    "repository": {"id": service.REPOSITORY_ID},
                    "pull_requests": self.state.run_pull_requests,
                },
            )
            return
        if (
            method == "GET"
            and path.startswith("/repos/backbay-labs/ambush/commits/")
            and path.endswith("/check-runs")
        ):
            head_sha = path.split("/")[-2]
            checks = [check for check in self.state.checks if check.get("head_sha") == head_sha]
            query = urllib.parse.parse_qs(parsed.query)
            page = int(query.get("page", ["1"])[0])
            barrier = self.state.empty_check_get_barrier
            should_wait = False
            if barrier is not None and page == 1 and not checks:
                with self.state.lock:
                    if self.state.empty_check_get_waiters < barrier.parties:
                        self.state.empty_check_get_waiters += 1
                        should_wait = True
            if should_wait:
                barrier.wait(timeout=5)
            start = (page - 1) * 100
            self._send(
                200,
                {
                    "total_count": (
                        len(checks)
                        if self.state.check_total_override is None
                        else self.state.check_total_override
                    ),
                    "check_runs": checks[start : start + 100],
                },
            )
            return
        if (
            method == "GET"
            and path
            == f"/repos/backbay-labs/ambush/actions/runs/777/attempts/{self.state.run_attempt}/jobs"
        ):
            query = urllib.parse.parse_qs(parsed.query)
            page = int(query.get("page", ["1"])[0])
            start = (page - 1) * 100
            self._send(
                200,
                {"total_count": len(self.state.jobs), "jobs": self.state.jobs[start : start + 100]},
            )
            return
        if method == "POST" and path == "/repos/backbay-labs/ambush/check-runs":
            assert body is not None
            created = dict(body)
            created["id"] = self.state.next_check_id
            created["app"] = {"id": APP_ID}
            self.state.next_check_id += 1
            self.state.checks.append(created)
            if self.state.check_post_barrier is not None:
                self.state.check_post_barrier.wait(timeout=5)
            self._send(201, created)
            return
        check_prefix = "/repos/backbay-labs/ambush/check-runs/"
        if method == "PATCH" and path.startswith(check_prefix):
            check_id = int(path.removeprefix(check_prefix))
            for check in self.state.checks:
                if check.get("id") == check_id:
                    assert body is not None
                    check.update(body)
                    self._send(200, check)
                    return
            self._send(404, {"message": "check not found"})
            return
        self._send(404, {"message": f"unhandled {method} {path}"})

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def log_message(self, format_string: str, *arguments: object) -> None:
        pass


class ServiceIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.policy = root / "policy.toml"
        self.transitions = root / "transitions.toml"
        (root / "canonical").mkdir()
        (root / "canonical/ci.yml").write_bytes(CI_WORKFLOW)
        self.policy.write_text(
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
            f"invariants = {_toml_array({INVARIANT_A, INVARIANT_B})}\n"
            f"omissions = {_toml_array({OMISSION_A})}\n\n"
            "[execution]\n"
            'workflow_path = ".github/workflows/ci.yml"\n'
            'canonical_workflow_path = "canonical/ci.yml"\n'
            f'workflow_sha256 = "{hashlib.sha256(CI_WORKFLOW).hexdigest()}"\n'
            'mapping_script_path = "tools/check-mapping.sh"\n'
            f'mapping_script_sha256 = "{hashlib.sha256(MAPPING_SCRIPT).hexdigest()}"\n'
            'mapping_job_name = "mapping-contract"\n'
            'mapping_command = "tools/check-mapping.sh"\n'
            f'mapping_shell = {json.dumps(PINNED_SHELL)}\n'
            'negative_script_path = "tools/check-negative-registry.sh"\n'
            f'negative_script_sha256 = "{hashlib.sha256(NEGATIVE_SCRIPT).hexdigest()}"\n'
            'negative_job_name = "negative-registry-contract"\n'
            'negative_command = "tools/check-negative-registry.sh"\n'
            f'negative_shell = {json.dumps(PINNED_SHELL)}\n',
            encoding="utf-8",
        )
        self.transitions.write_text("schema_version = 3\n", encoding="utf-8")
        self.state = FakeGitHubState()
        base_files = _semantic_files({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        self.state.add_tree(BASE_SHA, base_files)
        self.state.add_tree(HEAD_SHA, dict(base_files), parents=[BASE_SHA])
        self.state.add_tree(MERGE_SHA, dict(base_files), parents=[BASE_SHA, HEAD_SHA])
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHubHandler)
        self.server.state = self.state  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        api_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.config = service.Config(
            app_id=APP_ID,
            webhook_secret=WEBHOOK_SECRET,
            private_key_pem=TEST_RSA_PRIVATE_KEY,
            api_url=api_url,
            policy_path=self.policy,
            transitions_path=self.transitions,
            port=0,
            allow_insecure_loopback=True,
        )
        self.jwt_patch = mock.patch.object(service, "create_app_jwt", return_value="test.jwt.signature")
        self.jwt_mock = self.jwt_patch.start()
        self.application = service.WebhookApplication(self.config)
        self.assertTrue(self.application.refresh_readiness())
        self.state.requests.clear()

    def tearDown(self) -> None:
        self.application.close(timeout=5)
        self.jwt_patch.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temporary.cleanup()

    def payload(self, **changes: object) -> bytes:
        document: dict[str, object] = {
            "action": "synchronize",
            "number": 17,
            "repository": {"id": service.REPOSITORY_ID, "full_name": service.REPOSITORY},
            "installation": {"id": 99},
            "pull_request": {
                "base": {"sha": BASE_SHA, "ref": "main", "repo": {"id": service.REPOSITORY_ID}},
                "head": {
                    "sha": HEAD_SHA,
                    "ref": self.state.current_head_ref,
                    "repo": self.state.current_head_repository,
                },
                "merge_commit_sha": MERGE_SHA,
            },
        }
        document.update(changes)
        return json.dumps(document, separators=(",", ":")).encode()

    def workflow_payload(
        self,
        *,
        head_sha: str = HEAD_SHA,
        base_sha: str = BASE_SHA,
        path: str = ".github/workflows/ci.yml",
        event: str = "pull_request",
        conclusion: str = "success",
        run_attempt: int = RUN_ATTEMPT,
        bind_api: bool = True,
        **changes: object,
    ) -> bytes:
        if bind_api:
            self.state.run_head_sha = head_sha
            self.state.run_path = path
            self.state.run_event = event
            self.state.run_conclusion = conclusion
            self.state.run_attempt = run_attempt
        document: dict[str, object] = {
            "action": "completed",
            "repository": {"id": service.REPOSITORY_ID, "full_name": service.REPOSITORY},
            "installation": {"id": 99},
            "workflow_run": {
                "id": 777,
                "path": path,
                "event": event,
                "status": "completed",
                "conclusion": conclusion,
                "head_sha": head_sha,
                "run_attempt": run_attempt,
                "head_branch": self.state.current_head_ref,
                "head_repository": self.state.current_head_repository,
                "pull_requests": [],
            },
        }
        document.update(changes)
        return json.dumps(document, separators=(",", ":")).encode()

    def headers(self, body: bytes, **changes: str) -> dict[str, str]:
        result = {
            "x-hub-signature-256": "sha256=" + hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest(),
            "x-github-event": "pull_request",
            "x-github-delivery": "delivery-1",
        }
        result.update(changes)
        return result

    def handle(self, body: bytes | None = None, headers: dict[str, str] | None = None):
        actual_body = body or self.payload()
        return self.application.handle_webhook(headers or self.headers(actual_body), actual_body)

    def handle_workflow(self, body: bytes | None = None):
        actual_body = body or self.workflow_payload()
        headers = self.headers(actual_body, **{"x-github-event": "workflow_run"})
        return self.application.handle_webhook(headers, actual_body)

    def app_checks(self) -> list[dict[str, object]]:
        return [check for check in self.state.checks if check.get("app") == {"id": APP_ID}]

    def queued_workflow_body(self, run_id: int, head_repository_id: int) -> bytes:
        document = json.loads(self.workflow_payload())
        workflow_run = document["workflow_run"]
        workflow_run["id"] = run_id
        workflow_run["head_repository"] = {
            "id": head_repository_id,
            "owner": {"login": f"fork-{head_repository_id}"},
        }
        return json.dumps(document, separators=(",", ":")).encode()

    def test_pull_request_event_is_unsubscribed_and_ignored_without_github_work(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status, response = self.handle()

        self.assertEqual((status, response["status"]), (202, "ignored"))
        self.assertEqual(self.app_checks(), [])
        self.assertEqual(self.state.requests, [])
        captured = stdout.getvalue() + stderr.getvalue() + json.dumps(response)
        self.assertNotIn("installation-token", captured)
        self.assertNotIn("test.jwt.signature", captured)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", captured)

    def test_invalid_signature_is_rejected_without_github_requests(self) -> None:
        body = self.payload()
        headers = self.headers(body, **{"x-hub-signature-256": "sha256=" + "0" * 64})

        status, _ = self.handle(body, headers)

        self.assertEqual(status, 401)
        self.assertEqual(self.state.requests, [])

    def test_unusable_rsa_private_key_is_rejected_at_application_startup(self) -> None:
        invalid_config = service.Config(
            app_id=self.config.app_id,
            webhook_secret=self.config.webhook_secret,
            private_key_pem=b"not an RSA private key",
            api_url=self.config.api_url,
            policy_path=self.config.policy_path,
            transitions_path=self.config.transitions_path,
            port=self.config.port,
            allow_insecure_loopback=True,
        )
        with self.assertRaisesRegex(service.ServiceError, "private key"):
            service.WebhookApplication(invalid_config)

    def test_application_startup_proves_the_configured_key_can_sign(self) -> None:
        self.jwt_mock.reset_mock()

        application = service.WebhookApplication(self.config)

        self.assertFalse(application.ready)
        self.jwt_mock.assert_called_once_with(APP_ID, TEST_RSA_PRIVATE_KEY)

    def test_application_startup_pins_exact_repository_installation_before_ready(self) -> None:
        self.state.requests.clear()

        application = service.WebhookApplication(self.config)
        self.assertFalse(application.ready)
        self.assertTrue(application.refresh_readiness())

        self.assertTrue(application.ready)
        self.assertEqual(application._installation_id, 99)
        self.assertEqual(
            [(method, urllib.parse.urlparse(path).path) for method, path, _ in self.state.requests],
            [
                ("GET", "/app"),
                ("GET", "/repos/backbay-labs/ambush/installation"),
            ],
        )

    def test_application_startup_rejects_repository_installation_for_wrong_app(self) -> None:
        self.state.api_installation_app_id = APP_ID + 1

        application = service.WebhookApplication(self.config)

        self.assertFalse(application.refresh_readiness())
        self.assertFalse(application.ready)

    def test_startup_secondary_limit_stays_live_not_ready_and_recovers_after_deadline(self) -> None:
        self.state.app_failures = 1
        self.state.app_retry_after = "60"
        started = int(time.time())
        self.state.requests.clear()

        application = service.WebhookApplication(self.config)
        self.assertFalse(application.refresh_readiness())
        requests_after_limit = list(self.state.requests)

        self.assertFalse(application.ready)
        self.assertEqual(len(requests_after_limit), 1)
        self.assertFalse(application.refresh_readiness())
        self.assertEqual(self.state.requests, requests_after_limit)
        with mock.patch.object(service.time, "time", return_value=started + 61):
            self.assertTrue(application.refresh_readiness())
        self.assertTrue(application.ready)
        self.assertEqual(application._installation_id, 99)

    def test_healthz_stays_live_and_webhooks_fail_closed_during_readiness_backoff(self) -> None:
        self.state.app_failures = 1
        self.state.app_retry_after = "60"
        self.state.requests.clear()
        application = service.WebhookApplication(self.config)
        server = ThreadingHTTPServer(("127.0.0.1", 0), service._Handler)
        server.application = application  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        application.start_readiness_worker()
        try:
            deadline = time.monotonic() + 2
            while not self.state.requests and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(self.state.requests)
            with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}/healthz", timeout=2
            ) as response:
                self.assertEqual((response.status, json.load(response)), (200, {"status": "ok"}))
            with self.assertRaises(urllib.error.HTTPError) as not_ready:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{server.server_address[1]}/readyz", timeout=2
                )
            self.assertEqual(not_ready.exception.code, 503)
            body = self.workflow_payload()
            headers = self.headers(body, **{"x-github-event": "workflow_run"})
            self.assertEqual(
                application.enqueue_webhook(headers, body),
                (503, {"error": "assurance service is not ready; manually redeliver"}),
            )
            self.assertEqual(len(self.state.requests), 1)
        finally:
            application.close(timeout=2)
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_application_startup_rejects_a_valid_key_for_the_wrong_app_identity(self) -> None:
        self.state.api_app_id = APP_ID + 1

        application = service.WebhookApplication(self.config)

        self.assertFalse(application.refresh_readiness())
        self.assertFalse(application.ready)

    def test_unrelated_app_jwt_rate_bucket_cannot_poison_installation_reserve(self) -> None:
        self.state.rate_limit_remaining = 1
        application = service.WebhookApplication(self.config)
        self.assertTrue(application.refresh_readiness())
        self.assertTrue(application.ready)
        self.state.requests.clear()
        self.state.rate_limit_remaining = 4_999

        body = self.workflow_payload()
        headers = self.headers(body, **{"x-github-event": "workflow_run"})
        status, response = application.handle_webhook(headers, body)

        self.assertEqual((status, response["conclusion"]), (200, "success"))

    def test_non_workflow_event_families_are_ignored_before_authentication(self) -> None:
        cases = [
            (self.payload(repository={"id": 7, "full_name": "attacker/ambush"}), None),
            (self.payload(action="closed"), None),
            (self.payload(), {"x-github-event": "push"}),
            (
                self.payload(
                    pull_request={
                        "base": {"sha": BASE_SHA, "ref": "other", "repo": {"id": service.REPOSITORY_ID}},
                        "head": {"sha": HEAD_SHA},
                    }
                ),
                None,
            ),
        ]
        for body, changed_headers in cases:
            with self.subTest(body=body):
                headers = self.headers(body, **(changed_headers or {}))
                status, response = self.handle(body, headers)
                self.assertEqual((status, response["status"]), (202, "ignored"))
        self.assertEqual(self.state.requests, [])

    def test_stale_pull_request_event_does_not_create_check_or_api_work(self) -> None:
        self.state.current_head = "c" * 40

        status, response = self.handle()

        self.assertEqual((status, response["reason"]), (202, "event"))
        self.assertEqual(self.app_checks(), [])
        self.assertEqual(self.state.requests, [])

    def test_duplicate_pull_request_delivery_remains_read_only(self) -> None:
        first = self.handle()
        second = self.handle()

        self.assertEqual(first[1]["status"], "ignored")
        self.assertEqual(second[1]["status"], "ignored")
        self.assertEqual(self.app_checks(), [])
        creates = [request for request in self.state.requests if request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")]
        self.assertEqual(creates, [])

    def test_same_name_actions_check_is_ignored_by_read_only_pr_event(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)
        self.state.checks.append(
            {
                "id": 55,
                "name": self.application.check_name,
                "external_id": external_id,
                "head_sha": HEAD_SHA,
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            }
        )

        status, response = self.handle()

        self.assertEqual((status, response["status"]), (202, "ignored"))
        self.assertEqual(len(self.app_checks()), 0)
        self.assertEqual(self.state.checks[0]["app"], {"id": 15368})

    def test_semantic_removal_workflow_writes_no_required_check(self) -> None:
        self.state.add_tree(HEAD_SHA, _semantic_files({INVARIANT_A}, {OMISSION_A}))
        self.state.add_tree(
            MERGE_SHA,
            _semantic_files({INVARIANT_A}, {OMISSION_A}),
            parents=[BASE_SHA, HEAD_SHA],
        )

        status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [])

    def test_truncated_tree_workflow_writes_no_required_check(self) -> None:
        self.state.trees[self.state.commit_trees[HEAD_SHA]]["truncated"] = True

        status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [])

    def test_exact_successful_workflow_and_two_jobs_promote_once(self) -> None:
        first_status, first = self.handle_workflow()
        second_status, second = self.handle_workflow()

        self.assertEqual((first_status, first["conclusion"]), (200, "success"))
        self.assertEqual((second_status, second["conclusion"]), (200, "success"))
        [check] = self.app_checks()
        self.assertEqual(check["status"], "completed")
        self.assertEqual(check["conclusion"], "success")
        self.assertIn("both distinct required jobs succeeded", check["output"]["summary"])
        creates = [
            request
            for request in self.state.requests
            if request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
        ]
        self.assertEqual(len(creates), 1)

    def test_workflow_before_pull_request_creates_success_and_late_pr_cannot_demote(self) -> None:
        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        [check] = self.app_checks()
        before = dict(check)

        pr_status, pr_response = self.handle()

        self.assertEqual((pr_status, pr_response["status"]), (202, "ignored"))
        self.assertEqual(self.app_checks(), [before])

    def test_wrong_workflow_run_event_or_head_cannot_create_required_check(self) -> None:
        cases = [
            {"path": ".github/workflows/forged.yml"},
            {"event": "push"},
            {"head_sha": "c" * 40},
        ]

        for arguments in cases:
            with self.subTest(arguments=arguments):
                self.state.checks.clear()
                body = self.workflow_payload(**arguments)
                status, response = self.handle_workflow(body)
                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])

    def test_successful_run_with_missing_duplicate_or_skipped_gate_job_writes_nothing(self) -> None:
        cases = [
            [self.state.jobs[0]],
            [self.state.jobs[0], dict(self.state.jobs[0]), self.state.jobs[1]],
            [self.state.jobs[0], {**self.state.jobs[1], "conclusion": "skipped"}],
        ]
        for jobs in cases:
            with self.subTest(jobs=jobs):
                self.state.checks.clear()
                self.state.jobs = jobs
                status, response = self.handle_workflow()
                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])

    def test_exact_workflow_failure_or_cancellation_writes_no_external_check(self) -> None:
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.state.checks.clear()
                status, response = self.handle_workflow(
                    self.workflow_payload(conclusion=conclusion)
                )
                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])

    def test_failed_redelivery_never_demotes_existing_success(self) -> None:
        self.handle_workflow()
        [success] = self.app_checks()
        writes_before = [
            request
            for request in self.state.requests
            if request[0] == "PATCH"
            or request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
        ]

        status, response = self.handle_workflow(self.workflow_payload(conclusion="failure"))

        writes_after = [
            request
            for request in self.state.requests
            if request[0] == "PATCH"
            or request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
        ]
        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [success])
        self.assertEqual(writes_after, writes_before)

    def test_failed_workflow_then_delayed_pr_still_has_no_required_check(self) -> None:
        workflow_status, workflow_response = self.handle_workflow(
            self.workflow_payload(conclusion="failure")
        )
        pr_status, pr_response = self.handle()

        self.assertEqual((workflow_status, workflow_response["status"]), (202, "blocked"))
        self.assertEqual((pr_status, pr_response["status"]), (202, "ignored"))
        self.assertEqual(self.app_checks(), [])

    def test_attempt_specific_jobs_reject_mixed_attempt_inventory_without_write(self) -> None:
        self.state.jobs[1]["run_attempt"] = RUN_ATTEMPT - 1

        status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [])
        jobs_requests = [
            request[1]
            for request in self.state.requests
            if "/actions/runs/777/" in request[1] and request[1].endswith("jobs?per_page=100&page=1")
        ]
        self.assertEqual(
            jobs_requests,
            [
                f"/repos/backbay-labs/ambush/actions/runs/777/attempts/{RUN_ATTEMPT}/jobs"
                "?per_page=100&page=1"
            ],
        )

    def test_attempt_specific_jobs_paginate_beyond_100(self) -> None:
        filler = [
            {
                "id": 1000 + index,
                "name": f"optional-{index}",
                "status": "completed",
                "conclusion": "success",
                "run_attempt": RUN_ATTEMPT,
            }
            for index in range(101)
        ]
        self.state.jobs = [self.state.jobs[0], self.state.jobs[1], *filler]

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        job_pages = [
            urllib.parse.parse_qs(urllib.parse.urlparse(request[1]).query).get("page")
            for request in self.state.requests
            if request[0] == "GET" and "/attempts/2/jobs?" in request[1]
        ]
        self.assertEqual(job_pages, [["1"], ["2"]])

    def test_payload_attempt_must_match_exact_queried_run_attempt(self) -> None:
        body = self.workflow_payload(run_attempt=RUN_ATTEMPT - 1, bind_api=False)

        status, response = self.handle_workflow(body)

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [])

    def test_fork_run_with_empty_pull_request_array_resolves_live_pr(self) -> None:
        body = self.workflow_payload()
        self.assertEqual(json.loads(body)["workflow_run"]["pull_requests"], [])

        status, response = self.handle_workflow(body)

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        pull_queries = [
            request[1]
            for request in self.state.requests
            if request[0] == "GET" and request[1].startswith("/repos/backbay-labs/ambush/pulls?")
        ]
        self.assertTrue(pull_queries)
        decoded = urllib.parse.parse_qs(urllib.parse.urlparse(pull_queries[0]).query)
        self.assertEqual(decoded["head"], ["fork-owner:feature"])
        self.assertEqual(decoded["base"], ["main"])

    def test_run_head_is_pr_head_and_both_job_names_bind_live_test_merge(self) -> None:
        body = self.workflow_payload()
        self.assertEqual(json.loads(body)["workflow_run"]["head_sha"], HEAD_SHA)
        self.assertEqual(
            [job["name"] for job in self.state.jobs],
            [
                f"mapping-contract ({MERGE_SHA})",
                f"negative-registry-contract ({MERGE_SHA})",
            ],
        )

        status, response = self.handle_workflow(body)

        self.assertEqual((status, response["conclusion"]), (200, "success"))

    def test_merge_commit_parent_or_protected_blob_mismatch_never_writes(self) -> None:
        cases = ("parents", "protected-blob")
        for case in cases:
            with self.subTest(case=case):
                self.state.checks.clear()
                if case == "parents":
                    self.state.commit_parents[MERGE_SHA] = [BASE_SHA, "c" * 40]
                else:
                    files = _semantic_files({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
                    files[".github/workflows/ci.yml"] += b"\n# merge-only mutation\n"
                    self.state.add_tree(MERGE_SHA, files, parents=[BASE_SHA, HEAD_SHA])

                status, response = self.handle_workflow()

                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])
                self.state.add_tree(
                    MERGE_SHA,
                    _semantic_files({INVARIANT_A, INVARIANT_B}, {OMISSION_A}),
                    parents=[BASE_SHA, HEAD_SHA],
                )

    def test_same_name_actions_check_is_irrelevant_to_successful_workflow(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)
        self.state.checks.append(
            {
                "id": 55,
                "name": self.application.check_name,
                "external_id": external_id,
                "head_sha": HEAD_SHA,
                "app": {"id": 15368},
                "status": "completed",
                "conclusion": "success",
            }
        )

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        self.assertEqual(len(self.app_checks()), 1)
        self.assertEqual(self.state.checks[0]["app"], {"id": 15368})

    def test_check_inventory_paginates_beyond_100_and_reuses_exact_app_success(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)
        for check_id in range(1, 102):
            self.state.checks.append(
                {
                    "id": check_id,
                    "name": self.application.check_name,
                    "external_id": external_id,
                    "head_sha": HEAD_SHA,
                    "app": {"id": 15368},
                    "status": "completed",
                    "conclusion": "success",
                }
            )
        self.state.checks.append(
            {
                "id": 500,
                "name": self.application.check_name,
                "external_id": external_id,
                "head_sha": HEAD_SHA,
                "app": {"id": APP_ID},
                "status": "completed",
                "conclusion": "success",
            }
        )

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        creates = [
            request
            for request in self.state.requests
            if request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
        ]
        self.assertEqual(creates, [])
        pages = [
            urllib.parse.parse_qs(urllib.parse.urlparse(request[1]).query).get("page")
            for request in self.state.requests
            if request[0] == "GET"
            and urllib.parse.urlparse(request[1]).path.endswith("/check-runs")
            and urllib.parse.parse_qs(urllib.parse.urlparse(request[1]).query).get("check_name")
            == [self.application.check_name]
            and urllib.parse.parse_qs(urllib.parse.urlparse(request[1]).query).get("page")
            == ["2"]
        ]
        self.assertEqual(pages, [["2"]])

    def test_transition_expiring_during_check_inventory_never_starts_success_write(self) -> None:
        original_verify = service.verify_snapshots
        expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=0.02)

        def expiring_result(*arguments: object, **keywords: object):
            result = original_verify(*arguments, **keywords)
            return dataclasses.replace(
                result,
                authorization_kind="transition",
                authorization_id="reviewed-transition",
                authorization_expires_at=expires,
            )

        def delayed_empty_inventory(*arguments: object, **keywords: object):
            time.sleep(0.05)
            return []

        with mock.patch.object(service, "verify_snapshots", side_effect=expiring_result), mock.patch.object(
            self.application, "_list_checks", side_effect=delayed_empty_inventory
        ), mock.patch.object(service, "MIN_TRANSITION_WRITE_TTL_SECONDS", 0.001):
            status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertFalse(
            any(
                request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
                or request[0] == "PATCH"
                for request in self.state.requests
            )
        )

    def test_success_summary_binds_execution_and_generation_without_candidate_bytes(self) -> None:
        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        [check] = self.app_checks()
        summary = check["output"]["summary"]
        self.assertIn("run_id=777", summary)
        self.assertIn(f"attempt={RUN_ATTEMPT}", summary)
        self.assertIn(f"merge_sha={MERGE_SHA}", summary)
        self.assertIn("authorization=none", summary)
        self.assertIn(f"generation={self.application.generation_digest}", summary)
        self.assertNotIn(MAPPING_SCRIPT.decode(), summary)

    def test_exact_bootstrap_promotes_through_github_snapshot_adapter(self) -> None:
        self.state.add_tree(
            BASE_SHA,
            {".github/workflows/ci.yml": CI_WORKFLOW},
        )
        candidate_files = _semantic_files(
            {INVARIANT_A, INVARIANT_B}, {OMISSION_A}
        )
        self.state.add_tree(HEAD_SHA, candidate_files, parents=[BASE_SHA])
        self.state.add_tree(
            MERGE_SHA,
            candidate_files,
            parents=[BASE_SHA, HEAD_SHA],
        )
        policy_digest = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        self.transitions.write_text(
            "schema_version = 3\n\n"
            "[[bootstrap]]\n"
            'id = "fixture-initial-floor"\n'
            f"repository_id = {service.REPOSITORY_ID}\n"
            "pull_request = 17\n"
            f'base_commit = "{BASE_SHA}"\n'
            f'head_commit = "{HEAD_SHA}"\n'
            f'policy_digest = "{policy_digest}"\n'
            'expires_at = "2099-01-01T00:00:00Z"\n'
            'reason = "Establish the first externally reviewed semantic floor."\n'
            'review = "https://github.com/backbay-labs/.github/pull/999"\n',
            encoding="utf-8",
        )
        self.application.close(timeout=5)
        self.application = service.WebhookApplication(self.config)
        self.assertTrue(self.application.refresh_readiness())
        self.state.requests.clear()

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        [check] = self.app_checks()
        self.assertIn(
            "authorization=bootstrap:fixture-initial-floor",
            check["output"]["summary"],
        )

    def test_check_total_count_mismatch_fails_without_write(self) -> None:
        self.state.check_total_override = 1

        status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(self.app_checks(), [])

    def test_valid_success_converges_every_exact_app_owned_duplicate(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)
        self.state.checks.extend(
            [
                {
                    "id": 501,
                    "name": self.application.check_name,
                    "external_id": external_id,
                    "head_sha": HEAD_SHA,
                    "app": {"id": APP_ID},
                    "status": "completed",
                    "conclusion": "failure",
                },
                {
                    "id": 502,
                    "name": self.application.check_name,
                    "external_id": external_id,
                    "head_sha": HEAD_SHA,
                    "app": {"id": APP_ID},
                    "status": "in_progress",
                },
            ]
        )

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        self.assertTrue(
            all(
                check.get("status") == "completed" and check.get("conclusion") == "success"
                for check in self.app_checks()
            )
        )
        patched_ids = {
            int(urllib.parse.urlparse(request[1]).path.rsplit("/", 1)[-1])
            for request in self.state.requests
            if request[0] == "PATCH"
        }
        self.assertEqual(patched_ids, {501, 502})

    def test_concurrent_success_creates_only_identical_successes_and_converges_duplicates(self) -> None:
        second_application = service.WebhookApplication(self.config)
        self.assertTrue(second_application.refresh_readiness())
        # Two independent transport locks model separate historical processes;
        # within one deployed process every client uses the module-global lock.
        second_application.api._transport_lock = threading.Lock()
        self.state.requests.clear()
        self.state.empty_check_get_barrier = threading.Barrier(2)
        self.state.check_post_barrier = threading.Barrier(2)
        results: list[tuple[int, dict[str, object]]] = []
        errors: list[BaseException] = []
        body = self.workflow_payload()
        headers = self.headers(body, **{"x-github-event": "workflow_run"})

        def deliver(application: service.WebhookApplication) -> None:
            try:
                results.append(application.handle_webhook(headers, body))
            except BaseException as error:  # pragma: no cover - surfaced by assertion
                errors.append(error)

        threads = [
            threading.Thread(target=deliver, args=(application,))
            for application in (self.application, second_application)
        ]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        finally:
            second_application.close(timeout=5)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(
            sorted((status, response.get("conclusion")) for status, response in results),
            [(200, "success"), (200, "success")],
        )
        self.assertEqual(len(self.app_checks()), 2)
        external_ids = {check.get("external_id") for check in self.app_checks()}
        self.assertEqual(external_ids, {self.application._external_id(BASE_SHA, HEAD_SHA)})
        self.assertTrue(
            all(
                check.get("status") == "completed" and check.get("conclusion") == "success"
                for check in self.app_checks()
            )
        )

    def test_external_identity_is_pr_independent_and_generation_bound(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)

        self.assertNotIn(":17:", external_id)
        self.assertEqual(
            external_id,
            f"ambush-assurance:v3:{service.REPOSITORY_ID}:{BASE_SHA}:{HEAD_SHA}:"
            f"{self.application.generation_digest}",
        )

    def test_delivery_id_is_log_metadata_not_correctness_authority(self) -> None:
        body = self.workflow_payload()
        headers = self.headers(
            body,
            **{"x-github-event": "workflow_run", "x-github-delivery": ""},
        )

        status, response = self.application.handle_webhook(headers, body)

        self.assertEqual((status, response["conclusion"]), (200, "success"))

    def test_synchronize_new_head_preserves_old_commit_success_and_writes_nothing(self) -> None:
        self.handle_workflow()
        old_check = self.app_checks()[0]
        self.assertEqual(old_check["conclusion"], "success")

        new_head = "c" * 40
        new_merge = "e" * 40
        new_files = _semantic_files({INVARIANT_A, INVARIANT_B}, {OMISSION_A})
        self.state.add_tree(new_head, new_files, parents=[BASE_SHA])
        self.state.add_tree(new_merge, new_files, parents=[BASE_SHA, new_head])
        self.state.current_head = new_head
        self.state.current_merge = new_merge
        new_payload = self.payload(
            pull_request={
                "base": {"sha": BASE_SHA, "ref": "main", "repo": {"id": service.REPOSITORY_ID}},
                "head": {
                    "sha": new_head,
                    "ref": self.state.current_head_ref,
                    "repo": self.state.current_head_repository,
                },
                "merge_commit_sha": new_merge,
            }
        )

        status, response = self.handle(new_payload, self.headers(new_payload))

        self.assertEqual((status, response["status"]), (202, "ignored"))
        self.assertEqual(self.app_checks(), [old_check])

    def test_application_caps_signed_webhook_body_before_github_api(self) -> None:
        body = b"x" * 33
        with mock.patch.object(service, "MAX_WEBHOOK_BYTES", 32):
            status, _ = self.handle(body, self.headers(body))

        self.assertEqual(status, 413)
        self.assertEqual(self.state.requests, [])

    def test_each_request_scoped_github_budget_exhaustion_writes_no_check(self) -> None:
        cases = [
            ("MAX_GITHUB_API_CALLS", 2),
            ("MAX_GITHUB_RESPONSE_BYTES", 64),
            ("MAX_GITHUB_TREE_ENTRIES", 1),
            ("MAX_GITHUB_BLOBS", 0),
            ("MAX_GITHUB_DECODED_BLOB_BYTES", 1),
            ("MAX_GITHUB_WORK_SECONDS", 0.0),
        ]
        for setting, value in cases:
            with self.subTest(setting=setting), mock.patch.object(service, setting, value):
                self.state.checks.clear()
                self.state.requests.clear()

                status, response = self.handle_workflow()

                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])
                check_writes = [
                    request
                    for request in self.state.requests
                    if request[0] == "PATCH"
                    or request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
                ]
                self.assertEqual(check_writes, [])

    def test_excessive_exact_duplicate_upserts_are_rejected_before_any_write(self) -> None:
        external_id = self.application._external_id(BASE_SHA, HEAD_SHA)
        self.state.checks.extend(
            {
                "id": 2000 + index,
                "name": self.application.check_name,
                "external_id": external_id,
                "head_sha": HEAD_SHA,
                "app": {"id": APP_ID},
                "status": "in_progress",
            }
            for index in range(101)
        )

        status, response = self.handle_workflow()

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertTrue(all(check.get("status") == "in_progress" for check in self.app_checks()))
        self.assertFalse(any(request[0] == "PATCH" for request in self.state.requests))

    def test_post_hmac_queue_accepts_valid_delivery_while_both_verifiers_are_busy(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        state_lock = threading.Lock()
        active = 0
        processed: list[int] = []

        def blocked_verification(
            root: dict[str, object], *, retain_on_capacity: bool = False
        ):
            nonlocal active
            workflow_run = root["workflow_run"]
            assert isinstance(workflow_run, dict)
            processed.append(int(workflow_run["id"]))
            with state_lock:
                active += 1
                if active == service.MAX_CONCURRENT_VERIFICATIONS:
                    entered.set()
            if not release.is_set():
                release.wait(timeout=5)
            return 202, {"status": "blocked", "reason": "fixture"}

        with mock.patch.object(
            self.application, "_handle_workflow_run", side_effect=blocked_verification
        ):
            first_body = self.queued_workflow_body(701, 222)
            second_body = self.queued_workflow_body(702, 222)
            rejected_body = self.queued_workflow_body(704, 222)
            third_body = self.queued_workflow_body(703, 333)
            first = self.application.enqueue_webhook(
                self.headers(first_body, **{"x-github-event": "workflow_run"}), first_body
            )
            second = self.application.enqueue_webhook(
                self.headers(second_body, **{"x-github-event": "workflow_run"}), second_body
            )
            self.assertTrue(entered.wait(timeout=5))
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(
                        rejected_body, **{"x-github-event": "workflow_run"}
                    ),
                    rejected_body,
                ),
                (
                    503,
                    {
                        "error": "head repository verification limit reached; manually redeliver"
                    },
                ),
            )
            third = self.application.enqueue_webhook(
                self.headers(third_body, **{"x-github-event": "workflow_run"}), third_body
            )
            self.assertEqual(first, (202, {"status": "queued"}))
            self.assertEqual(second, (202, {"status": "queued"}))
            self.assertEqual(third, (202, {"status": "queued"}))
            release.set()
            self.application.wait_for_idle(timeout=5)
            self.assertIn(703, processed)

    def test_post_hmac_queue_deduplicates_exact_run_and_attempt(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        calls = 0

        def blocked_verification(
            root: dict[str, object], *, retain_on_capacity: bool = False
        ):
            nonlocal calls
            calls += 1
            entered.set()
            release.wait(timeout=5)
            return 202, {"status": "blocked", "reason": "fixture"}

        body = self.queued_workflow_body(710, 222)
        headers = self.headers(body, **{"x-github-event": "workflow_run"})
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), mock.patch.object(
            self.application, "_handle_workflow_run", side_effect=blocked_verification
        ):
            self.assertEqual(self.application.enqueue_webhook(headers, body)[0], 202)
            self.assertTrue(entered.wait(timeout=5))
            self.assertEqual(self.application.enqueue_webhook(headers, body)[0], 202)
            release.set()
            self.application.wait_for_idle(timeout=5)
        self.assertEqual(calls, 1)
        self.assertEqual(stderr.getvalue().count("webhook event=workflow_run"), 1)

    def test_queue_shutdown_drains_accepted_work_then_closes_admission(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        closed = threading.Event()
        result: list[bool] = []

        def blocked_verification(
            root: dict[str, object], *, retain_on_capacity: bool = False
        ):
            entered.set()
            release.wait(timeout=5)
            return 202, {"status": "blocked", "reason": "fixture"}

        body = self.queued_workflow_body(715, 222)
        headers = self.headers(body, **{"x-github-event": "workflow_run"})
        with mock.patch.object(
            self.application, "_handle_workflow_run", side_effect=blocked_verification
        ):
            self.assertEqual(self.application.enqueue_webhook(headers, body)[0], 202)
            self.assertTrue(entered.wait(timeout=5))

            def close_application() -> None:
                result.append(self.application.close(timeout=5))
                closed.set()

            closer = threading.Thread(target=close_application)
            closer.start()
            self.assertFalse(closed.wait(timeout=0.1))
            release.set()
            closer.join(timeout=5)

        self.assertEqual(result, [True])
        self.assertEqual(
            self.application.enqueue_webhook(headers, body),
            (503, {"error": "verification queue is closed; manually redeliver"}),
        )
        self.assertTrue(self.application.close(timeout=1))

    def test_full_post_hmac_queue_fails_closed_for_manual_redelivery(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        state_lock = threading.Lock()
        active = 0

        def blocked_verification(
            root: dict[str, object], *, retain_on_capacity: bool = False
        ):
            nonlocal active
            with state_lock:
                active += 1
                if active == service.MAX_CONCURRENT_VERIFICATIONS:
                    entered.set()
            if not release.is_set():
                release.wait(timeout=5)
            return 202, {"status": "blocked", "reason": "fixture"}

        with mock.patch.object(
            self.application, "_handle_workflow_run", side_effect=blocked_verification
        ):
            for run_id in (720, 721):
                body = self.queued_workflow_body(run_id, 220)
                self.assertEqual(
                    self.application.enqueue_webhook(
                        self.headers(body, **{"x-github-event": "workflow_run"}), body
                    )[0],
                    202,
                )
            self.assertTrue(entered.wait(timeout=5))
            for offset in range(service.MAX_QUEUED_VERIFICATIONS):
                body = self.queued_workflow_body(730 + offset, 300 + offset // 2)
                self.assertEqual(
                    self.application.enqueue_webhook(
                        self.headers(body, **{"x-github-event": "workflow_run"}), body
                    )[0],
                    202,
                )
            overflow = self.queued_workflow_body(799, 999)
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(overflow, **{"x-github-event": "workflow_run"}), overflow
                ),
                (503, {"error": "verification queue is full; manually redeliver"}),
            )
            release.set()
            self.application.wait_for_idle(timeout=5)

    def test_github_rate_headers_are_mandatory_and_fail_before_check_write(self) -> None:
        cases = (
            (None, int(time.time()) + 3600, "missing"),
            ("not-an-integer", int(time.time()) + 3600, "malformed"),
            (service.MIN_GITHUB_RATE_LIMIT_RESERVE - 1, int(time.time()) + 3600, "below"),
            (4_999, None, "missing-reset"),
            (4_999, "not-an-integer", "malformed-reset"),
        )
        for remaining, reset, label in cases:
            with self.subTest(label=label):
                application = service.WebhookApplication(self.config)
                self.assertTrue(application.refresh_readiness())
                self.state.requests.clear()
                self.state.checks.clear()
                self.state.rate_limit_remaining = remaining
                self.state.rate_limit_reset = reset

                body = self.workflow_payload()
                headers = self.headers(body, **{"x-github-event": "workflow_run"})
                status, response = application.handle_webhook(headers, body)

                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])
                self.assertFalse(
                    any(
                        request[0] == "PATCH"
                        or request[:2] == ("POST", "/repos/backbay-labs/ambush/check-runs")
                        for request in self.state.requests
                    )
                )
                self.state.rate_limit_remaining = 4_999
                self.state.rate_limit_reset = int(time.time()) + 3_600

    def test_github_rate_resource_and_limit_headers_are_bound(self) -> None:
        cases = (
            (None, 5_000, "missing-resource"),
            ("search", 5_000, "wrong-resource"),
            ("core", None, "missing-limit"),
            ("core", "bad", "malformed-limit"),
            ("core", 4_999, "below-installation-minimum"),
        )
        for resource, limit, label in cases:
            with self.subTest(label=label):
                application = service.WebhookApplication(self.config)
                self.assertTrue(application.refresh_readiness())
                self.state.requests.clear()
                self.state.checks.clear()
                self.state.rate_limit_resource = resource
                self.state.rate_limit_limit = limit
                body = self.workflow_payload()
                headers = self.headers(body, **{"x-github-event": "workflow_run"})

                status, response = application.handle_webhook(headers, body)

                self.assertEqual((status, response["status"]), (202, "blocked"))
                self.assertEqual(self.app_checks(), [])
                self.state.rate_limit_resource = "core"
                self.state.rate_limit_limit = 5_000

    def test_signed_events_cannot_switch_installation_identity(self) -> None:
        self.assertEqual(self.handle_workflow()[0], 200)
        self.state.requests.clear()
        body = self.workflow_payload(installation={"id": 100})

        status, response = self.handle_workflow(body)
        self.assertTrue(self.application.wait_for_installation_recheck(timeout=5))
        requests_after_recheck = list(self.state.requests)
        repeated_status, repeated_response = self.handle_workflow(body)

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(
            [
                (method, urllib.parse.urlparse(path).path)
                for method, path, _ in requests_after_recheck
            ],
            [
                ("GET", "/app"),
                ("GET", "/repos/backbay-labs/ambush/installation"),
            ],
        )
        self.assertEqual(
            (repeated_status, repeated_response["status"]), (202, "blocked")
        )
        self.assertEqual(self.state.requests, requests_after_recheck)
        self.assertTrue(self.application.ready)
        self.assertEqual(self.application._installation_id, 99)

    def test_old_signed_event_after_reinstall_cannot_tofu_pin_stale_installation(self) -> None:
        self.state.api_installation_id = 100
        self.assertEqual(
            self.application._probe_remote_identity("test.jwt.signature"), 100
        )
        self.state.requests.clear()
        old_body = self.workflow_payload(installation={"id": 99})

        old_status, old_response = self.handle_workflow(old_body)
        repeated_status, repeated_response = self.handle_workflow(old_body)

        self.assertEqual((old_status, old_response["status"]), (202, "blocked"))
        self.assertEqual(
            (repeated_status, repeated_response["status"]), (202, "blocked")
        )
        self.assertEqual(self.state.requests, [])
        self.assertTrue(self.application.ready)
        self.assertEqual(self.application._installation_id, 100)
        self.assertIn(99, self.application._authenticated_stale_installations)

    def test_reinstall_while_live_keeps_current_binding_until_github_rebinds(self) -> None:
        self.state.api_installation_id = 100
        new_body = self.workflow_payload(installation={"id": 100})
        recheck_entered = threading.Event()
        release_recheck = threading.Event()
        original_probe = self.application._probe_remote_identity

        def paused_probe(app_jwt: str) -> int:
            recheck_entered.set()
            self.assertTrue(release_recheck.wait(timeout=5))
            return original_probe(app_jwt)

        with mock.patch.object(
            self.application, "_probe_remote_identity", side_effect=paused_probe
        ):
            status, response = self.handle_workflow(new_body)
            self.assertTrue(recheck_entered.wait(timeout=5))
            self.assertTrue(self.application.ready)
            self.assertEqual(self.application._installation_id, 99)
            self.assertEqual(self.state.requests, [])
            release_recheck.set()
            self.assertTrue(self.application.wait_for_installation_recheck(timeout=5))

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertTrue(self.application.ready)
        self.assertEqual(self.application._installation_id, 100)
        self.assertEqual(
            [
                (method, urllib.parse.urlparse(path).path)
                for method, path, _ in self.state.requests
            ],
            [
                ("GET", "/app"),
                ("GET", "/repos/backbay-labs/ambush/installation"),
            ],
        )
        manual_status, manual_response = self.handle_workflow(new_body)
        self.assertEqual((manual_status, manual_response["conclusion"]), (200, "success"))

    def test_old_installation_replays_trigger_one_recheck_without_readiness_churn(self) -> None:
        self.state.api_installation_id = 100
        self.assertEqual(
            self.application._probe_remote_identity("test.jwt.signature"), 100
        )
        self.assertEqual(self.application._installation_id, 100)
        self.state.requests.clear()
        old_body = self.workflow_payload(installation={"id": 101})

        first = self.application.enqueue_webhook(
            self.headers(
                old_body,
                **{
                    "x-github-event": "workflow_run",
                    "x-github-delivery": "captured-old-delivery",
                },
            ),
            old_body,
        )
        self.assertEqual(first, (202, {"status": "ignored", "reason": "installation"}))
        self.assertTrue(self.application.wait_for_installation_recheck(timeout=5))
        requests_after_recheck = list(self.state.requests)
        self.assertEqual(
            [
                (method, urllib.parse.urlparse(path).path)
                for method, path, _ in requests_after_recheck
            ],
            [
                ("GET", "/app"),
                ("GET", "/repos/backbay-labs/ambush/installation"),
            ],
        )

        same_delivery = self.application.enqueue_webhook(
            self.headers(
                old_body,
                **{
                    "x-github-event": "workflow_run",
                    "x-github-delivery": "captured-old-delivery",
                },
            ),
            old_body,
        )
        distinct_delivery = self.application.enqueue_webhook(
            self.headers(
                old_body,
                **{
                    "x-github-event": "workflow_run",
                    "x-github-delivery": "distinct-old-delivery",
                },
            ),
            old_body,
        )

        self.assertEqual(same_delivery[1], {"status": "ignored", "reason": "installation"})
        self.assertEqual(distinct_delivery[1], {"status": "ignored", "reason": "installation"})
        self.assertEqual(self.state.requests, requests_after_recheck)
        self.assertTrue(self.application.ready)
        self.assertEqual(self.application._installation_id, 100)
        self.assertEqual(self.app_checks(), [])
        self.assertFalse(
            any(
                urllib.parse.urlparse(path).path.startswith("/app/installations/")
                for _, path, _ in self.state.requests
            )
        )
        self.assertIn(101, self.application._authenticated_stale_installations)

        self.state.api_installation_id = 102
        self.assertEqual(
            self.application._probe_remote_identity("test.jwt.signature"), 102
        )
        self.assertNotIn(101, self.application._authenticated_stale_installations)
        self.assertIn(100, self.application._authenticated_stale_installations)

    def test_completed_readiness_worker_can_be_restarted(self) -> None:
        application = service.WebhookApplication(self.config)
        calls = 0

        def successful_probe() -> bool:
            nonlocal calls
            calls += 1
            with application._readiness_lock:
                application.ready = True
                application._readiness_retryable = False
            return True

        with mock.patch.object(application, "refresh_readiness", side_effect=successful_probe):
            application.start_readiness_worker()
            first = application._readiness_thread
            self.assertIsNotNone(first)
            assert first is not None
            first.join(timeout=2)
            self.assertIsNone(application._readiness_thread)

            with application._readiness_lock:
                application.ready = False
                application._readiness_retryable = True
            application.start_readiness_worker()
            second = application._readiness_thread
            self.assertIsNotNone(second)
            assert second is not None
            self.assertIsNot(second, first)
            second.join(timeout=2)

        self.assertEqual(calls, 2)
        self.assertIsNone(application._readiness_thread)

    def test_installation_mismatch_during_recheck_unwind_restarts_probe(self) -> None:
        application = service.WebhookApplication(self.config)
        with application._readiness_lock:
            application.ready = True
            application._installation_id = 99
            application._readiness_retryable = False
        first_probe_completed = threading.Event()
        release_first_probe = threading.Event()
        replacement_probe_completed = threading.Event()
        calls = 0

        def racing_probe(_app_jwt: str) -> int:
            nonlocal calls
            calls += 1
            with application._readiness_lock:
                application._authenticated_stale_installations.update(
                    application._pending_installation_mismatches
                )
                application._pending_installation_mismatches.clear()
            if calls == 1:
                first_probe_completed.set()
                release_first_probe.wait(timeout=2)
            else:
                replacement_probe_completed.set()
            return 99

        try:
            with mock.patch.object(
                application, "_probe_remote_identity", side_effect=racing_probe
            ):
                application._schedule_installation_recheck(100)
                self.assertTrue(first_probe_completed.wait(timeout=2))
                application._schedule_installation_recheck(101)
                self.assertTrue(application.ready)
                self.assertEqual(application._installation_id, 99)
                self.assertIsNotNone(application._installation_recheck_thread)
                release_first_probe.set()
                self.assertTrue(replacement_probe_completed.wait(timeout=2))
                self.assertTrue(application.wait_for_installation_recheck(timeout=2))

            self.assertEqual(calls, 2)
            self.assertTrue(application.ready)
            self.assertEqual(application._installation_id, 99)
            self.assertEqual(
                application._authenticated_stale_installations, {100, 101}
            )
            self.assertIsNone(application._installation_recheck_thread)
        finally:
            release_first_probe.set()
            application.close(timeout=2)

    def test_installation_mismatch_rate_circuit_hands_off_without_worker_spin(self) -> None:
        application = service.WebhookApplication(self.config)
        with application._readiness_lock:
            application.ready = True
            application._installation_id = 99
            application._readiness_retryable = False
        with application.api._rate_lock:
            application.api._installation_rates[99] = {
                "remaining": 4_999,
                "reset": 2_000,
                "primary_blocked_until": 0,
                "secondary_blocked_until": 1_100,
            }

        def blocked_probe(_app_jwt: str) -> int:
            application.api.assert_installation_rate_capacity(99)
            raise AssertionError("open secondary circuit should fail before proof")

        try:
            with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
                application, "_probe_remote_identity", side_effect=blocked_probe
            ) as probe, mock.patch.object(
                application, "start_readiness_worker"
            ) as readiness_handoff:
                application._schedule_installation_recheck(101)
                self.assertTrue(application.wait_for_installation_recheck(timeout=2))
                time.sleep(0.05)

            self.assertEqual(probe.call_count, 1)
            readiness_handoff.assert_called_once_with()
            self.assertIsNone(application._installation_recheck_thread)
            self.assertEqual(application._pending_installation_mismatches, {101})
            self.assertFalse(application.ready)
        finally:
            application.close(timeout=2)

    def test_secondary_retry_after_on_token_mint_blocks_next_event_without_transmit(self) -> None:
        self.state.rate_limit_remaining = 4_998
        self.state.token_mint_failures = 1
        self.state.token_mint_retry_after = "60"
        started = int(time.time())

        first = self.handle_workflow()
        requests_after_first = list(self.state.requests)
        second = self.handle_workflow()

        mint_path = "/app/installations/99/access_tokens"
        self.assertEqual((first[0], first[1]["status"]), (202, "blocked"))
        self.assertEqual((second[0], second[1]["status"]), (202, "blocked"))
        self.assertEqual(
            sum(urllib.parse.urlparse(path).path == mint_path for _, path, _ in requests_after_first),
            1,
        )
        self.assertEqual(self.state.requests, requests_after_first)
        self.assertGreaterEqual(
            self.application.api._installation_rates[99]["secondary_blocked_until"],
            started + 60,
        )
        self.assertEqual(self.app_checks(), [])

    def test_async_rate_failure_closes_admission_until_remote_reproof_and_redelivery(self) -> None:
        primary_reset = 1_003
        self.state.rate_limit_remaining = service.MIN_GITHUB_RATE_LIMIT_RESERVE + 1
        self.state.rate_limit_reset = primary_reset
        self.state.token_mint_failures = 1
        self.state.token_mint_retry_after = "1"
        body = self.workflow_payload()

        with mock.patch.object(service.time, "time", return_value=1_000):
            self.application.api._observe_rate_headers(
                {
                    "X-RateLimit-Resource": "core",
                    "X-RateLimit-Limit": "5000",
                    "X-RateLimit-Remaining": str(
                        service.MIN_GITHUB_RATE_LIMIT_RESERVE + 1
                    ),
                    "X-RateLimit-Reset": str(primary_reset),
                },
                99,
            )
            with mock.patch.object(self.application, "start_readiness_worker") as restart:
                first = self.application.enqueue_webhook(
                    self.headers(
                        body,
                        **{
                            "x-github-event": "workflow_run",
                            "x-github-delivery": "rate-first",
                        },
                    ),
                    body,
                )
                self.assertEqual(first, (202, {"status": "queued"}))
                self.assertTrue(self.application.wait_for_deferred(timeout=5))
                restart.assert_called()
                with self.application._queue_lock:
                    self.assertEqual(self.application._queue_pending, 1)
                    self.assertIn((777, RUN_ATTEMPT), self.application._pending_keys)
                    self.assertIn(
                        (777, RUN_ATTEMPT),
                        self.application._deferred_verifications,
                    )

        requests_after_failure = list(self.state.requests)
        self.assertFalse(self.application.ready)
        second = self.application.enqueue_webhook(
            self.headers(
                body,
                **{
                    "x-github-event": "workflow_run",
                    "x-github-delivery": "rate-second",
                },
            ),
            body,
        )
        self.assertEqual(
            second,
            (503, {"error": "assurance service is not ready; manually redeliver"}),
        )
        self.assertEqual(self.state.requests, requests_after_failure)
        self.assertEqual(self.app_checks(), [])

        with mock.patch.object(service.time, "time", return_value=1_002), mock.patch.object(
            self.application, "start_readiness_worker"
        ):
            self.assertFalse(self.application.refresh_readiness())
        self.assertEqual(self.state.requests, requests_after_failure)
        self.assertFalse(self.application.ready)

        self.state.rate_limit_remaining = 4_999
        self.state.rate_limit_reset = 2_000
        with mock.patch.object(service.time, "time", return_value=1_004):
            self.assertTrue(self.application.refresh_readiness())
            reproof_requests = self.state.requests[len(requests_after_failure) :]
            self.assertEqual(
                [
                    (method, urllib.parse.urlparse(path).path)
                    for method, path, _ in reproof_requests
                ],
                [
                    ("GET", "/app"),
                    ("GET", "/repos/backbay-labs/ambush/installation"),
                    ("POST", "/app/installations/99/access_tokens"),
                    ("GET", "/repos/backbay-labs/ambush"),
                ],
            )
            redelivery = self.application.enqueue_webhook(
                self.headers(
                    body,
                    **{
                        "x-github-event": "workflow_run",
                        "x-github-delivery": "rate-explicit-redelivery",
                    },
                ),
                body,
            )
            self.assertEqual(redelivery, (202, {"status": "queued"}))
            self.assertTrue(self.application.wait_for_idle(timeout=5))

        self.assertTrue(self.application.ready)
        self.assertEqual(len(self.app_checks()), 1)

    def test_recovery_before_deferred_insertion_immediately_requeues_item(self) -> None:
        body = self.workflow_payload()
        resumed_empty = threading.Event()
        calls = 0
        original_resume = self.application._resume_deferred_verifications_locked

        def observed_resume() -> None:
            was_empty = not self.application._deferred_verifications
            original_resume()
            if (
                was_empty
                and threading.current_thread().name
                == "ambush-assurance-readiness"
            ):
                resumed_empty.set()

        def controlled_verification(
            _root: dict[str, object], *, retain_on_capacity: bool = False
        ) -> tuple[int, dict[str, object]]:
            nonlocal calls
            calls += 1
            self.assertTrue(retain_on_capacity)
            if calls == 1:
                self.application._rate_capacity_blocked()
                self.assertTrue(resumed_empty.wait(timeout=5))
                return 202, {"status": "deferred", "reason": "capacity"}
            return 202, {"status": "blocked", "reason": "fixture"}

        with mock.patch.object(
            self.application,
            "_resume_deferred_verifications_locked",
            side_effect=observed_resume,
        ), mock.patch.object(
            self.application,
            "_handle_workflow_run",
            side_effect=controlled_verification,
        ):
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(body, **{"x-github-event": "workflow_run"}),
                    body,
                ),
                (202, {"status": "queued"}),
            )
            completed_without_manual_resume = self.application.wait_for_idle(
                timeout=0.5
            )
            if not completed_without_manual_resume:
                with self.application._queue_lock:
                    original_resume()
                self.assertTrue(self.application.wait_for_idle(timeout=5))

        self.assertTrue(resumed_empty.is_set())
        self.assertTrue(completed_without_manual_resume)
        self.assertEqual(calls, 2)
        with self.application._queue_lock:
            self.assertEqual(self.application._queue_pending, 0)
            self.assertNotIn((777, RUN_ATTEMPT), self.application._pending_keys)
            self.assertEqual(self.application._deferred_verifications, {})

    def test_two_already_accepted_items_both_defer_when_first_opens_circuit(self) -> None:
        first_body = self.queued_workflow_body(880, 222)
        second_body = self.queued_workflow_body(881, 333)
        release_first = threading.Event()
        circuit_open = threading.Event()
        attempts = {880: 0, 881: 0}
        original_handle = self.application._handle_workflow_run

        def controlled_verification(
            root: dict[str, object], *, retain_on_capacity: bool = False
        ) -> tuple[int, dict[str, object]]:
            workflow_run = root["workflow_run"]
            assert isinstance(workflow_run, dict)
            run_id = int(workflow_run["id"])
            attempts[run_id] += 1
            if attempts[run_id] > 1:
                return 202, {"status": "blocked", "reason": "fixture"}
            if run_id == 880:
                self.assertTrue(release_first.wait(timeout=5))
                self.application._rate_capacity_blocked()
                circuit_open.set()
                return 202, {"status": "deferred", "reason": "capacity"}
            self.assertTrue(circuit_open.wait(timeout=5))
            return original_handle(root, retain_on_capacity=retain_on_capacity)

        with mock.patch.object(
            self.application, "start_readiness_worker"
        ), mock.patch.object(
            self.application,
            "_handle_workflow_run",
            side_effect=controlled_verification,
        ):
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(first_body, **{"x-github-event": "workflow_run"}),
                    first_body,
                ),
                (202, {"status": "queued"}),
            )
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(second_body, **{"x-github-event": "workflow_run"}),
                    second_body,
                ),
                (202, {"status": "queued"}),
            )
            release_first.set()
            deadline = time.monotonic() + 5
            with self.application._work_queue.all_tasks_done:
                while self.application._work_queue.unfinished_tasks:
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0)
                    self.application._work_queue.all_tasks_done.wait(remaining)
            with self.application._queue_lock:
                retained_before_recovery = set(
                    self.application._deferred_verifications
                )
                pending_before_recovery = self.application._queue_pending
            requests_before_recovery = list(self.state.requests)

            self.assertTrue(self.application.refresh_readiness())
            self.assertTrue(self.application.wait_for_idle(timeout=5))

        self.assertEqual(requests_before_recovery, [])
        self.assertEqual(
            retained_before_recovery,
            {(880, RUN_ATTEMPT), (881, RUN_ATTEMPT)},
        )
        self.assertEqual(pending_before_recovery, 2)
        self.assertEqual(attempts, {880: 2, 881: 2})
        with self.application._queue_lock:
            self.assertEqual(self.application._queue_pending, 0)
            self.assertEqual(self.application._pending_keys, set())
            self.assertEqual(self.application._deferred_verifications, {})

    def test_permanent_identity_failure_is_not_misclassified_as_capacity(self) -> None:
        root = json.loads(self.workflow_payload())
        with self.application._readiness_lock:
            self.application.ready = False
            self.application._readiness_retryable = False
            self.application._capacity_block_epoch = 2
            self.application._capacity_proved_epoch = 1

        status, response = self.application._handle_workflow_run(
            root, retain_on_capacity=True
        )

        self.assertEqual((status, response["status"]), (202, "blocked"))
        self.assertEqual(response["reason"], "verification")
        self.assertEqual(self.state.requests, [])

    def _secondary_error_retained_after_diagnostic_failure(
        self,
        error: urllib.error.HTTPError,
        *,
        budget: service.GitHubWorkBudget | None = None,
    ) -> bool:
        body = self.workflow_payload()
        patches = [
            mock.patch.object(self.application, "start_readiness_worker"),
            mock.patch.object(self.application.api._opener, "open", side_effect=error),
        ]
        if budget is not None:
            patches.append(
                mock.patch.object(
                    service.GitHubWorkBudget, "start", return_value=budget
                )
            )
        with contextlib.ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            self.assertEqual(
                self.application.enqueue_webhook(
                    self.headers(body, **{"x-github-event": "workflow_run"}),
                    body,
                ),
                (202, {"status": "queued"}),
            )
            deadline = time.monotonic() + 5
            retained = False
            while time.monotonic() < deadline:
                with self.application._queue_lock:
                    retained = (777, RUN_ATTEMPT) in (
                        self.application._deferred_verifications
                    )
                    removed = (777, RUN_ATTEMPT) not in self.application._pending_keys
                if retained or removed:
                    break
                time.sleep(0.005)

        self.assertEqual(self.state.requests, [])
        if retained:
            with self.application.api._rate_lock:
                state = self.application.api._installation_rates[99]
                state["remaining"] = None
                state["reset"] = 0
                state["primary_blocked_until"] = 0
                state["secondary_blocked_until"] = 0
            with self.application._readiness_lock:
                self.application._capacity_proved_epoch = (
                    self.application._capacity_block_epoch
                )
                self.application.ready = True
                self.application._readiness_retryable = False
            with mock.patch.object(
                self.application,
                "_handle_workflow_run",
                return_value=(202, {"status": "blocked", "reason": "fixture"}),
            ):
                with self.application._queue_lock:
                    self.application._resume_deferred_verifications_locked()
                self.assertTrue(self.application.wait_for_idle(timeout=5))
        return retained

    def test_secondary_observation_retains_item_when_error_body_read_fails(self) -> None:
        class FailingBody:
            def read(self, _limit: int) -> bytes:
                raise OSError("fixture response body read failed")

            def close(self) -> None:
                pass

        reset = int(time.time()) + 3_600
        error = urllib.error.HTTPError(
            "http://127.0.0.1/token",
            403,
            "secondary limit",
            {
                "Retry-After": "60",
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4998",
                "X-RateLimit-Reset": str(reset),
            },
            FailingBody(),
        )

        self.assertTrue(
            self._secondary_error_retained_after_diagnostic_failure(error)
        )

    def test_secondary_observation_retains_item_when_response_budget_fails(self) -> None:
        reset = int(time.time()) + 3_600
        error = urllib.error.HTTPError(
            "http://127.0.0.1/token",
            429,
            "secondary limit",
            {
                "Retry-After": "60",
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4998",
                "X-RateLimit-Reset": str(reset),
            },
            io.BytesIO(b"{}"),
        )
        budget = service.GitHubWorkBudget.start()
        budget.max_response_bytes = 0

        self.assertTrue(
            self._secondary_error_retained_after_diagnostic_failure(
                error, budget=budget
            )
        )

    def test_valid_github_rate_headers_allow_exact_success(self) -> None:
        self.state.rate_limit_remaining = 4_999
        self.state.rate_limit_reset = int(time.time()) + 3_600

        status, response = self.handle_workflow()

        self.assertEqual((status, response["conclusion"]), (200, "success"))
        self.assertEqual(len(self.app_checks()), 1)
        self.assertEqual(len(self.state.requests), 25)
        self.assertGreaterEqual(service.MAX_GITHUB_API_CALLS, len(self.state.requests) * 3)
        self.assertLess(service.MAX_GITHUB_API_CALLS, len(self.state.requests) * 4)

    def test_rate_limit_circuit_blocks_later_events_even_if_fixture_recovers(self) -> None:
        self.state.rate_limit_remaining = service.MIN_GITHUB_RATE_LIMIT_RESERVE - 1
        first = self.handle_workflow()
        requests_after_first = len(self.state.requests)
        self.state.rate_limit_remaining = 4_999
        self.state.rate_limit_reset = int(time.time()) + 3_600

        second = self.handle_workflow()

        self.assertEqual((first[0], first[1]["status"]), (202, "blocked"))
        self.assertEqual((second[0], second[1]["status"]), (202, "blocked"))
        self.assertEqual(len(self.state.requests), requests_after_first)
        self.assertEqual(self.app_checks(), [])

    def test_installation_token_scope_is_released_after_every_event(self) -> None:
        for _ in range(3):
            self.handle_workflow()
            self.assertEqual(self.application.api._installation_tokens, {})


class BoundedServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = service.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), service._Handler, max_workers=4
        )
        self.server.application = object()  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.server.server_address
        return str(host), int(port)

    def test_24_partial_sockets_have_bounded_admission_and_absolute_header_deadline(self) -> None:
        sockets: list[socket.socket] = []
        with mock.patch.object(service, "HEADER_TIMEOUT_SECONDS", 0.25):
            for _ in range(24):
                connection = socket.create_connection(self.address, timeout=1)
                connection.sendall(b"GET /healthz HTTP/1.1\r\nHost: fixture")
                sockets.append(connection)

            deadline = time.monotonic() + 2
            while self.server.active_workers and time.monotonic() < deadline:
                time.sleep(0.02)

        try:
            self.assertLessEqual(self.server.peak_active_workers, 4)
            self.assertEqual(self.server.active_workers, 0)
            with urllib.request.urlopen(
                f"http://{self.address[0]}:{self.address[1]}/healthz", timeout=2
            ) as response:
                self.assertEqual(response.status, 200)
        finally:
            for connection in sockets:
                connection.close()

    def test_partial_body_has_absolute_read_deadline_and_releases_worker(self) -> None:
        with mock.patch.object(service, "BODY_TIMEOUT_SECONDS", 0.2):
            connection = socket.create_connection(self.address, timeout=1)
            try:
                connection.sendall(
                    b"POST /webhook HTTP/1.1\r\nHost: fixture\r\n"
                    b"Content-Length: 10\r\n\r\nx"
                )
                deadline = time.monotonic() + 2
                while self.server.active_workers and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(self.server.active_workers, 0)
            finally:
                connection.close()

    def test_disconnect_during_response_is_expected_and_does_not_escape_worker(self) -> None:
        for _ in range(12):
            connection = socket.create_connection(self.address, timeout=1)
            connection.sendall(b"GET /healthz HTTP/1.1\r\nHost: fixture\r\n\r\n")
            connection.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
            connection.close()

        deadline = time.monotonic() + 2
        while self.server.active_workers and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.server.worker_errors, 0)

    def test_replenished_slow_headers_cannot_starve_repeated_signed_webhooks(self) -> None:
        class QueuedApplication:
            ready = True

            def enqueue_webhook(self, headers: dict[str, str], body: bytes):
                expected = "sha256=" + hmac.new(
                    WEBHOOK_SECRET, body, hashlib.sha256
                ).hexdigest()
                if headers.get("x-hub-signature-256") != expected:
                    return 401, {"error": "invalid signature"}
                if headers.get("x-github-event") != "workflow_run":
                    return 202, {"status": "ignored"}
                return 202, {"status": "queued"}

        server = service.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), service._Handler
        )
        server.application = QueuedApplication()  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        address = (str(server.server_address[0]), int(server.server_address[1]))
        sockets: list[socket.socket] = []
        sockets_lock = threading.Lock()
        stop = threading.Event()

        def replenish() -> None:
            while not stop.is_set():
                try:
                    connection = socket.create_connection(address, timeout=0.5)
                    connection.sendall(
                        b"POST /webhook HTTP/1.1\r\nHost: slow-fixture"
                    )
                    with sockets_lock:
                        sockets.append(connection)
                        while len(sockets) > service.MAX_CONCURRENT_CONNECTIONS * 4:
                            sockets.pop(0).close()
                except OSError:
                    pass
                time.sleep(0.005)

        attacker = threading.Thread(target=replenish, daemon=True)
        attacker.start()
        try:
            deadline = time.monotonic() + 2
            while (
                server.active_workers < service.MAX_CONCURRENT_CONNECTIONS
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            self.assertEqual(server.active_workers, service.MAX_CONCURRENT_CONNECTIONS)
            body = b"{}"
            signature = "sha256=" + hmac.new(
                WEBHOOK_SECRET, body, hashlib.sha256
            ).hexdigest()
            for sequence in range(3):
                request = urllib.request.Request(
                    f"http://{address[0]}:{address[1]}/webhook",
                    data=body,
                    method="POST",
                    headers={
                        "X-Hub-Signature-256": signature,
                        "X-GitHub-Event": "workflow_run",
                        "X-GitHub-Delivery": f"valid-{sequence}",
                    },
                )
                started = time.monotonic()
                with urllib.request.urlopen(request, timeout=2) as response:
                    self.assertEqual(response.status, 202)
                    self.assertEqual(json.load(response), {"status": "queued"})
                self.assertLess(time.monotonic() - started, 1.0)
            self.assertLessEqual(
                server.peak_active_workers, service.MAX_CONCURRENT_CONNECTIONS
            )
        finally:
            stop.set()
            attacker.join(timeout=2)
            with sockets_lock:
                for connection in sockets:
                    connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        deadline = time.monotonic() + 2
        while server.active_workers and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(server.active_workers, 0)


class WorkBudgetTests(unittest.TestCase):
    def test_production_envelope_has_three_snapshot_headroom_and_split_concurrency(self) -> None:
        live_tree_entries = 3_938
        live_tree_response_bytes = 1_088_054

        self.assertEqual(service.MAX_CONCURRENT_CONNECTIONS, 16)
        self.assertEqual(service.MAX_CONCURRENT_VERIFICATIONS, 2)
        self.assertEqual(service.MAX_QUEUED_VERIFICATIONS, 16)
        self.assertEqual(service.MAX_PENDING_PER_HEAD_REPOSITORY, 2)
        self.assertEqual(service.MAX_GITHUB_API_CALLS, 96)
        self.assertEqual(service.MIN_GITHUB_RATE_LIMIT_RESERVE, 1_000)
        self.assertEqual(service.HEADER_TIMEOUT_SECONDS, 1.0)
        self.assertEqual(service.BODY_TIMEOUT_SECONDS, 2.0)
        self.assertEqual(service.WRITE_TIMEOUT_SECONDS, 2.0)
        self.assertEqual(service.MAX_API_BYTES, 8 * 1024 * 1024)
        self.assertEqual(service.MAX_GITHUB_RESPONSE_BYTES, 24 * 1024 * 1024)
        self.assertEqual(service.MAX_GITHUB_DECODED_BLOB_BYTES, 8 * 1024 * 1024)
        self.assertEqual(service.MAX_GITHUB_TREE_ENTRIES, 25_000)
        self.assertGreater(service.MAX_GITHUB_TREE_ENTRIES, live_tree_entries * 3 * 2)
        self.assertGreater(service.MAX_API_BYTES, live_tree_response_bytes * 7)
        self.assertGreater(
            service.MAX_GITHUB_RESPONSE_BYTES,
            live_tree_response_bytes * 3 * 7,
        )

    def test_each_work_counter_accepts_exact_boundary_and_rejects_one_more(self) -> None:
        def budget() -> service.GitHubWorkBudget:
            return service.GitHubWorkBudget(
                deadline=time.monotonic() + 10,
                max_api_calls=2,
                max_response_bytes=8,
                max_tree_entries=3,
                max_blobs=2,
                max_decoded_blob_bytes=5,
            )

        api_calls = budget()
        api_calls.consume_api_call()
        api_calls.consume_api_call()
        with self.assertRaisesRegex(service.ServiceError, "API-call"):
            api_calls.consume_api_call()

        responses = budget()
        responses.consume_response_bytes(8)
        with self.assertRaisesRegex(service.ServiceError, "response-byte"):
            responses.consume_response_bytes(1)

        trees = budget()
        trees.consume_tree_entries(3)
        with self.assertRaisesRegex(service.ServiceError, "tree-entry"):
            trees.consume_tree_entries(1)

        blobs = budget()
        blobs.consume_blob(2)
        blobs.consume_blob(3)
        with self.assertRaisesRegex(service.ServiceError, "blob-count"):
            blobs.consume_blob(0)

        decoded = budget()
        decoded.consume_blob(5)
        with self.assertRaisesRegex(service.ServiceError, "decoded-blob-byte"):
            decoded.consume_blob(1)


class HealthHandlerTests(unittest.TestCase):
    @staticmethod
    def api_config() -> service.Config:
        return service.Config(
            app_id=APP_ID,
            webhook_secret=WEBHOOK_SECRET,
            private_key_pem=TEST_RSA_PRIVATE_KEY,
            api_url="https://api.github.invalid",
            policy_path=Path("policy.toml"),
            transitions_path=Path("transitions.toml"),
            port=8080,
        )

    def test_production_environment_cannot_exfiltrate_app_jwt_by_overriding_origin(self) -> None:
        malicious_origin = "https://attacker.example"
        environment = {
            "GITHUB_APP_ID": str(APP_ID),
            "GITHUB_WEBHOOK_SECRET": "secret",
            "GITHUB_APP_PRIVATE_KEY": "not-used-by-api-client",
            "GITHUB_API_URL": malicious_origin,
            "ASSURANCE_ALLOW_INSECURE_LOOPBACK_TESTS": "1",
            "PORT": "8080",
        }
        captured_requests: list[urllib.request.Request] = []

        class Response:
            status = 200
            headers = {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4999",
                "X-RateLimit-Reset": str(int(time.time()) + 3600),
            }

            def __init__(self, request: urllib.request.Request) -> None:
                self.request = request

            def __enter__(self):
                return self

            def __exit__(self, *arguments: object) -> None:
                pass

            def read(self, limit: int) -> bytes:
                return b'{"id":4242}'

            def geturl(self) -> str:
                return self.request.full_url

        class CapturingOpener:
            def open(self, request: urllib.request.Request, *, timeout: float):
                captured_requests.append(request)
                return Response(request)

        with mock.patch.dict(service.os.environ, environment, clear=True):
            config = service.Config.from_env()
        with mock.patch.object(
            service.urllib.request,
            "build_opener",
            return_value=CapturingOpener(),
        ):
            api = service.GitHubApi(config)
            api.request_json(
                "GET",
                "/app",
                token="captured-app-jwt",
                budget=service.GitHubWorkBudget.start(),
            )

        self.assertEqual(config.api_url, service.GITHUB_API_ORIGIN)
        self.assertFalse(config.allow_insecure_loopback)
        self.assertEqual(len(captured_requests), 1)
        self.assertEqual(
            captured_requests[0].full_url,
            "https://api.github.com/app",
        )
        self.assertNotIn(malicious_origin, captured_requests[0].full_url)
        self.assertEqual(
            captured_requests[0].get_header("Authorization"),
            "Bearer captured-app-jwt",
        )

    def test_installation_rate_state_rotates_windows_and_ignores_stale_response(self) -> None:
        api = service.GitHubApi(self.api_config())

        def headers(remaining: int, reset: int) -> dict[str, str]:
            return {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(reset),
            }

        with mock.patch.object(service.time, "time", return_value=1_000):
            api._observe_rate_headers(headers(4_000, 1_100), 99)
            api.assert_installation_rate_capacity(99)
            self.assertEqual(api._installation_rates[99]["remaining"], 3_999)

        with mock.patch.object(service.time, "time", return_value=1_101):
            api.assert_installation_rate_capacity(99)
            self.assertIsNone(api._installation_rates[99]["remaining"])
            api._observe_rate_headers(headers(4_999, 1_200), 99)
            api._observe_rate_headers(headers(999, 1_100), 99)

        self.assertEqual(
            api._installation_rates[99],
            {
                "remaining": 4_999,
                "reset": 1_200,
                "primary_blocked_until": 0,
                "secondary_blocked_until": 0,
            },
        )

    def test_expired_secondary_throttle_cannot_erase_active_primary_reserve(self) -> None:
        api = service.GitHubApi(self.api_config())
        primary_headers = {
            "X-RateLimit-Resource": "core",
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": str(service.MIN_GITHUB_RATE_LIMIT_RESERVE),
            "X-RateLimit-Reset": "2000",
        }

        with mock.patch.object(service.time, "time", return_value=1_000):
            api._observe_rate_headers(primary_headers, 99)
            api._observe_secondary_rate_limit(429, {"Retry-After": "1"}, 99)

        with mock.patch.object(service.time, "time", return_value=1_002):
            with self.assertRaisesRegex(service.ServiceError, "reserve"):
                api.assert_installation_rate_capacity(99)

        self.assertEqual(api._installation_rates[99]["remaining"], 1_000)
        self.assertEqual(api._installation_rates[99]["reset"], 2_000)

    def test_primary_and_secondary_deadlines_compose_in_both_observation_orders(self) -> None:
        cases = (
            (1_050, 1_100, "primary-shorter"),
            (1_100, 1_050, "secondary-shorter"),
            (1_100, 1_100, "equal"),
        )

        def primary_headers(reset: int) -> dict[str, str]:
            return {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": str(service.MIN_GITHUB_RATE_LIMIT_RESERVE),
                "X-RateLimit-Reset": str(reset),
            }

        for primary_reset, secondary_reset, label in cases:
            for order in (("primary", "secondary"), ("secondary", "primary")):
                with self.subTest(label=label, order=order):
                    api = service.GitHubApi(self.api_config())
                    with mock.patch.object(service.time, "time", return_value=1_000):
                        for observation in order:
                            if observation == "primary":
                                api._observe_rate_headers(primary_headers(primary_reset), 99)
                            else:
                                api._observe_secondary_rate_limit(
                                    429,
                                    {"Retry-After": str(secondary_reset - 1_000)},
                                    99,
                                )

                    first_expiry = min(primary_reset, secondary_reset)
                    final_expiry = max(primary_reset, secondary_reset)
                    if first_expiry < final_expiry:
                        with mock.patch.object(
                            service.time, "time", return_value=first_expiry + 1
                        ):
                            with self.assertRaises(service.ServiceError):
                                api.assert_installation_rate_capacity(99)
                        state = api._installation_rates[99]
                        if primary_reset == first_expiry:
                            self.assertIsNone(state["remaining"])
                            self.assertEqual(state["reset"], 0)
                            self.assertEqual(
                                state["secondary_blocked_until"], secondary_reset
                            )
                        else:
                            self.assertEqual(
                                state["remaining"], service.MIN_GITHUB_RATE_LIMIT_RESERVE
                            )
                            self.assertEqual(state["reset"], primary_reset)
                            self.assertEqual(state["secondary_blocked_until"], 0)

                    with mock.patch.object(
                        service.time, "time", return_value=final_expiry + 1
                    ):
                        api.assert_installation_rate_capacity(99)
                    self.assertEqual(
                        api._installation_rates[99],
                        {
                            "remaining": None,
                            "reset": 0,
                            "primary_blocked_until": 0,
                            "secondary_blocked_until": 0,
                        },
                    )

    def test_secondary_limit_without_retry_after_uses_documented_minimum_backoff(self) -> None:
        api = service.GitHubApi(self.api_config())
        token = "installation-token"
        api._installation_tokens[api._token_fingerprint(token)] = (99, 1)
        headers = {
            "X-RateLimit-Resource": "core",
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": "4998",
            "X-RateLimit-Reset": "1200",
        }
        error = urllib.error.HTTPError(
            "https://api.github.invalid/meta",
            403,
            "secondary rate limit",
            headers,
            io.BytesIO(b'{"message":"secondary rate limit"}'),
        )

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", side_effect=error
        ) as open_request:
            with self.assertRaises(service.RateCapacityError):
                api.request_json("GET", "/meta", token=token)
            with self.assertRaisesRegex(service.RateCapacityError, "circuit"):
                api.request_json("GET", "/meta", token=token)

        self.assertEqual(open_request.call_count, 1)
        self.assertEqual(
            api._installation_rates[99]["secondary_blocked_until"], 1_060
        )

    def test_unscoped_secondary_limit_opens_process_global_backoff(self) -> None:
        api = service.GitHubApi(self.api_config())
        headers = {
            "Retry-After": "45",
            "X-RateLimit-Resource": "core",
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": "4998",
            "X-RateLimit-Reset": "1200",
        }
        error = urllib.error.HTTPError(
            "https://api.github.invalid/app",
            429,
            "secondary rate limit",
            headers,
            io.BytesIO(b'{"message":"secondary rate limit"}'),
        )

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", side_effect=error
        ) as open_request:
            with self.assertRaises(service.RateCapacityError):
                api.request_json("GET", "/app", token="app.jwt")
            with self.assertRaisesRegex(service.RateCapacityError, "global.*circuit"):
                api.request_json("GET", "/app", token="new.app.jwt")

        self.assertEqual(open_request.call_count, 1)
        self.assertEqual(api._global_blocked_until, 1_045)

    def test_primary_zero_secondary_response_uses_authoritative_reset_deadline(self) -> None:
        api = service.GitHubApi(self.api_config())
        token = "installation-token"
        api._installation_tokens[api._token_fingerprint(token)] = (99, 1)
        headers = {
            "X-RateLimit-Resource": "core",
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "1100",
        }
        error = urllib.error.HTTPError(
            "https://api.github.invalid/meta",
            403,
            "primary rate limit",
            headers,
            io.BytesIO(b'{"message":"primary rate limit"}'),
        )

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", side_effect=error
        ) as open_request:
            with self.assertRaises(service.ServiceError):
                api.request_json("GET", "/meta", token=token)
            with self.assertRaisesRegex(service.ServiceError, "circuit"):
                api.request_json("GET", "/meta", token=token)

        self.assertEqual(open_request.call_count, 1)
        self.assertEqual(api._installation_rates[99]["remaining"], 0)
        self.assertEqual(api._installation_rates[99]["reset"], 1_100)
        self.assertEqual(
            api._installation_rates[99]["secondary_blocked_until"], 1_100
        )

    def test_token_mint_primary_headers_do_not_poison_installation_bucket(self) -> None:
        api = service.GitHubApi(self.api_config())

        class MintResponse:
            status = 201
            headers = {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "1",
                "X-RateLimit-Reset": "1200",
            }

            def __enter__(self):
                return self

            def __exit__(self, *arguments: object) -> None:
                pass

            def read(self, limit: int) -> bytes:
                return b'{"token":"installation-token"}'

            def geturl(self) -> str:
                return "https://api.github.invalid/app/installations/99/access_tokens"

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", return_value=MintResponse()
        ):
            token = api.installation_token(99, service.GitHubWorkBudget.start())

        self.assertEqual(token, "installation-token")
        self.assertNotIn(99, api._installation_rates)
        api.release_installation_token(token)

    def test_transport_serializes_secondary_throttle_observation_before_next_preflight(self) -> None:
        api = service.GitHubApi(self.api_config())
        token = "installation-token"
        api._installation_tokens[api._token_fingerprint(token)] = (99, 1)
        entered = threading.Event()
        release = threading.Event()
        call_lock = threading.Lock()
        calls = 0
        failures: list[type[BaseException]] = []

        def throttled(*arguments: object, **keywords: object):
            nonlocal calls
            with call_lock:
                calls += 1
            entered.set()
            release.wait(timeout=2)
            raise urllib.error.HTTPError(
                "https://api.github.invalid/meta",
                403,
                "secondary rate limit",
                {
                    "Retry-After": "60",
                    "X-RateLimit-Resource": "core",
                    "X-RateLimit-Limit": "5000",
                    "X-RateLimit-Remaining": "4998",
                    "X-RateLimit-Reset": "1200",
                },
                io.BytesIO(b'{"message":"secondary rate limit"}'),
            )

        def request() -> None:
            try:
                api.request_json("GET", "/meta", token=token)
            except BaseException as error:
                failures.append(type(error))

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", side_effect=throttled
        ):
            first = threading.Thread(target=request)
            second = threading.Thread(target=request)
            first.start()
            self.assertTrue(entered.wait(timeout=2))
            second.start()
            deadline = time.monotonic() + 0.2
            while calls < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            release.set()
            first.join(timeout=2)
            second.join(timeout=2)

        self.assertEqual(calls, 1)
        self.assertCountEqual(
            failures, [service.RateCapacityError, service.RateCapacityError]
        )

    def test_transport_serializes_primary_reserve_observation_before_next_preflight(self) -> None:
        api = service.GitHubApi(self.api_config())
        token = "installation-token"
        api._installation_tokens[api._token_fingerprint(token)] = (99, 1)
        api._installation_rates[99] = {
            "remaining": service.MIN_GITHUB_RATE_LIMIT_RESERVE + 2,
            "reset": 1_200,
            "primary_blocked_until": 0,
            "secondary_blocked_until": 0,
        }
        entered = threading.Event()
        release = threading.Event()
        call_lock = threading.Lock()
        calls = 0
        outcomes: list[type[BaseException] | str] = []

        class ReserveResponse:
            status = 200
            headers = {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": str(service.MIN_GITHUB_RATE_LIMIT_RESERVE),
                "X-RateLimit-Reset": "1200",
            }

            def __enter__(self):
                return self

            def __exit__(self, *arguments: object) -> None:
                pass

            def read(self, limit: int) -> bytes:
                return b'{"ok":true}'

            def geturl(self) -> str:
                return "https://api.github.invalid/meta"

        def opened(*arguments: object, **keywords: object):
            nonlocal calls
            with call_lock:
                calls += 1
            entered.set()
            release.wait(timeout=2)
            return ReserveResponse()

        def request() -> None:
            try:
                api.request_json("GET", "/meta", token=token)
                outcomes.append("success")
            except BaseException as error:
                outcomes.append(type(error))

        with mock.patch.object(service.time, "time", return_value=1_000), mock.patch.object(
            api._opener, "open", side_effect=opened
        ):
            first = threading.Thread(target=request)
            second = threading.Thread(target=request)
            first.start()
            self.assertTrue(entered.wait(timeout=2))
            second.start()
            deadline = time.monotonic() + 0.2
            while calls < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            release.set()
            first.join(timeout=2)
            second.join(timeout=2)

        self.assertEqual(calls, 1)
        self.assertCountEqual(outcomes, ["success", service.RateCapacityError])

    def test_stdlib_rs256_jwt_has_valid_pkcs1_signature_and_bound_claims(self) -> None:
        token = service.create_app_jwt(APP_ID, TEST_RSA_PRIVATE_KEY, now=1_800_000_000)
        encoded_header, encoded_claims, encoded_signature = token.split(".")

        def decode(value: str) -> bytes:
            return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

        self.assertEqual(json.loads(decode(encoded_header)), {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(
            json.loads(decode(encoded_claims)),
            {"exp": 1_800_000_540, "iat": 1_799_999_940, "iss": str(APP_ID)},
        )
        modulus, _ = service._decode_private_key(TEST_RSA_PRIVATE_KEY)
        modulus_bytes = (modulus.bit_length() + 7) // 8
        recovered = pow(
            int.from_bytes(decode(encoded_signature), "big"), 65537, modulus
        ).to_bytes(modulus_bytes, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
            f"{encoded_header}.{encoded_claims}".encode("ascii")
        ).digest()
        self.assertTrue(recovered.startswith(b"\x00\x01" + b"\xff" * 8))
        self.assertTrue(recovered.endswith(b"\x00" + digest_info))

    def test_healthz_is_available_without_github_or_secrets(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), service._Handler)
        server.application = object()  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}/healthz", timeout=5
            ) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response), {"status": "ok"})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        handler_source = (PACKAGE_ROOT / "service.py").read_text(encoding="utf-8")
        self.assertNotIn("pull_request_target", handler_source)
        self.assertNotIn("subprocess", handler_source)

    def test_readyz_requires_an_initialized_signing_application(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), service._Handler)
        server.application = type("ReadyApplication", (), {"ready": True})()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_address[1]}/readyz", timeout=5
            ) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response), {"status": "ready"})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_github_api_caps_response_bytes_and_uses_timeout(self) -> None:
        config = service.Config(
            app_id=APP_ID,
            webhook_secret=WEBHOOK_SECRET,
            private_key_pem=TEST_RSA_PRIVATE_KEY,
            api_url="https://api.github.invalid",
            policy_path=Path("policy.toml"),
            transitions_path=Path("transitions.toml"),
            port=8080,
        )

        class OversizedResponse:
            status = 200
            headers = {
                "X-RateLimit-Resource": "core",
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4999",
                "X-RateLimit-Reset": str(int(time.time()) + 3600),
            }

            def __enter__(self):
                return self

            def __exit__(self, *arguments: object) -> None:
                pass

            def read(self, limit: int) -> bytes:
                self.limit = limit
                return b"x" * limit

            def geturl(self) -> str:
                return "https://api.github.invalid/meta"

        response = OversizedResponse()
        api = service.GitHubApi(config)
        with mock.patch.object(service, "MAX_API_BYTES", 32), mock.patch.object(
            api._opener, "open", return_value=response
        ) as open_request:
            with self.assertRaisesRegex(service.ServiceError, "size limit"):
                api.request_json("GET", "/meta", token="not-logged")

        self.assertEqual(response.limit, 33)
        self.assertEqual(open_request.call_args.kwargs["timeout"], 20)

    def test_github_api_rejects_remote_http_and_requires_explicit_loopback_mode(self) -> None:
        def config(api_url: str, *, allow_loopback: bool = False) -> service.Config:
            return service.Config(
                app_id=APP_ID,
                webhook_secret=WEBHOOK_SECRET,
                private_key_pem=TEST_RSA_PRIVATE_KEY,
                api_url=api_url,
                policy_path=Path("policy.toml"),
                transitions_path=Path("transitions.toml"),
                port=8080,
                allow_insecure_loopback=allow_loopback,
            )

        with mock.patch.object(service.urllib.request, "urlopen") as urlopen:
            with self.assertRaisesRegex(service.ServiceError, "must use HTTPS"):
                service.GitHubApi(config("http://github.example.test"))
            with self.assertRaisesRegex(service.ServiceError, "must use HTTPS"):
                service.GitHubApi(config("http://127.0.0.1:8080"))
            with self.assertRaisesRegex(service.ServiceError, "must use HTTPS"):
                service.GitHubApi(config("http://localhost.evil:8080", allow_loopback=True))
            service.GitHubApi(config("http://127.0.0.1:8080", allow_loopback=True))

        urlopen.assert_not_called()

    def test_github_api_disables_environment_proxies(self) -> None:
        config = service.Config(
            app_id=APP_ID,
            webhook_secret=WEBHOOK_SECRET,
            private_key_pem=TEST_RSA_PRIVATE_KEY,
            api_url="https://api.github.invalid",
            policy_path=Path("policy.toml"),
            transitions_path=Path("transitions.toml"),
            port=8080,
        )
        real_builder = service.urllib.request.build_opener
        with mock.patch.object(
            service.urllib.request, "build_opener", wraps=real_builder
        ) as build_opener:
            service.GitHubApi(config)

        proxy_handlers = [
            handler
            for handler in build_opener.call_args.args
            if isinstance(handler, service.urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies, {})

    def test_github_api_rejects_redirect_without_forwarding_bearer(self) -> None:
        observed_authorization: list[str | None] = []

        class RedirectTarget(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                observed_authorization.append(self.headers.get("Authorization"))
                raw = b'{"redirected":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format_string: str, *arguments: object) -> None:
                pass

        target = ThreadingHTTPServer(("127.0.0.1", 0), RedirectTarget)
        target_thread = threading.Thread(target=target.serve_forever, daemon=True)
        target_thread.start()
        target_url = f"http://127.0.0.1:{target.server_address[1]}/stolen"

        class RedirectSource(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format_string: str, *arguments: object) -> None:
                pass

        source = ThreadingHTTPServer(("127.0.0.1", 0), RedirectSource)
        source_thread = threading.Thread(target=source.serve_forever, daemon=True)
        source_thread.start()
        try:
            config = service.Config(
                app_id=APP_ID,
                webhook_secret=WEBHOOK_SECRET,
                private_key_pem=TEST_RSA_PRIVATE_KEY,
                api_url=f"http://127.0.0.1:{source.server_address[1]}",
                policy_path=Path("policy.toml"),
                transitions_path=Path("transitions.toml"),
                port=8080,
                allow_insecure_loopback=True,
            )
            with self.assertRaisesRegex(service.ServiceError, "redirect"):
                service.GitHubApi(config).request_json(
                    "GET", "/meta", token="must-not-cross-origin"
                )
            self.assertEqual(observed_authorization, [])
        finally:
            source.shutdown()
            source.server_close()
            source_thread.join(timeout=5)
            target.shutdown()
            target.server_close()
            target_thread.join(timeout=5)


class CryptoDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.openssl = shutil.which("openssl", path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        if cls.openssl is None:
            raise unittest.SkipTest("system openssl is unavailable for differential crypto proof")
        generated = subprocess.run(
            [cls.openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        cls.pkcs8 = generated.stdout
        cls.pkcs1 = subprocess.run(
            [cls.openssl, "pkey", "-traditional"],
            input=cls.pkcs8,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout

    def assert_openssl_accepts_jwt(self, private_key: bytes) -> None:
        token = service.create_app_jwt(APP_ID, private_key, now=1_800_000_000)
        encoded_header, encoded_claims, encoded_signature = token.split(".")
        signature = base64.urlsafe_b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4)
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key_path = root / "key.pem"
            public_path = root / "public.pem"
            message_path = root / "message"
            signature_path = root / "signature"
            key_path.write_bytes(private_key)
            message_path.write_bytes(f"{encoded_header}.{encoded_claims}".encode("ascii"))
            signature_path.write_bytes(signature)
            subprocess.run(
                [self.openssl, "pkey", "-in", key_path, "-pubout", "-out", public_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            verified = subprocess.run(
                [
                    self.openssl,
                    "dgst",
                    "-sha256",
                    "-verify",
                    public_path,
                    "-signature",
                    signature_path,
                    message_path,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))
        self.assertEqual(verified.stdout.strip(), b"Verified OK")

    def test_generated_pkcs1_and_pkcs8_jwts_verify_with_openssl(self) -> None:
        self.assertTrue(self.pkcs1.startswith(b"-----BEGIN RSA PRIVATE KEY-----"))
        self.assertTrue(self.pkcs8.startswith(b"-----BEGIN PRIVATE KEY-----"))

        self.assert_openssl_accepts_jwt(self.pkcs1)
        self.assert_openssl_accepts_jwt(self.pkcs8)

    def test_malformed_der_wrong_algorithm_and_small_rsa_are_rejected(self) -> None:
        malformed = b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
        with self.assertRaises(service.ServiceError):
            service.create_app_jwt(APP_ID, malformed, now=1_800_000_000)

        ec_key = subprocess.run(
            [
                self.openssl,
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout
        with self.assertRaisesRegex(service.ServiceError, "not RSA"):
            service.create_app_jwt(APP_ID, ec_key, now=1_800_000_000)

        small_rsa = subprocess.run(
            [self.openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout
        with self.assertRaisesRegex(service.ServiceError, "at least 2048 bits"):
            service.create_app_jwt(APP_ID, small_rsa, now=1_800_000_000)


if __name__ == "__main__":
    unittest.main()
