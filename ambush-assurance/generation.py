#!/usr/bin/env python3
"""Derive the externally required check context from the reviewed release bytes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


CHECK_NAME_PREFIX = "ambush-external-assurance"
MAX_GENERATION_FILE_BYTES = 8 * 1024 * 1024
GENERATION_FILES = (
    "policy.toml",
    "transitions.toml",
    "check.py",
    "service.py",
    "generation.py",
    "canonical/ci.yml",
    "github-app-manifest.json",
    "rulesets/render_app_ruleset.py",
    "rulesets/render_branch_protection.py",
    "rulesets/verify_railway_effective_config.py",
    "Dockerfile",
    "railway.json",
    "Dockerfile.dockerignore",
)
DEPLOYMENT_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


class GenerationError(RuntimeError):
    """The installed external assurance generation is incomplete or unsafe."""


def _read_regular(path: Path) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise GenerationError(f"assurance generation input is unavailable: {path}") from error
    if not stat.S_ISREG(metadata.st_mode):
        raise GenerationError(f"assurance generation input is not a regular file: {path}")
    if metadata.st_size > MAX_GENERATION_FILE_BYTES:
        raise GenerationError(f"assurance generation input exceeds its size limit: {path}")
    try:
        contents = path.read_bytes()
    except OSError as error:
        raise GenerationError(f"assurance generation input cannot be read: {path}") from error
    if len(contents) != metadata.st_size:
        raise GenerationError(f"assurance generation input changed while it was read: {path}")
    return contents


def generation_digest(
    *,
    package_root: Path | None = None,
    policy_path: Path | None = None,
    transitions_path: Path | None = None,
) -> str:
    root = (package_root or Path(__file__).resolve().parent).resolve(strict=True)
    actual_policy_path = policy_path or root / "policy.toml"
    paths = {
        "policy.toml": actual_policy_path,
        "transitions.toml": transitions_path or root / "transitions.toml",
        "check.py": root / "check.py",
        "service.py": root / "service.py",
        "generation.py": root / "generation.py",
        "canonical/ci.yml": actual_policy_path.parent / "canonical/ci.yml",
        "github-app-manifest.json": root / "github-app-manifest.json",
        "rulesets/render_app_ruleset.py": root / "rulesets/render_app_ruleset.py",
        "rulesets/render_branch_protection.py": root
        / "rulesets/render_branch_protection.py",
        "rulesets/verify_railway_effective_config.py": root
        / "rulesets/verify_railway_effective_config.py",
        "Dockerfile": root.parent / "Dockerfile",
        "railway.json": root.parent / "railway.json",
        "Dockerfile.dockerignore": root.parent / "Dockerfile.dockerignore",
    }
    digest = hashlib.sha256(b"ambush-external-assurance-generation-v1\0")
    for label in GENERATION_FILES:
        encoded_label = label.encode("utf-8")
        contents = _read_regular(paths[label])
        digest.update(len(encoded_label).to_bytes(4, "big"))
        digest.update(encoded_label)
        digest.update(len(contents).to_bytes(8, "big"))
        digest.update(contents)
    return digest.hexdigest()


def generation_check_name(
    *,
    package_root: Path | None = None,
    policy_path: Path | None = None,
    transitions_path: Path | None = None,
) -> str:
    digest = generation_digest(
        package_root=package_root,
        policy_path=policy_path,
        transitions_path=transitions_path,
    )
    return generation_check_name_for_digest(digest)


def generation_check_name_for_digest(digest: str) -> str:
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise GenerationError("generation digest must be exactly 64 lowercase hex characters")
    return f"{CHECK_NAME_PREFIX} / g-{digest}"


def runtime_identity() -> dict[str, str]:
    deployment_id = os.environ.get("RAILWAY_DEPLOYMENT_ID", "")
    if DEPLOYMENT_ID.fullmatch(deployment_id) is None:
        raise GenerationError("RAILWAY_DEPLOYMENT_ID is not a full lowercase UUID")
    return {
        "deployment_id": deployment_id,
        "generation": generation_digest(),
    }


def main(arguments: list[str] | None = None) -> int:
    actual_arguments = sys.argv[1:] if arguments is None else arguments
    if not actual_arguments:
        print(generation_digest())
        return 0
    if actual_arguments == ["--runtime-identity"]:
        json.dump(runtime_identity(), sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    print("usage: generation.py [--runtime-identity]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
