#!/usr/bin/env python3
"""Verify consistent Railway deployment evidence within Railway's trust boundary.

Railway owns source build, deployment metadata, runtime, and secrets. This tool
cross-checks separately authenticated observations; it cannot independently
prove a source-to-image relationship against a dishonest Railway control plane.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys
from typing import Mapping


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
GENERATION_SPEC = importlib.util.spec_from_file_location(
    "ambush_assurance_generation",
    PACKAGE_ROOT / "generation.py",
)
if GENERATION_SPEC is None or GENERATION_SPEC.loader is None:
    raise RuntimeError("cannot load the exact assurance generation helper")
GENERATION_MODULE = importlib.util.module_from_spec(GENERATION_SPEC)
GENERATION_SPEC.loader.exec_module(GENERATION_MODULE)
generation_digest = GENERATION_MODULE.generation_digest


EXPECTED_REPOSITORY = "backbay-labs/.github"
EXPECTED_BRANCH = "main"
EXPECTED_REGION = "us-east4-eqdc4a"
EXPECTED_MEMORY_BYTES = 512 * 1024 * 1024
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
GENERATION_DIGEST = re.compile(r"^[0-9a-f]{64}$")
COMMIT_HASH = re.compile(r"^[0-9a-f]{40}$")
RAILWAY_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

EXPECTED_BUILD = {
    "builder": "DOCKERFILE",
    "dockerfilePath": "Dockerfile",
}
EXPECTED_SOURCE_DEPLOY = {
    "cronSchedule": None,
    "drainingSeconds": 0,
    "healthcheckPath": "/readyz",
    "healthcheckTimeout": 180,
    "limitOverride": {"containers": {"memoryBytes": EXPECTED_MEMORY_BYTES}},
    "multiRegionConfig": {EXPECTED_REGION: {"numReplicas": 1}},
    "overlapSeconds": 0,
    "preDeployCommand": None,
    "restartPolicyMaxRetries": 10,
    "restartPolicyType": "ON_FAILURE",
    "sleepApplication": False,
    "startCommand": "python3 -B /app/ambush-assurance/service.py",
}
EXPECTED_FILE_MANIFEST = {
    "build": EXPECTED_BUILD,
    "deploy": EXPECTED_SOURCE_DEPLOY,
}
EXPECTED_EFFECTIVE_BUILD = {
    "buildCommand": None,
    "buildEnvironment": "V3",
    "builder": "DOCKERFILE",
    "dockerfilePath": "Dockerfile",
    "nixpacksConfigPath": None,
    "nixpacksPlan": None,
    "watchPatterns": [],
}
EXPECTED_EFFECTIVE_DEPLOY = {
    **EXPECTED_SOURCE_DEPLOY,
    "ipv6EgressEnabled": False,
    "numReplicas": 1,
    "region": None,
    "registryCredentials": None,
    "requiredMountPath": None,
    "runtime": "V2",
    "useLegacyStacker": False,
}
EXPECTED_EFFECTIVE_MANIFEST = {
    "build": EXPECTED_EFFECTIVE_BUILD,
    "deploy": EXPECTED_EFFECTIVE_DEPLOY,
}
EXPECTED_PROPERTY_FILE_MAPPING = {
    **{f"build.{key}": f"$.build.{key}" for key in EXPECTED_BUILD},
    **{
        f"deploy.{key}": f"$.deploy.{key}"
        for key in EXPECTED_SOURCE_DEPLOY
    },
}


class EvidenceError(RuntimeError):
    """The captured Railway output cannot prove the reviewed deployment."""


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{label} must be a JSON object")
    return value


def _array(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise EvidenceError(f"{label} must be a JSON array")
    return value


def _field(document: Mapping[str, object], key: str, label: str) -> object:
    if key not in document:
        raise EvidenceError(f"{label}.{key} is absent")
    return document[key]


def _require_fields(
    document: Mapping[str, object], expected: Mapping[str, object], label: str
) -> None:
    for key, value in expected.items():
        actual = _field(document, key, label)
        if not _json_exact(actual, value):
            raise EvidenceError(f"{label}.{key} does not match the reviewed value")


def _json_exact(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        if not isinstance(actual, dict) or actual.keys() != expected.keys():
            return False
        return all(_json_exact(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) != len(expected):
            return False
        return all(
            _json_exact(actual_value, expected_value)
            for actual_value, expected_value in zip(actual, expected, strict=True)
        )
    return actual == expected


def _require_exact(document: object, expected: object, label: str) -> None:
    if not _json_exact(document, expected):
        raise EvidenceError(f"{label} is not the exact reviewed shape")


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise EvidenceError("Railway evidence contains a duplicate JSON object key")
        document[key] = value
    return document


def _reject_json_constant(_constant: str) -> object:
    raise EvidenceError("Railway evidence contains a non-standard JSON constant")


def _load_regular_json(path: Path) -> object:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise EvidenceError(f"Railway evidence is unavailable: {path}") from error
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"Railway evidence is not a bounded regular file: {path}")
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise EvidenceError(f"Railway evidence cannot be read: {path}") from error
    if len(raw) != metadata.st_size:
        raise EvidenceError(f"Railway evidence changed while it was read: {path}")
    try:
        return json.loads(
            raw,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"Railway evidence is not valid JSON: {path}") from error


def verify_effective_configuration(
    service_list: object,
    deployment_list: object,
    runtime_identity: object,
    *,
    service_id: str,
    required_generation: str,
    expected_commit: str,
    observed_image_digest: str,
) -> dict[str, object]:
    if RAILWAY_ID.fullmatch(service_id) is None:
        raise EvidenceError("expected Railway service ID is not a full lowercase UUID")
    if GENERATION_DIGEST.fullmatch(required_generation) is None:
        raise EvidenceError("required assurance generation is not a SHA-256 digest")
    if COMMIT_HASH.fullmatch(expected_commit) is None:
        raise EvidenceError("expected source commit is not a full lowercase Git commit hash")
    if IMAGE_DIGEST.fullmatch(observed_image_digest) is None:
        raise EvidenceError(
            "separately observed deployed image digest is not lowercase SHA-256"
        )
    local_generation = generation_digest()
    if required_generation != local_generation:
        raise EvidenceError("required assurance generation does not match reviewed source")

    services = _array(service_list, "railway service list output")
    if len(services) != 1:
        raise EvidenceError("Railway environment must contain exactly one service")
    service = _object(services[0], "Railway service")
    if _field(service, "id", "Railway service") != service_id:
        raise EvidenceError("Railway service ID does not match the explicit command scope")
    _require_exact(
        _field(service, "source", "Railway service"),
        {"repo": EXPECTED_REPOSITORY, "image": None},
        "Railway service source",
    )
    if _field(service, "status", "Railway service") != "SUCCESS":
        raise EvidenceError("Railway service is not successful")
    if _field(service, "deploymentStopped", "Railway service") is not False:
        raise EvidenceError("Railway service deployment is stopped")
    _require_exact(_field(service, "volumes", "Railway service"), [], "Railway volumes")
    if _field(service, "volumeMigrating", "Railway service") is not False:
        raise EvidenceError("Railway service volume migration is active")

    deployment_id = _field(service, "deploymentId", "Railway service")
    if not isinstance(deployment_id, str) or RAILWAY_ID.fullmatch(deployment_id) is None:
        raise EvidenceError("Railway service deployment ID is invalid")
    latest = _object(
        _field(service, "latestDeployment", "Railway service"),
        "Railway latest deployment",
    )
    _require_fields(
        latest,
        {
            "id": deployment_id,
            "status": "SUCCESS",
            "deploymentStopped": False,
        },
        "Railway latest deployment",
    )

    regions = _array(_field(service, "regions", "Railway service"), "Railway regions")
    if len(regions) != 1:
        raise EvidenceError("Railway service must have exactly one configured region")
    region = _object(regions[0], "Railway region")
    _require_fields(
        region,
        {"name": EXPECTED_REGION, "configured": 1},
        "Railway region",
    )
    replicas = _object(
        _field(service, "replicas", "Railway service"), "Railway replicas"
    )
    _require_fields(
        replicas,
        {"configured": 1, "running": 1, "total": 1, "crashed": 0, "exited": 0},
        "Railway replicas",
    )

    deployments = _array(deployment_list, "railway deployment list output")
    if len(deployments) != 1:
        raise EvidenceError("Railway deployment proof must contain exactly the latest deployment")
    deployment = _object(deployments[0], "Railway deployment")
    _require_fields(
        deployment,
        {"id": deployment_id, "status": "SUCCESS"},
        "Railway deployment",
    )
    metadata = _object(_field(deployment, "meta", "Railway deployment"), "Railway metadata")
    _require_fields(
        metadata,
        {
            "branch": EXPECTED_BRANCH,
            "commitHash": expected_commit,
            "repo": EXPECTED_REPOSITORY,
            "rootDirectory": None,
            "volumeMounts": [],
        },
        "Railway metadata",
    )
    if _field(metadata, "configFile", "Railway metadata") != "/railway.json":
        raise EvidenceError("Railway deployment did not consume /railway.json")
    image_digest = _field(metadata, "imageDigest", "Railway metadata")
    if image_digest != observed_image_digest:
        raise EvidenceError(
            "Railway deployment image does not match the separate authenticated observation"
        )

    source_manifest = _object(
        _field(metadata, "fileServiceManifest", "Railway metadata"),
        "Railway file service manifest",
    )
    _require_exact(
        source_manifest,
        EXPECTED_FILE_MANIFEST,
        "Railway file service manifest",
    )

    effective_manifest = _object(
        _field(metadata, "serviceManifest", "Railway metadata"),
        "Railway effective service manifest",
    )
    _require_exact(
        effective_manifest,
        EXPECTED_EFFECTIVE_MANIFEST,
        "Railway effective service manifest",
    )

    property_mapping = _object(
        _field(metadata, "propertyFileMapping", "Railway metadata"),
        "Railway property file mapping",
    )
    _require_exact(
        property_mapping,
        EXPECTED_PROPERTY_FILE_MAPPING,
        "Railway property file mapping",
    )

    _require_exact(
        _object(runtime_identity, "Railway runtime identity"),
        {"deployment_id": deployment_id, "generation": local_generation},
        "Railway runtime identity",
    )

    return {
        "status": "verified",
        "service_id": service_id,
        "deployment_id": deployment_id,
        "image_digest": image_digest,
        "commit": expected_commit,
        "generation": local_generation,
        "region": EXPECTED_REGION,
        "replicas": 1,
        "memory_bytes": EXPECTED_MEMORY_BYTES,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-list", required=True, type=Path)
    parser.add_argument("--deployment-list", required=True, type=Path)
    parser.add_argument("--runtime-identity", required=True, type=Path)
    parser.add_argument("--service-id", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--observed-image-digest", required=True)
    arguments = parser.parse_args()
    try:
        result = verify_effective_configuration(
            _load_regular_json(arguments.service_list),
            _load_regular_json(arguments.deployment_list),
            _load_regular_json(arguments.runtime_identity),
            service_id=arguments.service_id,
            required_generation=arguments.generation,
            expected_commit=arguments.commit,
            observed_image_digest=arguments.observed_image_digest,
        )
    except EvidenceError as error:
        parser.error(str(error))
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
