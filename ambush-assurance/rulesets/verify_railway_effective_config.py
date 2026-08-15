#!/usr/bin/env python3
"""Verify Railway's read-only effective deployment evidence for assurance."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import stat
import sys
from typing import Mapping


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT))
from generation import generation_digest  # noqa: E402


EXPECTED_REGION = "us-east4-eqdc4a"
EXPECTED_MEMORY_BYTES = 512 * 1024 * 1024
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
GENERATION_DIGEST = re.compile(r"^[0-9a-f]{64}$")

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
EXPECTED_EFFECTIVE_DEPLOY = {
    **EXPECTED_SOURCE_DEPLOY,
    "numReplicas": 1,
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
        if actual != value:
            raise EvidenceError(f"{label}.{key} does not match the reviewed value")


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
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"Railway evidence is not valid JSON: {path}") from error


def verify_effective_configuration(
    service_list: object,
    deployment_list: object,
    *,
    service_id: str,
    required_generation: str,
) -> dict[str, object]:
    if not service_id:
        raise EvidenceError("expected Railway service ID is empty")
    if GENERATION_DIGEST.fullmatch(required_generation) is None:
        raise EvidenceError("required assurance generation is not a SHA-256 digest")
    local_generation = generation_digest()
    if required_generation != local_generation:
        raise EvidenceError("required assurance generation does not match reviewed source")

    services = _array(service_list, "railway service list output")
    if len(services) != 1:
        raise EvidenceError("Railway environment must contain exactly one service")
    service = _object(services[0], "Railway service")
    if _field(service, "id", "Railway service") != service_id:
        raise EvidenceError("Railway service ID does not match the explicit command scope")
    if _field(service, "status", "Railway service") != "SUCCESS":
        raise EvidenceError("Railway service is not successful")
    if _field(service, "deploymentStopped", "Railway service") is not False:
        raise EvidenceError("Railway service deployment is stopped")

    deployment_id = _field(service, "deploymentId", "Railway service")
    if not isinstance(deployment_id, str) or not deployment_id:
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
    if _field(metadata, "configFile", "Railway metadata") != "/railway.json":
        raise EvidenceError("Railway deployment did not consume /railway.json")
    image_digest = _field(metadata, "imageDigest", "Railway metadata")
    if not isinstance(image_digest, str) or IMAGE_DIGEST.fullmatch(image_digest) is None:
        raise EvidenceError("Railway deployment image digest is absent or invalid")

    source_manifest = _object(
        _field(metadata, "fileServiceManifest", "Railway metadata"),
        "Railway file service manifest",
    )
    _require_fields(
        _object(_field(source_manifest, "build", "Railway file service manifest"), "Railway file build"),
        EXPECTED_BUILD,
        "Railway file build",
    )
    _require_fields(
        _object(_field(source_manifest, "deploy", "Railway file service manifest"), "Railway file deploy"),
        EXPECTED_SOURCE_DEPLOY,
        "Railway file deploy",
    )

    effective_manifest = _object(
        _field(metadata, "serviceManifest", "Railway metadata"),
        "Railway effective service manifest",
    )
    _require_fields(
        _object(_field(effective_manifest, "build", "Railway effective service manifest"), "Railway effective build"),
        EXPECTED_BUILD,
        "Railway effective build",
    )
    _require_fields(
        _object(_field(effective_manifest, "deploy", "Railway effective service manifest"), "Railway effective deploy"),
        EXPECTED_EFFECTIVE_DEPLOY,
        "Railway effective deploy",
    )

    property_mapping = _object(
        _field(metadata, "propertyFileMapping", "Railway metadata"),
        "Railway property file mapping",
    )
    expected_property_mapping = {
        **{f"build.{key}": f"$.build.{key}" for key in EXPECTED_BUILD},
        **{f"deploy.{key}": f"$.deploy.{key}" for key in EXPECTED_SOURCE_DEPLOY},
    }
    _require_fields(
        property_mapping,
        expected_property_mapping,
        "Railway property file mapping",
    )

    return {
        "status": "verified",
        "service_id": service_id,
        "deployment_id": deployment_id,
        "image_digest": image_digest,
        "generation": local_generation,
        "region": EXPECTED_REGION,
        "replicas": 1,
        "memory_bytes": EXPECTED_MEMORY_BYTES,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-list", required=True, type=Path)
    parser.add_argument("--deployment-list", required=True, type=Path)
    parser.add_argument("--service-id", required=True)
    parser.add_argument("--generation", required=True)
    arguments = parser.parse_args()
    try:
        result = verify_effective_configuration(
            _load_regular_json(arguments.service_list),
            _load_regular_json(arguments.deployment_list),
            service_id=arguments.service_id,
            required_generation=arguments.generation,
        )
    except EvidenceError as error:
        parser.error(str(error))
    json.dump(result, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
