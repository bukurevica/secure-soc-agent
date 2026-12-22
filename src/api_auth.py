"""Server-controlled local identities. No credential or principal comes from job data."""

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from uuid import UUID

from fastapi import HTTPException, Request

from src.deployment import ConfigurationError, Storage, external_path


PERMISSIONS = frozenset({"jobs:read", "jobs:submit", "jobs:cancel", "results:read"})
MAX_REGISTRY_BYTES = 64 * 1024


def _check(valid):
    if not valid:
        raise ConfigurationError("Invalid identity configuration.")


@dataclass(frozen=True, slots=True)
class Principal:
    principal_id: str
    permissions: frozenset[str]

    def __post_init__(self):
        _check(type(self.principal_id) is str)
        _check(str(UUID(self.principal_id, version=4)) == self.principal_id)
        _check(type(self.permissions) is frozenset and self.permissions <= PERMISSIONS)
        _check(not self.permissions or "jobs:read" in self.permissions)


@dataclass(frozen=True, slots=True)
class Credential:
    principal: Principal
    verifier: bytes = field(repr=False)
    enabled: bool


def credential_digest(token: str) -> bytes:
    return hashlib.sha256(b"abi-job-credential-v1\x00" + token.encode("ascii")).digest()


def _unique_fields(pairs):
    result = dict(pairs)
    _check(len(result) == len(pairs))
    return result


def _parse(data: bytes) -> tuple[Credential, ...]:
    registry = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
    _check(type(registry) is dict and set(registry) == {"principals"})
    entries = registry["principals"]
    _check(type(entries) is list and 1 <= len(entries) <= 64)
    credentials = []
    identities = set()
    digests = set()
    for entry in entries:
        _check(type(entry) is dict and set(entry) == {
            "principal_id", "permissions", "enabled", "credentials"
        })
        grants = entry["permissions"]
        _check(type(grants) is list and all(type(value) is str for value in grants))
        _check(len(grants) == len(set(grants)) and type(entry["enabled"]) is bool)
        principal = Principal(entry["principal_id"], frozenset(grants))
        _check(principal.principal_id not in identities)
        identities.add(principal.principal_id)
        keys = entry["credentials"]
        _check(type(keys) is list and 1 <= len(keys) <= 2)
        for key in keys:
            _check(type(key) is dict and set(key) == {"sha256", "enabled"})
            digest = key["sha256"]
            _check(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest))
            _check(type(key["enabled"]) is bool and digest not in digests)
            digests.add(digest)
            credentials.append(Credential(
                principal, bytes.fromhex(digest), entry["enabled"] and key["enabled"]
            ))
    return tuple(credentials)


def load_registry(storage: Storage | None) -> tuple[Credential, ...]:
    """Read a bounded, external verifier file once at analyst startup."""
    if storage is None or storage.profile != "analyst":
        _check("ABI_PRINCIPALS_FILE" not in os.environ)
        return ()
    _check(not {"ABI_ALERT_WRITES", "ABI_ALERT_WRITE_TOKEN"}.intersection(os.environ))
    try:
        path = external_path(os.environ["ABI_PRINCIPALS_FILE"])
        _check(not path.is_relative_to(storage.root))
        _check(all(not (parent / ".abi-installation").exists() for parent in path.parents))
        with path.open("rb") as handle:
            data = handle.read(MAX_REGISTRY_BYTES + 1)
        _check(len(data) <= MAX_REGISTRY_BYTES)
        return _parse(data)
    except (KeyError, OSError, TypeError, ValueError, RecursionError, RuntimeError):
        raise ConfigurationError("Invalid identity configuration.") from None


def secure_loopback(request: Request) -> bool:
    """Require the direct HTTPS connection provided by the supported launcher."""
    hosts = request.headers.getlist("host")
    return bool(
        request.scope["scheme"] == "https"
        and request.client and request.client.host in ("127.0.0.1", "::1")
        and request.scope.get("server") and request.scope["server"][0] in ("127.0.0.1", "::1")
        and len(hosts) == 1 and re.fullmatch(r"(?:127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", hosts[0])
        and not any(k == "forwarded" or k.startswith("x-forwarded-") for k in request.headers)
    )


def authenticate(request: Request) -> Principal:
    if not secure_loopback(request):
        raise HTTPException(403, "Operation not permitted.")
    headers = request.headers.getlist("authorization")
    match = None
    if len(headers) == 1:
        match = re.fullmatch(r"(?ai:Bearer) +([0-9a-f]{64})", headers[0])
    if match:
        digest = credential_digest(match[1])
        matches = [
            key.principal for key in request.app.state.credentials
            if hmac.compare_digest(key.verifier, digest) and key.enabled
        ]
        if len(matches) == 1:
            return matches[0]
    raise HTTPException(401, "Authorization required.", headers={"WWW-Authenticate": "Bearer"})


def require_permission(permission: str):
    """Build a dependency with a fixed server-side permission."""
    _check(permission in PERMISSIONS)

    def authorize(request: Request) -> Principal:
        principal = authenticate(request)
        if permission not in principal.permissions:
            raise HTTPException(403, "Operation not permitted.")
        return principal

    return authorize
