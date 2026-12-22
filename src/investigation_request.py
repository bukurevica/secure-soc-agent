"""Input validation shared by direct and queued execution."""

import hashlib
import re


MAX_REQUEST_LENGTH = 1000


def validate_idempotency_key(key: str) -> str:
    if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", key):
        raise ValueError("Invalid idempotency key.")
    return key


def scoped_key_hash(principal_id: str, key: str) -> str:
    from src.investigation_repository import validate_investigation_id

    validate_investigation_id(principal_id)
    validate_idempotency_key(key)
    return hashlib.sha256(f"job-api-v1\x00{principal_id}\x00{key}".encode("ascii")).hexdigest()


def validate_request(request: str) -> str:
    """Validate an analyst investigation request."""

    if not isinstance(request, str):
        raise TypeError("Investigation request must be a string.")

    normalized_request = request.strip()

    if not normalized_request:
        raise ValueError("Investigation request cannot be empty.")

    if len(normalized_request) > MAX_REQUEST_LENGTH:
        raise ValueError(
            f"Investigation request cannot exceed "
            f"{MAX_REQUEST_LENGTH} characters."
        )

    if "\x00" in normalized_request:
        raise ValueError("Invalid investigation request.")
    try:
        normalized_request.encode("utf-8")
    except UnicodeError:
        raise ValueError("Invalid investigation request.") from None

    return normalized_request
