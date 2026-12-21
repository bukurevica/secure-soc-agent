"""Input validation shared by direct and queued execution."""

MAX_REQUEST_LENGTH = 1000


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
