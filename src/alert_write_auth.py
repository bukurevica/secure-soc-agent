"""Replaceable local write gate. Read endpoints do not depend on this module."""

import hmac
import os
import re

from fastapi import HTTPException, Request


def authorize_alert_write(request: Request) -> None:
    """Require an explicit opt-in and a separately supplied random operator key."""
    secret = os.environ.get("ABI_ALERT_WRITE_TOKEN", "")
    if (
        os.environ.get("ABI_ALERT_WRITES") != "1"
        or not re.fullmatch(r"[0-9a-f]{64}", secret)
        or len(set(secret)) < 12
        or hmac.compare_digest(secret[:32], secret[32:])
    ):
        raise HTTPException(403, "Alert writes disabled.")

    headers = request.headers.getlist("authorization")
    match = None
    if len(headers) == 1:
        match = re.fullmatch(r"(?i:Bearer) +([0-9a-f]{64})", headers[0])
    if not match or not hmac.compare_digest(match[1], secret):
        raise HTTPException(
            401, "Authorization required.", headers={"WWW-Authenticate": "Bearer"}
        )
