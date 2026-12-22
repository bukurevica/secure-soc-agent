"""Bounded protected input processing. No route registration or database access."""

import asyncio
import json
import math
import re
from dataclasses import dataclass, field

from fastapi import HTTPException, Request
from starlette.requests import ClientDisconnect

from src.api_auth import Principal, authenticate
from src.api_errors import Error, Rejection, request_id
from src.investigation_repository import validate_investigation_id
from src.investigation_request import validate_idempotency_key
from src.job_api_schemas import JobQuery, JobSubmission


MAX_BODY = 16 * 1024
BODY_SECONDS = 5
PERMISSIONS = {
    "submit": "jobs:submit", "cancel": "jobs:cancel", "list": "jobs:read",
    "status": "jobs:read", "result": "results:read",
    "history": "results:read", "detail": "results:read", "metrics": "results:read",
}
_AUTHORITY = re.compile(
    r"(?:x-)?(?:(?:auth(?:enticated)?|auth-request|remote|forwarded|original)-)?"
    r"(?:user(?:name)?|roles?|permissions?|principal|owner|submitted-by|identity|actor|analyst|api-key)"
    r"(?:-id|-name|-email)?"
)


@dataclass(frozen=True, slots=True)
class JobRequest:
    principal: Principal
    action: str
    request_id: str
    job_id: str | None = None
    investigation_id: str | None = None
    query: JobQuery | None = None
    submission: JobSubmission | None = field(default=None, repr=False)
    key: str | None = field(default=None, repr=False)


def identify(request: Request) -> Principal:
    try:
        return authenticate(request)
    except HTTPException as error:
        raise Rejection(Error.AUTH if error.status_code == 401 else Error.DENIED) from None


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


def _check_json(value, depth=0):
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError
        value.encode("utf-8")
    elif isinstance(value, (dict, list)):
        if depth >= 8:
            raise ValueError
        if isinstance(value, dict):
            for name in value:
                _check_json(name)
            value = value.values()
        for item in value:
            _check_json(item, depth + 1)


def _submission(data):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                           parse_float=_number, parse_constant=_number)
        _check_json(value)
    except (ValueError, RecursionError):
        raise Rejection(Error.MALFORMED) from None
    return JobSubmission.model_validate(value)


def _framing(request, submit):
    types = request.headers.getlist("content-type")
    if "content-encoding" in request.headers or (submit and (
        len(types) != 1 or not re.fullmatch(
            r'application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?',
            types[0].strip(" \t"), re.ASCII | re.IGNORECASE,
        )
    )):
        raise Rejection(Error.MEDIA)
    lengths = request.headers.getlist("content-length")
    transfer = request.headers.getlist("transfer-encoding")
    if transfer and (lengths or len(transfer) != 1 or transfer[0].lower() != "chunked"):
        raise Rejection(Error.MALFORMED)
    if not lengths:
        return None
    if len(lengths) != 1 or not re.fullmatch("[0-9]+", lengths[0]):
        raise Rejection(Error.MALFORMED)
    digits = lengths[0].lstrip("0") or "0"
    if len(digits) > 5 or int(digits) > MAX_BODY:
        raise Rejection(Error.LARGE)
    return int(digits)


async def _read(request, submit):
    declared = _framing(request, submit)
    data = bytearray()
    deadline = asyncio.get_running_loop().time() + BODY_SECONDS
    try:
        async with asyncio.timeout_at(deadline):
            async for chunk in request.stream():
                if asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError
                size = len(data) + len(chunk)
                if size > MAX_BODY:
                    raise Rejection(Error.LARGE)
                if declared is not None and size > declared:
                    raise Rejection(Error.MALFORMED)
                if size and not submit:
                    raise Rejection(Error.INVALID)
                data.extend(chunk)
    except TimeoutError:
        raise Rejection(Error.TIMEOUT) from None
    except (ClientDisconnect, OSError):
        raise Rejection(Error.MALFORMED) from None
    if declared is not None and declared != len(data):
        raise Rejection(Error.MALFORMED)
    return _submission(data) if submit else None


def _query(request):
    params = request.query_params
    if len(params.multi_items()) != len(params):
        raise ValueError
    values = dict(params)
    for field_name in ("limit", "offset"):
        if field_name in values:
            if not re.fullmatch("[0-9]{1,5}", values[field_name]):
                raise ValueError
            values[field_name] = int(values[field_name])
    return JobQuery.model_validate(values)


async def parse_authorized(request: Request, action: str, principal: Principal) -> JobRequest:
    """Caller supplies only the result of identify(), after charging the attempt."""
    if (action not in PERMISSIONS or "jobs:read" not in principal.permissions
            or PERMISSIONS[action] not in principal.permissions):
        raise Rejection(Error.DENIED)
    try:
        if any(_AUTHORITY.fullmatch(name.lower().replace("_", "-")) for name in request.headers):
            raise ValueError
        if action not in ("list", "history") and request.scope.get("query_string"):
            raise ValueError
        query = _query(request) if action in ("list", "history") else None
        if action == "history" and query.status is not None:
            raise ValueError
        keys = request.headers.getlist("idempotency-key")
        key = None
        if action == "submit":
            if len(keys) != 1:
                raise ValueError
            key = validate_idempotency_key(keys[0])
        elif keys:
            raise ValueError
        identifiers = {}
        if action in ("status", "cancel", "result", "detail"):
            name = "investigation_id" if action == "detail" else "job_id"
            identifiers[name] = request.path_params.get(name)
            validate_investigation_id(identifiers[name])
            if b"%" in request.scope.get("raw_path", b""):
                raise ValueError
        submission = await _read(request, action == "submit")
        return JobRequest(principal, action, request_id(request), **identifiers,
                          query=query, submission=submission, key=key)
    except ValueError:
        raise Rejection(Error.INVALID) from None
