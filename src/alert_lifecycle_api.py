"""Conditional local alert writes. Only the bounded body reader does async I/O."""

import json
import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import ValidationError

from src import alert_repository as repository
from src.alert_api_schemas import AlertDetail, AlertId, NoteSubmission, StatusChange
from src.alert_write_auth import authorize_alert_write
from src.api_common import handle_storage_errors


MAX_BODY_BYTES = 32 * 1024
router = APIRouter(prefix="/alerts", dependencies=[Depends(authorize_alert_write)])


def _revision(request: Request) -> str:
    if request.query_params:
        raise HTTPException(422, "Invalid request parameters.")
    if any(name in request.headers for name in (
        "if-none-match", "if-modified-since", "if-unmodified-since", "if-range"
    )):
        raise HTTPException(422, "Unsupported precondition.")
    values = request.headers.getlist("if-match")
    if not values:
        raise HTTPException(428, "If-Match required.")
    # Only one quoted entity tag is supported. A weak tag never matches strongly.
    tag = values[0].strip(" \t")
    if len(values) != 1 or not re.fullmatch(r'(?:W/)?"[!#-~\x80-\xff]*"', tag):
        raise HTTPException(422, "Invalid If-Match.")
    if tag.startswith("W/"):
        raise HTTPException(412, "Alert revision changed.")
    return tag[1:-1]


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON member.")
    return result


async def _body(request: Request) -> dict[str, object]:
    types = request.headers.getlist("content-type")
    if (
        len(types) != 1 or "content-encoding" in request.headers
        or not re.fullmatch(
            r'application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?',
            types[0].strip(), re.IGNORECASE,
        )
    ):
        raise HTTPException(415, "UTF-8 JSON required.")

    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise HTTPException(422, "Invalid request length.")
        if len(lengths[0]) > 20 or int(lengths[0]) > MAX_BODY_BYTES:
            raise HTTPException(413, "Request too large.")

    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BODY_BYTES:
            raise HTTPException(413, "Request too large.")
        data.extend(chunk)
    try:
        body = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid request body.") from None
    if not isinstance(body, dict):
        raise HTTPException(422, "Invalid request body.")
    return body


def _apply(
    alert_id: str, revision: str, body: dict[str, object], response: Response,
    schema: type[StatusChange] | type[NoteSubmission],
) -> AlertDetail:
    try:
        command = schema.model_validate(body)
    except ValidationError:
        raise HTTPException(422, "Invalid request body.") from None

    with handle_storage_errors("Alert data unavailable."):
        try:
            with repository.change_alert(
                alert_id,
                expected_revision=revision,
                new_status=command.status if isinstance(command, StatusChange) else None,
                analyst_note=command.analyst_note,
            ) as state:
                detail = AlertDetail.model_validate(state.alert)
                response.headers["ETag"] = f'"{state.token}"'
                return detail
        except repository.AlertNotFound:
            raise HTTPException(404, "Alert not found.") from None
        except repository.StaleRevision:
            raise HTTPException(412, "Alert revision changed.") from None
        except repository.InvalidTransition:
            raise HTTPException(409, "Invalid alert transition.") from None
        except repository.NoteRequired:
            raise HTTPException(422, "Analyst note required.") from None


Revision = Annotated[str, Depends(_revision)]
Body = Annotated[dict[str, object], Depends(_body)]


@router.patch("/{alert_id}/status")
def change_status(
    alert_id: AlertId, revision: Revision, body: Body, response: Response,
) -> AlertDetail:
    return _apply(alert_id, revision, body, response, StatusChange)


@router.post("/{alert_id}/notes", status_code=201)
def submit_note(
    alert_id: AlertId, revision: Revision, body: Body, response: Response,
) -> AlertDetail:
    return _apply(alert_id, revision, body, response, NoteSubmission)
