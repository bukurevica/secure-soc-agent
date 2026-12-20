"""Shared HTTP validation and storage error handling."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException, Request

from src.investigation_errors import InvestigationError


def reject_duplicate_parameters(
    request: Request, detail: str = "Invalid request parameters."
) -> None:
    params = request.query_params
    if len(params.multi_items()) != len(params):
        raise HTTPException(status_code=422, detail=detail)


@contextmanager
def handle_storage_errors(
    detail: str = "Investigation history unavailable.",
) -> Iterator[None]:
    """Keep DB, JSON and stored-data validation errors out of responses."""
    try:
        yield
    except (
        sqlite3.Error,
        OSError,
        ValueError,
        TypeError,
        RecursionError,
        InvestigationError,
    ):
        raise HTTPException(status_code=503, detail=detail) from None
