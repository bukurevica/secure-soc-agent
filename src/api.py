"""Read-only HTTP access to saved AbI Secure SOC investigations."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from src import investigation_repository as repository
from src.api_schemas import (
    Health,
    InvestigationDetail,
    InvestigationId,
    InvestigationPage,
    Pagination,
)
from src.investigation_errors import InvestigationError


router = APIRouter(prefix="/api/v1")


@contextmanager
def _handle_storage_errors() -> Iterator[None]:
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
        raise HTTPException(
            status_code=503, detail="Investigation history unavailable."
        ) from None


@router.get("/health")
async def health() -> Health:
    """Process liveness only."""
    return Health()


@router.get("/investigations")
def list_investigations(
    request: Request, page: Annotated[Pagination, Query()]
) -> InvestigationPage:
    params = request.query_params
    if len(params.multi_items()) != len(params):
        raise HTTPException(
            status_code=422, detail="Duplicate pagination parameter."
        )

    with _handle_storage_errors():
        result = repository.list_investigations(
            limit=page.limit, offset=page.offset
        )
        return InvestigationPage.model_validate(result)


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: InvestigationId) -> InvestigationDetail:
    with _handle_storage_errors():
        result = repository.get_investigation_by_id(investigation_id)
        if result is None:
            raise HTTPException(
                status_code=404, detail="Investigation not found."
            )
        return InvestigationDetail.model_validate(result)


def create_app() -> FastAPI:
    application = FastAPI(title="AbI Secure SOC", openapi_url=None)

    @application.middleware("http")
    async def prevent_caching(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @application.exception_handler(RequestValidationError)
    async def invalid_request(
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422, content={"detail": "Invalid request parameters."}
        )

    application.include_router(router)
    return application


app = create_app()
