"""AbI Secure SOC API. Anonymous data routes require an isolated demo installation."""

from typing import Annotated

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from src.api_security_audit import SecurityAudit
from src.api_rate_limit import AnalystIngress, AttemptLimits
from src.api_auth import load_registry, secure_loopback
from src.deployment import bind_storage, configured_storage
from src import investigation_repository as repository
from src.alert_api import router as alert_router
from src.alert_lifecycle_api import router as lifecycle_router
from src.api_common import handle_storage_errors, reject_duplicate_parameters
from src.api_schemas import (
    Health,
    InvestigationDetail,
    InvestigationId,
    InvestigationPage,
    Pagination,
)
from src.dashboard_api import router as dashboard_router


router = APIRouter(prefix="/api/v1")


async def health() -> Health:
    """Process liveness only."""
    return Health()


@router.get("/investigations")
def list_investigations(
    request: Request, page: Annotated[Pagination, Query()]
) -> InvestigationPage:
    reject_duplicate_parameters(request, "Duplicate pagination parameter.")
    with handle_storage_errors():
        result = repository.list_investigations(
            limit=page.limit, offset=page.offset
        )
        return InvestigationPage.model_validate(result)


@router.get("/investigations/{investigation_id}")
def get_investigation(investigation_id: InvestigationId) -> InvestigationDetail:
    with handle_storage_errors():
        result = repository.get_investigation_by_id(investigation_id)
        if result is None:
            raise HTTPException(
                status_code=404, detail="Investigation not found."
            )
        return InvestigationDetail.model_validate(result)


def create_app() -> FastAPI:
    storage = configured_storage()
    legacy = storage is not None and storage.profile == "legacy_demo"
    application = FastAPI(title="AbI Secure SOC", openapi_url=None, redirect_slashes=legacy)
    application.state.storage = storage
    application.state.credentials = load_registry(storage)
    application.get("/api/v1/health")(health)

    @application.middleware("http")
    async def prevent_caching(request: Request, call_next):
        with bind_storage(storage):
            if storage and not legacy and not secure_loopback(request):
                response = JSONResponse({"detail": "Operation not permitted."}, status_code=403)
            else:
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

    if storage and not legacy:
        application.state.security_audit = SecurityAudit(storage)
        application.state.attempts = AttemptLimits(application.state.credentials)
        application.add_middleware(AnalystIngress)

    if legacy:
        application.include_router(router)
        application.include_router(alert_router, prefix="/api/v1")
        application.include_router(lifecycle_router, prefix="/api/v1")
        application.include_router(dashboard_router, prefix="/api/v1")
    return application


app = create_app()
