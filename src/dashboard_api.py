"""Independent, read-only dashboard endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Request

from src import alert_repository, investigation_repository
from src.api_common import handle_storage_errors
from src.dashboard_api_schemas import AlertStatistics, InvestigationStatistics


def reject_query_parameters(request: Request) -> None:
    if request.query_params:
        raise HTTPException(status_code=422, detail="Invalid request parameters.")


router = APIRouter(prefix="/dashboard", dependencies=[Depends(reject_query_parameters)])


@router.get("/alerts")
def alert_statistics() -> AlertStatistics:
    with handle_storage_errors("Alert statistics unavailable."):
        return AlertStatistics.model_validate(alert_repository.get_alert_statistics())


@router.get("/investigations")
def investigation_statistics() -> InvestigationStatistics:
    with handle_storage_errors("Investigation statistics unavailable."):
        result = investigation_repository.get_investigation_statistics()
        return InvestigationStatistics.model_validate(result)
