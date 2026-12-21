"""Read-only alert routes. SQLite work runs in synchronous handlers."""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response

from src import alert_repository as repository
from src.alert_api_schemas import (
    AlertDetail,
    AlertFilters,
    AlertId,
    AlertPage,
    HistoryPage,
)
from src.api_common import handle_storage_errors, reject_duplicate_parameters
from src.api_schemas import Pagination


router = APIRouter(prefix="/alerts")
UNAVAILABLE = "Alert data unavailable."


@router.get("")
def list_alerts(
    request: Request, filters: Annotated[AlertFilters, Query()]
) -> AlertPage:
    reject_duplicate_parameters(request)
    with handle_storage_errors(UNAVAILABLE):
        return AlertPage.from_storage(repository.search_alerts(**filters.model_dump()))


@router.get("/{alert_id}")
def get_alert(request: Request, response: Response, alert_id: AlertId) -> AlertDetail:
    if request.query_params:
        raise HTTPException(status_code=422, detail="Invalid request parameters.")
    with handle_storage_errors(UNAVAILABLE):
        state = repository.get_alert_revision(alert_id)
        if state is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        response.headers["ETag"] = f'"{state.token}"'
        return AlertDetail.model_validate(state.alert)


@router.get("/{alert_id}/history")
def get_alert_history(
    request: Request, alert_id: AlertId, page: Annotated[Pagination, Query()]
) -> HistoryPage:
    reject_duplicate_parameters(request)
    with handle_storage_errors(UNAVAILABLE):
        result = repository.list_alert_history(
            alert_id, limit=page.limit, offset=page.offset
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        return HistoryPage.model_validate(result)
