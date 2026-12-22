"""Protected operations. Only isolated test applications mount this router."""

from fastapi import APIRouter, Request

from src import job_repository as jobs
from src import investigation_repository as history
from src.api_schemas import InvestigationPage
from src.dashboard_api_schemas import InvestigationStatistics
from src.job_api_schemas import CancellationResponse, JobPage, JobResult, JobSummary
from src.job_api_security import protected_operation


router = APIRouter(prefix="/api/v1")


def _submit(command):
    created, summary = jobs.submit_owned_job(
        command.principal.principal_id, command.key, command.submission.request,
        project=JobSummary.from_record,
    )
    return ("created" if created else "replay"), summary


@router.post("/jobs")
async def submit(request: Request):
    return await protected_operation(request, "submit", _submit)


def _list(command):
    page = jobs.list_owned_jobs(command.principal.principal_id, **command.query.model_dump())
    page["jobs"] = [JobSummary.from_record(row) for row in page["jobs"]]
    return "disclosure", JobPage.model_validate(page)


def _status(command):
    row = jobs.get_owned_job(command.principal.principal_id, command.job_id)
    return "disclosure", JobSummary.from_record(row)


def _cancel(command):
    changed, summary = jobs.cancel_owned_job(
        command.principal.principal_id, command.job_id, project=CancellationResponse.from_record,
    )
    if summary.status == "running":
        return ("pending" if changed else "still_pending"), summary
    return ("immediate" if changed else "repeated"), summary


def _result(command):
    result = jobs.get_owned_result(
        command.principal.principal_id, command.job_id, project=JobResult.from_snapshot,
    )
    return "disclosure", result


def _history(command):
    page = history.list_owned_investigations(
        command.principal.principal_id, limit=command.query.limit, offset=command.query.offset,
        project=JobResult.from_snapshot,
    )
    return "disclosure", InvestigationPage.model_validate(page)


def _detail(command):
    result = history.get_owned_snapshot(command.principal.principal_id, command.investigation_id,
                                        project=JobResult.from_snapshot)
    if result is None:
        raise jobs.JobError("INVESTIGATION_NOT_FOUND")
    return "disclosure", result


def _metrics(command):
    stats = history.owned_investigation_statistics(command.principal.principal_id,
                                                   project=JobResult.from_snapshot)
    return "disclosure", InvestigationStatistics.model_validate(stats)


@router.get("/jobs")
async def list_jobs(request: Request):
    return await protected_operation(request, "list", _list)


@router.get("/jobs/{job_id}")
async def status(request: Request):
    return await protected_operation(request, "status", _status)


@router.post("/jobs/{job_id}/cancel")
async def cancel(request: Request):
    return await protected_operation(request, "cancel", _cancel)


@router.get("/jobs/{job_id}/result")
async def result(request: Request):
    return await protected_operation(request, "result", _result)


@router.get("/investigations")
async def list_investigations(request: Request):
    return await protected_operation(request, "history", _history)


@router.get("/investigations/{investigation_id}")
async def detail(request: Request):
    return await protected_operation(request, "detail", _detail)


@router.get("/dashboard/investigations")
async def metrics(request: Request):
    return await protected_operation(request, "metrics", _metrics)
