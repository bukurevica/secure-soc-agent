"""Inspect executed SQLite plans and local timings against a disposable mixed v3 store."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch
from uuid import uuid4

from src import investigation_repository as history, job_repository as jobs
from src.deployment import provision_storage
from src.investigation_request import scoped_key_hash
from src.job_api_schemas import JobResult


def seed(db, owners):
    verdicts = ("ESCALATE_TO_TIER_2", "CLOSE_AS_BENIGN", "INSUFFICIENT_EVIDENCE")
    for n in range(1200):
        owner = owners[n % 4]
        job, case = str(uuid4()), str(uuid4())
        stamp = f"2026-02-01T12:{n//60:02d}:{n%60:02d}.000000+00:00"
        status = "completed" if n < 1192 else "running" if n == 1192 else "queued"
        key = scoped_key_hash(owner, str(n)) if owner else None
        db.execute("""INSERT INTO investigation_jobs
            (job_id, investigation_id, submitted_by, status, created_at, updated_at, started_at,
             completed_at, request, fingerprint, key_hash, attempt_count, owner, duration_ms)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (job, case, owner, status, stamp, stamp, stamp if status != "queued" else None,
             stamp if status == "completed" else None, None if status == "completed" else "fixture",
             jobs._digest("fixture") if key or status != "completed" else None, key,
             int(status != "queued"), str(uuid4()) if status == "running" else None,
             0 if status == "completed" else None))
        if status == "completed":
            verdict = verdicts[n % 3]
            db.execute("""INSERT INTO investigations
                (investigation_id, timestamp, verdict, report, duration_ms, event_count,
                 tool_call_count, timeline_json, tools_json) VALUES (?,?,?,?,?,0,0,'[]','[]')""",
                (case, stamp, verdict, "VERDICT: "+verdict, n))
        if n == 0:
            target = job, case
    return target


def measure(root):
    jobs._prepare_queue()
    jobs.upgrade_job_ownership()
    owners = [str(uuid4()) for _ in range(3)] + [None]
    caller = owners[0]
    project = JobResult.from_snapshot
    with closing(sqlite3.connect(root / "data/investigations.db")) as db, db:
        job, case = seed(db, owners)
    print("SQLite", sqlite3.sqlite_version, "| 1200 jobs, three owners and 300 unowned")
    print("1192 completed, one running, seven queued, three verdicts, minimal synthetic snapshots")
    checks = [
        ("jobs", lambda: jobs.list_owned_jobs(caller), "total", 300),
        ("status filter", lambda: jobs.list_owned_jobs(caller, status="completed"), "total", 298),
        ("job detail", lambda: jobs.get_owned_job(caller, job), "job_id", job),
        ("job result", lambda: jobs.get_owned_result(
            caller, job, project=project).model_dump(), "investigation_id", case),
        ("history", lambda: history.list_owned_investigations(
            caller, limit=25, offset=0, project=project), "total", 298),
        ("detail", lambda: history.get_owned_snapshot(
            caller, case, project=project).model_dump(), "investigation_id", case),
        ("metrics", lambda: history.owned_investigation_statistics(
            caller, project=project), "total_investigations", 298),
        ("empty metrics", lambda: history.owned_investigation_statistics(
            str(uuid4()), project=project), "total_investigations", 0),
    ]
    connect = sqlite3.connect
    statements = []

    def traced(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    with closing(connect(root / "data/investigations.db")) as explain:
        assert explain.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        # EXPLAIN compiles without executing the callback. Match the live signature.
        explain.create_function("valid_snapshot", len(history._JOB_FIELDS)+len(history._SNAPSHOT_FIELDS),
                                lambda *args: 1)
        for label, query, field, value in checks:
            statements.clear()
            with patch.object(sqlite3, "connect", traced):
                assert query()[field] == value
            selects = [s for s in statements if "FROM investigation_jobs" in s]
            assert len(selects) == (2 if label in ("jobs", "status filter", "history", "job result") else 1)
            timings = []
            for _ in range(7):
                start = perf_counter()
                result = query()
                timings.append((perf_counter()-start)*1000)
                assert result[field] == value
            print(f"{label}: median {median(timings):.3f} ms for 7 warm repository calls")
            for index, sql in enumerate(selects, 1):
                assert "submitted_by" in sql
                if label == "job result":
                    assert "job_id=" in sql
                for row in explain.execute("EXPLAIN QUERY PLAN "+sql):
                    print(f"  {index}. {row[3]}")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        provision_storage("analyst", root)
        with patch.dict(os.environ, ABI_API_PROFILE="analyst", ABI_STORAGE_ROOT=str(root)):
            measure(root)
