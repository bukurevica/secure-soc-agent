"""Run one local investigation at a time, independently of FastAPI."""

import argparse
import signal
import sys
from threading import Event

from src.investigation_errors import InvestigationError
from src import audit_logger as audit
from src.job_repository import JobError, initialize_job_database, worker_claim


def run_once() -> bool:
    """Return whether a job was claimed, including a handled execution failure."""
    with worker_claim() as claim:
        if claim is None:
            return False
        committed = False

        def persist(investigation):
            nonlocal committed
            committed = claim.complete(investigation)
            return committed

        try:
            from src.investigation_agent import execute_with_persistence

            execute_with_persistence(claim.request, claim.investigation_id, persist,
                                     control=claim.control, defer_failure_audit=True)
        except JobError:
            raise
        except Exception as error:
            if committed:
                # Failure appending investigation_completed cannot undo the snapshot.
                print("Post-commit investigation audit failed.", file=sys.stderr)
            else:
                code = error.code if isinstance(error, InvestigationError) else "EXECUTION_FAILURE"
                result = claim.fail(code)
                # Only the terminal transaction knows whether cancellation won the race.
                try:
                    if result["status"] == "cancelled":
                        audit.write_audit_event(claim.investigation_id, "investigation_cancelled",
                                                status="success",
                                                metadata={"duration_ms": result["duration_ms"]})
                    elif result["error_code"] in audit.ALLOWED_ERROR_CODES:
                        audit.write_audit_event(claim.investigation_id, "investigation_failed",
                                                status="failure", metadata={
                                                    "error_code": result["error_code"],
                                                    "duration_ms": result["duration_ms"],
                                                })
                except Exception:
                    print("Post-commit investigation audit failed.", file=sys.stderr)
        return True


def run_worker(stop: Event, *, poll_interval: float = 2.0, once: bool = False):
    if (type(poll_interval) not in (int, float)
            or not 0.1 <= poll_interval <= 3600):
        raise ValueError("Invalid polling interval.")
    initialize_job_database()
    while not stop.is_set():
        worked = run_once()
        if once:
            return
        if not worked:
            stop.wait(poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Recover and claim at most one job")
    parser.add_argument("--poll-interval", type=float, default=2.0, metavar="SECONDS")
    args = parser.parse_args()
    stop = Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    try:
        run_worker(stop, poll_interval=args.poll_interval, once=args.once)
    except ValueError:
        parser.error("Polling interval must be between 0.1 and 3600 seconds.")
    except JobError as error:
        print(error.code, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
