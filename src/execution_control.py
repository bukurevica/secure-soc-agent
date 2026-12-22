"""Per-investigation cooperative controls shared by concurrent tool handlers."""

from contextvars import ContextVar
from threading import RLock
from time import monotonic_ns

from src.investigation_errors import InvestigationError


MAX_CALLS = 8
MAX_ROUNDS = 4
TIMEOUT_SECONDS = 600

MESSAGES = {
    "INVESTIGATION_CANCELLED": "Investigation cancelled.",
    "INVESTIGATION_DEADLINE_EXCEEDED": "Investigation deadline reached.",
    "TOOL_BUDGET_EXCEEDED": "Investigation tool budget exceeded.",
    "TOOL_DISPATCH_REJECTED": "Invalid tool dispatch.",
    "TOOL_AUDIT_FAILURE": "Required tool audit unavailable.",
    "INVESTIGATION_STORAGE_FAILURE": "Investigation storage unavailable.",
}


class ExecutionStopped(InvestigationError):
    """A latched violation must survive framework and repository translation."""


class ExecutionControl:
    def __init__(self, *, clock=None, cancelled=None):
        self.clock = clock or monotonic_ns
        self.deadline = self.clock() + TIMEOUT_SECONDS * 1_000_000_000
        self.cancelled = cancelled
        self._lock = RLock()
        self._reason = None
        self._rounds = 0
        self._seen = set()
        self._pending = {}
        self._active = set()
        self._sealed = False

    def stop(self, code):
        with self._lock:
            if self._reason is None:
                self._reason = code
            raise ExecutionStopped(self._reason, MESSAGES[self._reason]) from None

    def check(self, *, local=False):
        """Inside a write transaction the caller reads cancellation on that connection."""
        with self._lock:
            if self._reason:
                self.stop(self._reason)
            if not local and self.cancelled and self.cancelled():
                self.stop("INVESTIGATION_CANCELLED")
            if self.clock() >= self.deadline:
                self.stop("INVESTIGATION_DEADLINE_EXCEEDED")

    def before_model(self):
        with self._lock:
            self.check()
            if self._sealed or self._pending or self._active:
                self.stop("TOOL_DISPATCH_REJECTED")

    def reserve(self, calls):
        """Approve the whole batch or none. Never refund an attempt."""
        with self._lock:
            self.before_model()
            if not calls:
                return
            if self._rounds >= MAX_ROUNDS or len(self._seen) + len(calls) > MAX_CALLS:
                self.stop("TOOL_BUDGET_EXCEEDED")
            batch = {}
            for call in calls:
                key = call.get("id")
                if (not isinstance(key, str) or not key.strip()
                        or key in self._seen or key in batch):
                    self.stop("TOOL_DISPATCH_REJECTED")
                batch[key] = (call["name"], len(self._seen) + len(batch) + 1)
            self._pending = batch
            self._seen.update(batch)
            self._rounds += 1

    def consume(self, key, name):
        with self._lock:
            self.check()
            reservation = self._pending.pop(key, None) if isinstance(key, str) else None
            if self._sealed or not reservation or reservation[0] != name:
                self.stop("TOOL_DISPATCH_REJECTED")
            self._active.add(key)
            return reservation[1]

    def finish(self, key):
        with self._lock:
            self._active.remove(key)
            self.check()

    def authorize_result(self, *, local=False):
        with self._lock:
            self.check(local=local)
            if self._active or self._pending or (self._seen and not self._sealed):
                self.stop("TOOL_DISPATCH_REJECTED")

    def seal(self, call_count):
        with self._lock:
            self.before_model()
            if call_count != len(self._seen):
                self.stop("TOOL_DISPATCH_REJECTED")
            self._sealed = True


# Only used to carry trusted run settings through the synchronous agent entry point.
# Middleware captures the actual object before any tool threads are launched.
current_execution = ContextVar("current_execution", default=None)
