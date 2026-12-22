"""Process-local HTTP controls. ASGI sees an already parsed request."""

import math
import time
from collections import deque
from threading import BoundedSemaphore, Lock

from starlette.datastructures import MutableHeaders
from starlette.requests import Request

from src.api_errors import Error, Rejection, error_response, request_id


MAX_TARGET = 8192
MAX_HEADERS = 16384
MAX_IN_FLIGHT = 16
WINDOW = 60
ALLOWANCE = {"submit": 30, "cancel": 30, "read": 120}
READS = frozenset({"list", "status", "result", "history", "detail", "metrics"})


class AttemptLimits:
    """Allocate buckets only from a bounded, validated startup registry."""

    def __init__(self, registry, *, clock=time.monotonic):
        self.clock = clock
        self.lock = Lock()
        self.failures = deque()
        self.buckets = {(key.principal.principal_id, group): deque()
                        for key in registry if key.enabled for group in ALLOWANCE}

    def _charge(self, bucket, maximum):
        with self.lock:
            now = self.clock()
            while bucket and bucket[0] <= now - WINDOW:
                bucket.popleft()
            if len(bucket) >= maximum:
                raise Rejection(Error.LIMITED, retry_after=math.ceil(bucket[0] + WINDOW - now))
            bucket.append(now)

    def failed_authentication(self):
        # Charged only after verification fails. Never lock out a valid credential.
        self._charge(self.failures, 120)

    def charge(self, principal, action):
        group = "read" if action in READS else action
        bucket = self.buckets.get((principal.principal_id, group))
        if bucket is None:
            raise Rejection(Error.DENIED)
        self._charge(bucket, ALLOWANCE[group])


class AnalystIngress:
    """Bound concurrent ASGI work through the last response send, including failures."""

    def __init__(self, app):
        self.app = app
        self.slots = BoundedSemaphore(MAX_IN_FLIGHT)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        correlation = request_id(request)
        if not self.slots.acquire(blocking=False):
            return await error_response(request, Rejection(Error.SERVICE))(scope, receive, send)
        started = False

        async def respond(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = correlation
                headers["Cache-Control"] = "no-store"
            await send(message)

        try:
            query = scope.get("query_string", b"")
            target = len(scope["raw_path"]) + (len(query) + 1 if query else 0)
            headers = sum(len(k) + len(v) + 4 for k, v in scope["headers"]) + 2
            if target > MAX_TARGET or headers > MAX_HEADERS:
                return await error_response(request, Rejection(Error.LARGE))(scope, receive, send)
            await self.app(scope, receive, respond)
        except Exception:
            if started:
                # Uvicorn closes an unfinished response. Do not send a second status
                # or pass a traceback to its exception logger.
                return
            await error_response(request, Rejection(Error.INTERNAL))(scope, receive, send)
        finally:
            self.slots.release()
