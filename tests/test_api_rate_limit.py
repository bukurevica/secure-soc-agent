import asyncio
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock
from uuid import uuid4

from src.api_auth import Credential, PERMISSIONS, Principal
from src.api_errors import Error, Rejection
from src.api_rate_limit import AnalystIngress, AttemptLimits, MAX_HEADERS, MAX_TARGET


class AttemptTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.a, self.b = (Principal(str(uuid4()), PERMISSIONS) for _ in range(2))
        self.keys = [Credential(p, bytes([i])*32, True) for i, p in enumerate((self.a, self.a, self.b))]
        self.limits = AttemptLimits(self.keys, clock=lambda: self.now)

    def test_exact_windows_and_rotated_credentials(self):
        for action, count in (("submit", 30), ("cancel", 30), ("status", 120)):
            for i in range(count):
                self.limits.charge(self.keys[i % 2].principal, action)
            self.limits.charge(self.b, action)
        for action in ("submit", "cancel", "list", "result", "history", "detail", "metrics"):
            with self.assertRaises(Rejection) as denied:
                self.limits.charge(self.a, action)
            self.assertIs(denied.exception.error, Error.LIMITED)
            self.assertEqual(denied.exception.retry_after, 60)
        self.now += 59.99
        with self.assertRaises(Rejection):
            self.limits.charge(self.a, "submit")
        self.now = 160
        self.limits.charge(self.a, "submit")
        self.assertEqual(len(self.limits.buckets[self.a.principal_id, "submit"]), 1)

    def test_contention_and_restart(self):
        def submit(_):
            try:
                self.limits.charge(self.a, "submit")
                return True
            except Rejection:
                return False

        with ThreadPoolExecutor(20) as pool:
            self.assertEqual(sum(pool.map(submit, range(250))), 30)
        self.now -= 30
        self.assertFalse(submit(0))
        AttemptLimits(self.keys).charge(self.a, "submit")

    def test_unknown_principals_and_failures_cannot_expand_memory(self):
        for _ in range(120):
            self.limits.failed_authentication()
        for _ in range(500):
            with self.assertRaises(Rejection):
                self.limits.failed_authentication()
            with self.assertRaises(Rejection):
                self.limits.charge(Principal(str(uuid4()), PERMISSIONS), "submit")
        self.assertEqual(len(self.limits.buckets), 6)
        self.assertEqual(len(self.limits.failures), 120)
        self.limits.charge(self.a, "submit")
        self.now += 60
        self.limits.failed_authentication()


class IngressTests(unittest.IsolatedAsyncioTestCase):
    async def call(self, guard, path=b"/", query=b"", headers=()):
        send = AsyncMock()
        await guard(dict(type="http", raw_path=path, query_string=query, headers=headers), None, send)
        return send.call_args_list[0].args[0]["status"]

    async def test_exact_size_caps_after_asgi_parsing(self):
        async def ok(scope, receive, send):
            await send({"type": "http.response.start", "headers": [], "status": 200})

        guard = AnalystIngress(ok)
        for extra, status in ((0, 200), (1, 413)):
            self.assertEqual(await self.call(guard, query=b"a"*(MAX_TARGET-2+extra)), status)
            headers = [(b"x", b"v"*(MAX_HEADERS-7+extra))]
            self.assertEqual(await self.call(guard, headers=headers), status)

    async def test_sixteen_inflight_and_release_on_failure_and_cancellation(self):
        entered = 0
        full, release = asyncio.Event(), asyncio.Event()

        async def blocked(scope, receive, send):
            nonlocal entered
            entered += 1
            if entered == 16:
                full.set()
            await release.wait()
            raise RuntimeError("PRIVATE")

        guard = AnalystIngress(blocked)
        tasks = [asyncio.create_task(self.call(guard)) for _ in range(16)]
        await asyncio.wait_for(full.wait(), 2)
        self.assertEqual(await self.call(guard), 503)
        tasks[0].cancel()
        with self.assertRaises(asyncio.CancelledError):
            await tasks[0]
        release.set()
        self.assertEqual(await asyncio.gather(*tasks[1:]), [500]*15)
        self.assertEqual(await self.call(guard), 500)
        self.assertTrue(all(guard.slots.acquire(False) for _ in range(16)))
