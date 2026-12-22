"""Synthetic registry and ASGI dependency checks without a protected endpoint."""

import hashlib
import json
import os
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException, Request
from fastapi.testclient import TestClient

from src import api_auth, api_server
from src.api import create_app
from src.deployment import ConfigurationError, provision_storage


def synthetic(index):
    # Predictable, test-only inputs. No production tokens.
    return hashlib.sha256(f"fixture-{index}".encode()).hexdigest()


def verifier(index, enabled=True):
    digest = hashlib.sha256(b"abi-job-credential-v1\x00" + synthetic(index).encode()).hexdigest()
    return {"sha256": digest, "enabled": enabled}


class IdentityTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = base / "analyst"
        self.root.mkdir(mode=0o700)
        provision_storage("analyst", self.root)
        self.registry = base / "registry.json"
        self.entry = dict(principal_id=str(uuid4()), permissions=["jobs:read", "jobs:submit"],
                          enabled=True, credentials=[verifier(1), verifier(2)])
        self.save([self.entry])
        self.enterContext(patch.dict(os.environ, {
            "ABI_API_PROFILE": "analyst", "ABI_STORAGE_ROOT": str(self.root),
            "ABI_PRINCIPALS_FILE": str(self.registry),
        }))
        for name in ("ABI_ALERT_WRITES", "ABI_ALERT_WRITE_TOKEN", "ABI_TLS_KEY", "ABI_TLS_CERT"):
            os.environ.pop(name, None)

    def save(self, entries):
        self.registry.write_text(json.dumps({"principals": entries}), encoding="utf-8")
        self.registry.chmod(0o600)

    def request(self, app, *headers):
        return Request({
            "type": "http", "app": app, "scheme": "https", "server": ("127.0.0.1", 8000),
            "client": ("127.0.0.1", 1234), "headers": [
                (b"host", b"127.0.0.1:8000"),
                *((b"authorization", value.encode("ascii")) for value in headers),
            ],
        })

    def denied(self, app, *headers):
        with self.assertRaises(HTTPException) as error:
            api_auth.authenticate(self.request(app, *headers))
        self.assertEqual(error.exception.status_code, 401)
        self.assertEqual(error.exception.detail, "Authorization required.")
        self.assertEqual(error.exception.headers, {"WWW-Authenticate": "Bearer"})

    def test_permissions_and_fixed_identity(self):
        other = dict(self.entry, principal_id=str(uuid4()), permissions=["jobs:read"],
                     credentials=[verifier(3)])
        self.save([self.entry, other])
        app = create_app()
        read = api_auth.require_permission("jobs:read")
        request = self.request(app, "bEARer " + synthetic(3))
        request.scope["headers"].append((b"x-role", b"admin"))
        principal = read(request)
        self.assertEqual(principal.principal_id, other["principal_id"])
        with self.assertRaises(FrozenInstanceError):
            principal.permissions = frozenset()
        with self.assertRaises(HTTPException) as error:
            api_auth.require_permission("jobs:submit")(request)
        self.assertEqual(error.exception.status_code, 403)
        with self.assertRaises(ConfigurationError):
            api_auth.require_permission("jobs:admin")
        self.assertNotIn(verifier(1)["sha256"], repr(app.state.credentials))

    def test_rotation_and_revocation_require_reload(self):
        app = create_app()
        old, new = ("Bearer " + synthetic(i) for i in (1, 2))
        identify = api_auth.require_permission("jobs:submit")
        self.assertEqual(identify(self.request(app, old)), identify(self.request(app, new)))
        self.entry["credentials"][0]["enabled"] = False
        self.save([self.entry])
        updated = create_app()
        self.denied(updated, old)
        self.assertEqual(identify(self.request(app, old)), identify(self.request(updated, new)))
        self.entry["enabled"] = False
        self.save([self.entry])
        self.denied(create_app(), new)

    def test_unassigned_permissions_and_removed_verifier(self):
        self.entry.update(permissions=[], credentials=[verifier(2)])
        self.save([self.entry])
        app = create_app()
        self.denied(app, "Bearer " + synthetic(1))
        for permission in api_auth.PERMISSIONS:
            with self.assertRaises(HTTPException) as error:
                api_auth.require_permission(permission)(self.request(app, "Bearer " + synthetic(2)))
            self.assertEqual(error.exception.status_code, 403)
        inside = self.root / "registry.json"
        inside.write_bytes(self.registry.read_bytes())
        inside.chmod(0o600)
        with patch.dict(os.environ, ABI_PRINCIPALS_FILE=str(inside)):
            with self.assertRaises(ConfigurationError):
                create_app()

    def test_missing_duplicate_or_invalid_authorization(self):
        app = create_app()
        valid = "Bearer " + synthetic(1)
        for values in ((), (valid, valid), ("",), ("Bearer",), (valid.upper(),),
                       ("Basic " + synthetic(1),), (valid + " ",), (valid + ", " + valid,),
                       (valid + "\n",), ("Bearer " + synthetic(3),)):
            self.denied(app, *values)
        with patch.object(api_auth.hmac, "compare_digest", wraps=api_auth.hmac.compare_digest) as compare:
            api_auth.authenticate(self.request(app, valid))
            self.assertEqual(compare.call_count, 2)

    def test_reject_invalid_registry_and_reuse_even_if_disabled(self):
        ident = self.entry["principal_id"]
        invalid = [
            [], [self.entry] * 65, [None], [dict(self.entry, enabled=1)],
            [dict(self.entry, principal_id=ident.replace("-", ""))],
            [dict(self.entry, principal_id="00000000-0000-0000-0000-000000000000")],
            [dict(self.entry, permissions=["unknown"])],
            [dict(self.entry, permissions=["jobs:read", "jobs:read"])],
            [dict(self.entry, permissions=["results:read"])],
            [dict(self.entry, role="admin")], [dict(self.entry, credentials=[])],
            [dict(self.entry, credentials=[verifier(1)] * 3)],
            [dict(self.entry, credentials=[verifier(1), verifier(1)])],
            [dict(self.entry, credentials=[dict(sha256="PRIVATE", enabled=True)])],
            [self.entry, dict(self.entry, credentials=[verifier(3)])],
            [self.entry, dict(self.entry, principal_id=str(uuid4()), credentials=[verifier(1, False)])],
        ]
        for index, entries in enumerate(invalid):
            with self.subTest(index=index):
                self.save(entries)
                with self.assertRaisesRegex(ConfigurationError, "^Invalid identity configuration[.]$"):
                    create_app()
        for raw in (b'{"principals":[],"principals":[]}', b'\xff', b"PRIVATE", b" " * 65537):
            self.registry.write_bytes(raw)
            with self.assertRaises(ConfigurationError):
                create_app()

    def test_configuration_cannot_fall_back(self):
        for name in ("ABI_PRINCIPALS_FILE", "ABI_STORAGE_ROOT", "ABI_API_PROFILE"):
            with patch.dict(os.environ):
                del os.environ[name]
                with self.assertRaises(ConfigurationError):
                    create_app()
        for name, value in (("ABI_API_PROFILE", ""), ("ABI_API_PROFILE", "unknown"),
                            ("ABI_API_PROFILE", "legacy_demo"), ("ABI_ALERT_WRITES", "0"),
                            ("ABI_ALERT_WRITE_TOKEN", "PRIVATE"), ("ABI_PRINCIPALS_FILE", "missing")):
            with patch.dict(os.environ, {name: value}), self.assertRaises(ConfigurationError):
                create_app()

    def test_health_only_and_transport(self):
        with patch("sqlite3.connect", side_effect=AssertionError):
            app = create_app()
            self.assertEqual(set(app.openapi()["paths"]), {"/api/v1/health"})
            with TestClient(app, base_url="https://127.0.0.1", client=("127.0.0.1", 1234)) as client:
                self.assertEqual(client.get("/api/v1/health").json(), {"status": "ok"})
                for route in ("alerts", "jobs", "investigations", "dashboard/investigations"):
                    self.assertEqual(client.get("/api/v1/" + route).status_code, 404)
                for headers in ({"host": "other"}, {"x-forwarded-for": "127.0.0.1"}):
                    self.assertEqual(client.get("/api/v1/health", headers=headers).status_code, 403)
                self.assertEqual(client.get("http://127.0.0.1/api/v1/health").status_code, 403)
            with patch.dict(os.environ):
                for name in ("ABI_API_PROFILE", "ABI_STORAGE_ROOT", "ABI_PRINCIPALS_FILE"):
                    del os.environ[name]
                with TestClient(create_app()) as client:
                    self.assertEqual(set(client.app.openapi()["paths"]), {"/api/v1/health"})
                    self.assertEqual(client.get("/api/v1/health").status_code, 200)
                    self.assertEqual(client.get("/api/v1/alerts").status_code, 404)

    def test_launch_policy_and_second_process_exclusion(self):
        with patch.object(api_server, "app", create_app()), patch.object(api_server.uvicorn, "run") as run:
            with self.assertRaises(ConfigurationError):
                api_server.main()
            run.assert_not_called()
            for name in ("ABI_TLS_KEY", "ABI_TLS_CERT"):
                path = self.registry.parent / name
                path.write_text("test only")
                path.chmod(0o600)
                os.environ[name] = str(path)

            def second(*args, **kwargs):
                with patch.object(api_server.uvicorn, "run") as duplicate:
                    with self.assertRaises(ConfigurationError):
                        api_server.main()
                    duplicate.assert_not_called()

            run.side_effect = second
            api_server.main()
            self.assertEqual(run.call_args.kwargs, dict(
                host="127.0.0.1", port=8000, workers=1, proxy_headers=False,
                reload=False, access_log=False, ssl_keyfile=os.environ["ABI_TLS_KEY"],
                ssl_certfile=os.environ["ABI_TLS_CERT"],
            ))

    def test_import_is_independent_of_storage_connections_and_inference(self):
        subprocess.run([sys.executable, "-B", "-c", """
import sys
from unittest.mock import patch
with patch("sqlite3.connect", side_effect=AssertionError):
    from src.api import app
    assert list(app.openapi()["paths"]) == ["/api/v1/health"]
    for module in ("src.job_repository", "src.investigation_agent", "src.investigation_worker",
                   "src.local_model", "ollama", "langchain", "langgraph"):
        assert module not in sys.modules
"""], check=True, timeout=20)
