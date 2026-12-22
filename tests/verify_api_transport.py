"""Optional live loopback checks. Requires the OpenSSL command, no installed trust changes."""

import http.client
import io
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import uvicorn

from src.job_api_schemas import JobSummary
from tests.test_job_api_security import JOB, QUEUED, auth, temporary_installation, with_probe


def handler(command):
    if command.action == "status":
        raise RuntimeError("PRIVATE-DIAGNOSTIC")
    return "created", JobSummary.from_record(QUEUED)


def verify(directory, listener):
    openssl = shutil.which("openssl")
    if not openssl and os.name == "nt":
        openssl = Path(os.environ["ProgramFiles"]) / "Git/usr/bin/openssl.exe"
    if not openssl:
        raise RuntimeError("OpenSSL command required.")
    cert, key = directory / "test.crt", directory / "test.key"
    subprocess.run([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                    "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=30)
    client = ssl.create_default_context(cafile=str(cert))
    with patch.dict(os.environ, temporary_installation(directory)):
        app = with_probe(handler)
    listener.bind(("127.0.0.1", 0))
    address = listener.getsockname()
    server = uvicorn.Server(uvicorn.Config(
        app, host=address[0], port=address[1], proxy_headers=False, access_log=False,
        workers=1, ssl_certfile=str(cert), ssl_keyfile=str(key),
    ))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()

    def call(target, extra=b"", body=b"", method="GET"):
        head = f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        with socket.create_connection(address, timeout=10) as conn:
            with client.wrap_socket(conn, server_hostname="127.0.0.1") as tls:
                tls.sendall(head.encode()+extra+b"\r\n"+body)
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    content = response.read()
                    assert b"PRIVATE" not in content
                    return response.status, response.getheader("X-Request-ID")

    try:
        deadline = time.monotonic()+10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.started
        health = "/api/v1/health"
        code, correlation = call(health)
        assert code == 200 and correlation
        for route in ("jobs", "investigations", "alerts", "dashboard/investigations"):
            assert call("/api/v1/"+route)[0] == 404
        assert call(health+"?"+"a"*(8191-len(health)))[0] == 200
        assert call(health+"?"+"a"*(8192-len(health)))[0] == 413
        large = call(health, b"X-Pad: "+b"a"*16384+b"\r\n")
        assert large[0] in (400, 413)
        print("Oversized headers", large[0], "ASGI correlation present", bool(large[1]))
        headers = ("Authorization: " + auth()["Authorization"] + "\r\n"
                   "Idempotency-Key: test\r\nContent-Type: application/json\r\n").encode()
        path = "/probe/submit/"+JOB
        body = b'{"request":"PRIVATE-PROMPT"}'
        length = f"Content-Length: {len(body)}\r\n".encode()
        assert call(path, length, body, "POST")[0] == 401
        assert call(path, headers+length, body, "POST")[0] == 202
        chunked = b"%x\r\n"%len(body) + body + b"\r\n0\r\n\r\n"
        assert call(path, headers+b"Transfer-Encoding: chunked\r\n", chunked, "POST")[0] == 202
        duplicate = call(path, headers+length*2, body, "POST")
        assert duplicate[0] in (400, 202)
        print("Identical duplicate Content-Length", duplicate[0])
        conflict = call(path, headers+length+b"Content-Length: 2\r\n", body, "POST")
        assert conflict[0] == 400
        print("Conflicting Content-Length", conflict[0], "ASGI correlation present", bool(conflict[1]))
        assert call(path, headers+b"Content-Length: 16385\r\n", method="POST")[0] == 413
        assert call(path, headers+length, body[:1], "POST")[0] == 408
        assert call("/probe/status/"+JOB, headers.split(b"\r\n")[0]+b"\r\n")[0] == 500
        audit = (directory / "private/logs/api-security.jsonl").read_text()
        assert "PRIVATE" not in audit and auth()["Authorization"] not in audit
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


if __name__ == "__main__":
    with TemporaryDirectory() as temp, socket.socket() as listener, redirect_stderr(io.StringIO()) as log:
        verify(Path(temp).resolve(), listener)
    assert "PRIVATE" not in log.getvalue() and auth()["Authorization"] not in log.getvalue()
    print("Verified loopback HTTPS, isolated probes, timeout, errors and log redaction.")
