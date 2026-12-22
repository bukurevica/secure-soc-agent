"""Supported single-process, loopback-only launch configuration."""

import os

import uvicorn

from src.api import app
from src.deployment import ConfigurationError, external_path
from src.file_lock import try_lock


def main():
    storage = app.state.storage
    options = {}
    if storage and storage.profile == "analyst":
        try:
            cert = external_path(os.environ["ABI_TLS_CERT"])
            key = external_path(os.environ["ABI_TLS_KEY"])
            if cert == key or any(path.is_relative_to(storage.root) for path in (cert, key)):
                raise ValueError
            options.update(ssl_certfile=str(cert), ssl_keyfile=str(key))
        except (KeyError, OSError, ValueError):
            raise ConfigurationError("Invalid TLS configuration.") from None

    def serve():
        try:
            uvicorn.run(app, host="127.0.0.1", port=8000, workers=1, proxy_headers=False,
                        access_log=False, reload=False, **options)
        except (ValueError, OSError):
            raise ConfigurationError("API startup failed.") from None

    if storage is None:
        serve()
        return
    storage.check()
    with (storage.root / ".api.lock").open("r+b") as handle:
        if not try_lock(handle):
            raise ConfigurationError("API process already active.")
        serve()


if __name__ == "__main__":
    main()
