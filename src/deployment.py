"""Process configuration and filesystem boundaries for local installations."""

import argparse
import os
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("analyst", "legacy_demo")
_MARKER = ".abi-installation"
_STORAGE = ContextVar("storage", default=None)


class ConfigurationError(ValueError):
    """A safe configuration failure without settings or filesystem details."""


def _require(condition):
    if not condition:
        raise ConfigurationError("Invalid deployment configuration.")


def _plain(path: Path, *, directory=False):
    info = path.lstat()
    _require(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    if directory:
        _require(stat.S_ISDIR(info.st_mode))
    else:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return info


def external_path(value: str, *, directory=False) -> Path:
    """Reject links, junctions, noncanonical aliases and repository paths."""
    path = Path(value)
    _require(path.is_absolute() and ".." not in path.parts and not path.drive.startswith("\\"))
    if os.name == "nt":
        _require(all(":" not in part and not part.endswith((" ", "."))
                     for part in path.parts[1:]))
    for parent in path.parents:
        _plain(parent, directory=True)
    info = _plain(path, directory=directory)
    canonical = path.resolve(strict=True)
    _require(path == canonical and not canonical.is_relative_to(PROJECT_ROOT))
    _require(not PROJECT_ROOT.is_relative_to(canonical))
    if os.name == "posix":
        _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    return canonical


def _check_location(root):
    _require(all(not (parent / _MARKER).exists() for parent in root.parents))


def provision_storage(profile: str, root: Path) -> None:
    """Offline provisioning only. Never adopt or relabel an existing installation."""
    _require(profile in PROFILES)
    root = external_path(str(root), directory=True)
    _check_location(root)
    _require(not any(root.iterdir()))
    identity = f"{profile}:{uuid4()}"
    for directory in (root, root / "data", root / "logs"):
        if directory != root:
            directory.mkdir(mode=0o700)
        with (directory / _MARKER).open("x", encoding="ascii") as marker:
            marker.write(identity)
    (root / ".api.lock").touch(exist_ok=False)


def _identity(directory):
    marker = directory / _MARKER
    _require(_plain(marker).st_size <= 64)
    return marker.read_text(encoding="ascii")


@dataclass(frozen=True, slots=True)
class Storage:
    profile: str
    root: Path
    identity: str

    def check(self):
        root = external_path(str(self.root), directory=True)
        _check_location(root)
        _require(_identity(root) == self.identity)
        _plain(root / ".api.lock")
        for directory in (root / "data", root / "logs"):
            external_path(str(directory), directory=True)
            _require(not directory.is_mount() and _identity(directory) == self.identity)
            # Include all SQLite companions, locks and rotated or future logs.
            for item in directory.iterdir():
                try:
                    _plain(item)
                except FileNotFoundError:
                    # SQLite may remove a transient journal during enumeration.
                    continue

    def file(self, default: Path, area: str) -> Path:
        _require(area in ("data", "logs"))
        self.check()
        directory = self.root / area
        if default.parent == PROJECT_ROOT / area:
            default = directory / default.name
        _require(default.parent == directory)
        try:
            _plain(default)
        except FileNotFoundError:
            pass
        return default


def configured_storage() -> Storage | None:
    profile = os.environ.get("ABI_API_PROFILE")
    if profile is None:
        _require("ABI_STORAGE_ROOT" not in os.environ)
        return None
    _require(profile in PROFILES)
    try:
        root = external_path(os.environ["ABI_STORAGE_ROOT"], directory=True)
        identity = _identity(root)
        _require(identity == f"{profile}:{UUID(identity.split(':', 1)[1], version=4)}")
        storage = Storage(profile, root, identity)
        storage.check()
        return storage
    except (KeyError, IndexError, OSError, RuntimeError, ValueError):
        raise ConfigurationError("Invalid deployment storage.") from None


@contextmanager
def bind_storage(storage: Storage | None):
    """Pin the configured installation across async and worker-thread boundaries."""
    token = _STORAGE.set(storage)
    try:
        yield
    finally:
        _STORAGE.reset(token)


def current_storage() -> Storage | None:
    """HTTP requests use the application binding. CLI processes use their settings."""
    return _STORAGE.get() or configured_storage()


def runtime_path(default: Path, area="data") -> Path:
    storage = current_storage()
    if storage is None:
        return default
    return storage.file(default, area)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mark an empty private installation directory.")
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        provision_storage(args.profile, args.directory)
    except (OSError, ValueError):
        parser.error("Cannot provision storage. Check the empty private directory.")
