"""Nonblocking local process coordination."""

import errno
import os
import time


def try_lock(handle):
    """Lock byte zero on Windows, or the whole file on Unix. Close releases it."""
    handle.seek(0)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise
    return True


def lock_until(handle, deadline):
    """Share a monotonic acquisition deadline with the caller's thread lock."""
    while not try_lock(handle):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        time.sleep(min(left, 0.01))
    if time.monotonic() >= deadline:
        raise TimeoutError
