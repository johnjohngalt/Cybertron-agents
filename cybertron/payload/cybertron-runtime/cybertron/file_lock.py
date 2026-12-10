"""Exclusive advisory locks on an open file handle.

POSIX locks with ``fcntl.flock``. The lock belongs to the open file
description, so a second ``open`` of the same path in this process conflicts
even though both calls share a process. ``LOCK_UN`` releases it, and so does
closing the last descriptor, including when the process exits.

Windows has no ``fcntl``. ``msvcrt.locking`` locks one byte at offset 0.
``LK_NBLCK`` is the non-blocking attempt; failure is raised as
``BlockingIOError`` so callers that already treat that error as contention
(the run writer raises ``RunLocked``) keep working. ``LK_LOCK`` is not used:
it gives up after about ten seconds. A blocking wait retries ``LK_NBLCK``
until the byte is acquired. ``LK_UNLCK`` releases it, and closing the handle
or exiting the process does too.

Windows byte-range locks are easy to re-enter from a second handle in the
same process, unlike ``flock``. A process-local table makes that second open
conflict as well, which is what ``RunStore._writer`` relies on when a nested
writer must raise ``RunLocked``.
"""

from __future__ import annotations

import errno
import os
import sys
import time
from contextlib import contextmanager
from typing import IO, Any, Iterator

_POLL_SECONDS = 0.05
_AGAIN = getattr(errno, "EAGAIN", 11)
_FATAL = {errno.EBADF, errno.EINVAL}


@contextmanager
def _region_at_start(handle: IO[Any]) -> Iterator[None]:
    """Point the handle at byte 0 for a Windows range lock, then restore it."""
    handle.flush()
    saved = handle.tell()
    handle.seek(0)
    try:
        yield
    finally:
        handle.seek(saved)


def _lock_key(handle: IO[Any]) -> tuple:
    """Identity of the locked file, stable across two opens of the same path."""
    try:
        info = os.fstat(handle.fileno())
    except OSError:
        info = None
    # Some Windows files report inode 0. Using that would collapse every lock
    # onto one key, so fall back to the normalized path.
    if info is not None and info.st_ino:
        return ("ino", info.st_dev, info.st_ino)
    name = getattr(handle, "name", None)
    if isinstance(name, str) and name:
        return ("path", os.path.normcase(os.path.normpath(os.path.abspath(name))))
    return ("fd", handle.fileno())


if sys.platform == "win32":
    import msvcrt
    import threading

    _held_guard = threading.Lock()
    _held: set[tuple] = set()

    def _lock_region(handle: IO[Any]) -> None:
        with _region_at_start(handle):
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                if exc.errno in _FATAL:
                    raise
                raise BlockingIOError(exc.errno or _AGAIN, "file lock unavailable") from exc

    def _unlock_region(handle: IO[Any]) -> None:
        with _region_at_start(handle):
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

    def _acquire(handle: IO[Any], *, blocking: bool) -> None:
        key = _lock_key(handle)
        while True:
            with _held_guard:
                if key in _held:
                    if not blocking:
                        raise BlockingIOError(_AGAIN, "file lock unavailable")
                else:
                    try:
                        _lock_region(handle)
                    except BlockingIOError:
                        if not blocking:
                            raise
                    else:
                        _held.add(key)
                        return
            time.sleep(_POLL_SECONDS)

    def _release(handle: IO[Any]) -> None:
        # Drop the process-local claim before the OS unlock so another thread
        # observes a real contended byte, not a stale "already held" failure
        # after the byte is free.
        with _held_guard:
            _held.discard(_lock_key(handle))
        try:
            _unlock_region(handle)
        except OSError:
            # Closing the handle releases the byte as well.
            return

else:
    import fcntl

    def _acquire(handle: IO[Any], *, blocking: bool) -> None:
        flags = fcntl.LOCK_EX
        if not blocking:
            flags |= fcntl.LOCK_NB
        fcntl.flock(handle.fileno(), flags)

    def _release(handle: IO[Any]) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def exclusive_lock(handle: IO[Any], *, blocking: bool = True) -> Iterator[None]:
    """Hold an exclusive advisory lock for the lifetime of the ``with`` block.

    ``blocking=False`` raises ``BlockingIOError`` when the lock is already held
    instead of waiting. The handle stays open; the caller chooses the mode.
    """
    _acquire(handle, blocking=blocking)
    try:
        yield
    finally:
        _release(handle)
