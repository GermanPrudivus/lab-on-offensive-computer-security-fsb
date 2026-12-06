"""Single-instance attack lock.

Uses an advisory ``flock`` so a crashed process releases the lock automatically;
no stale-PID guessing. The file also contains the owning PID/run for humans.
"""

from __future__ import annotations

import fcntl
import os
import pathlib

from ..errors import LockError


class AttackLock:
    def __init__(self, path: str) -> None:
        self.path = pathlib.Path(path)
        self._fd: int | None = None
        self.acquired = False

    def acquire(self, run_id: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise LockError(
                f"another attack run holds the lock {self.path}: {exc}"
            ) from exc
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()} {run_id}\n".encode("ascii", "replace"))
        os.fsync(fd)
        self._fd = fd
        self.acquired = True

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            os.close(self._fd)
            self._fd = None
            self.acquired = False
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass


class FakeLock:
    """Test double; ``fail=True`` simulates another active attack."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.acquired = False
        self.released = False

    def acquire(self, run_id: str) -> None:
        if self.fail:
            raise LockError("another attack run holds the lock (fixture)")
        if self.acquired:
            raise LockError("lock already held in this process")
        self.acquired = True

    def release(self) -> None:
        self.acquired = False
        self.released = True
