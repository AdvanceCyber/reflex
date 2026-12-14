"""Heartbeat file of the worker and backup services (spec 1.3, 4.5, 12.3) [REQ-OPS-001].

The Compose healthcheck (``reflex.ops.healthcheck heartbeat``) reads the
file's mtime: at most 30 s old for ``reflex-worker``, 120 s for
``reflex-backup``. A standby worker beats on its own (4.5 step 2: "writes only
its heartbeat"); the active worker beats only while its scheduler ticks, so a
wedged tick turns the container unhealthy instead of hiding behind a timer.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable
from pathlib import Path

from reflex import logs
from reflex.constants import HEARTBEAT_INTERVAL_S

log = logging.getLogger("reflex.heartbeat")


def touch(path: Path) -> bool:
    """Create or refresh ``path``'s mtime; ``False`` (logged) if the file cannot be written."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o640)
        try:
            os.utime(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        logs.log_event(log, "heartbeat_failed", logging.WARNING, error=type(exc).__name__)
        return False
    return True


class Heartbeat:
    """Touch the heartbeat file every ``interval`` seconds while ``alive()`` holds."""

    def __init__(self, path: Path, *, interval: float = HEARTBEAT_INTERVAL_S,
                 alive: Callable[[], bool] | None = None) -> None:
        self.path = path
        self.interval = interval
        self.alive = alive

    def beat(self) -> bool:
        if self.alive is not None and not self.alive():
            return False
        return touch(self.path)

    async def run(self, stop: asyncio.Event) -> None:
        with logs.task("heartbeat"):
            while not stop.is_set():
                self.beat()
                try:
                    await asyncio.wait_for(stop.wait(), self.interval)
                except TimeoutError:
                    pass
