"""The background worker loop.

Drives the orchestrator on an interval. Runs either as a dedicated process
(``python -m chimera.workers.runner``) or embedded in the API process for
single-node and dev deployments (see the app lifespan). It is deliberately thin
-- all the real logic is in the orchestrator -- and is written to shut down
cleanly on a signal so in-flight leases are not orphaned on deploy.
"""

from __future__ import annotations

import asyncio
import signal

from chimera.core.config import get_settings
from chimera.core.logging import get_logger

log = get_logger(__name__)


class WorkerRunner:
    def __init__(self, container, *, poll_interval: float | None = None, batch_size: int = 8) -> None:
        self._container = container
        self._interval = poll_interval if poll_interval is not None else container.settings.worker_poll_interval_seconds
        self._batch_size = batch_size
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._idle_backoff = 0.0

    def request_stop(self) -> None:
        self._stop.set()

    async def run_forever(self) -> None:
        log.info("worker started", extra={"interval": self._interval, "batch": self._batch_size})
        while not self._stop.is_set():
            try:
                report = await self._container.orchestrator.tick(batch_size=self._batch_size)
                # Adaptive idle backoff: sleep longer when nothing is happening
                # so an idle deployment is not a busy-loop, but react instantly
                # when work appears.
                if report.tasks_processed == 0 and report.scans_advanced == 0:
                    self._idle_backoff = min(self._idle_backoff + self._interval, 5.0)
                else:
                    self._idle_backoff = 0.0
            except Exception:  # noqa: BLE001 - a worker must never die on one bad tick
                log.exception("worker tick failed")
                self._idle_backoff = min(self._idle_backoff + 1.0, 10.0)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._interval + self._idle_backoff)
            except (TimeoutError, asyncio.TimeoutError):
                continue
        log.info("worker stopped")

    def start_background(self) -> asyncio.Task:
        self._task = asyncio.create_task(self.run_forever(), name="chimera-worker")
        return self._task

    async def stop_background(self) -> None:
        self.request_stop()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=15.0)
            except (TimeoutError, asyncio.TimeoutError):
                self._task.cancel()


async def _main() -> None:
    from chimera.application.container import Container

    settings = get_settings()
    container = Container.build(settings)
    runner = WorkerRunner(container)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, runner.request_stop)
        except (NotImplementedError, RuntimeError):  # pragma: no cover - windows
            pass
    try:
        await runner.run_forever()
    finally:
        await container.aclose()


def main() -> None:
    asyncio.run(_main())


if __name__ == "__main__":
    main()
