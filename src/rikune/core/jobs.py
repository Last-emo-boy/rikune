"""Lightweight background job runner backed by ThreadPoolExecutor + SQLite."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

from rikune.core.guard import ResponseGuard
from rikune.core.models import JobRecord
from rikune.core.store import SQLiteStore


class JobRunner:
    """Runs long-running analysis tasks (e.g., Ghidra headless, symbolic solve) asynchronously."""

    def __init__(self, store: SQLiteStore, guard: ResponseGuard, max_workers: int = 2) -> None:
        self.store = store
        self.guard = guard
        self._executor = ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="rikune-job")
        self._futures: dict[str, Future[Any]] = {}

    def submit(
        self,
        *,
        sample_sha256: str,
        kind: str,
        fn: Callable[[], dict[str, Any]],
        summary_builder: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> JobRecord:
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        job = JobRecord(id=job_id, sample_sha256=sample_sha256, kind=kind, status="pending")
        self.store.create_job(job)

        def _run() -> None:
            self.store.update_job(job_id, status="running")
            try:
                result = fn()
                artifact = self.guard.save_artifact(
                    sample_sha256=sample_sha256,
                    kind=f"job_{kind}",
                    title=f"Job {job_id} ({kind})",
                    content=result,
                )
                summary = summary_builder(result) if summary_builder else {"keys": list(result.keys())}
                self.store.update_job(
                    job_id,
                    status="completed",
                    result_artifact_id=artifact.id,
                    summary=summary,
                )
            except Exception as exc:  # noqa: BLE001
                self.store.update_job(job_id, status="failed", error=f"{type(exc).__name__}: {exc}")

        self._futures[job_id] = self._executor.submit(_run)
        return self.store.get_job(job_id) or job

    def wait(self, job_id: str, timeout: float | None = None) -> JobRecord | None:
        fut = self._futures.get(job_id)
        if fut is not None:
            fut.result(timeout=timeout)
        return self.store.get_job(job_id)

    def shutdown(self, wait: bool = False) -> None:
        self._executor.shutdown(wait=wait)
