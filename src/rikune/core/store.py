"""Minimal 5-table SQLite persistence layer for Rikune v2."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from rikune.core.models import (
    AnnotationRecord,
    ArtifactRecord,
    JobRecord,
    SampleRecord,
    utc_now_iso,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS samples (
    sha256 TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    file_format TEXT NOT NULL,
    arch TEXT NOT NULL,
    bits INTEGER NOT NULL,
    endianness TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    parent_sha256 TEXT,
    derivation_note TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_samples_parent ON samples(parent_sha256);

CREATE TABLE IF NOT EXISTS annotations (
    id TEXT PRIMARY KEY,
    sample_sha256 TEXT NOT NULL,
    address INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_annotations_sample_addr
    ON annotations(sample_sha256, address);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    sample_sha256 TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    path TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_sample ON artifacts(sample_sha256);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    sample_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    result_artifact_id TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_sample ON jobs(sample_sha256);

CREATE TABLE IF NOT EXISTS backend_cache (
    cache_key TEXT PRIMARY KEY,
    sample_sha256 TEXT NOT NULL,
    backend TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backend_cache_sample ON backend_cache(sample_sha256);
"""


class SQLiteStore:
    """Thread-safe SQLite store managing samples, annotations, artifacts, jobs, and backend cache."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Samples
    # ------------------------------------------------------------------

    def upsert_sample(self, record: SampleRecord) -> SampleRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO samples (
                    sha256, filename, size, file_format, arch, bits, endianness,
                    stored_path, parent_sha256, derivation_note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    file_format = excluded.file_format,
                    arch = excluded.arch,
                    bits = excluded.bits,
                    endianness = excluded.endianness,
                    parent_sha256 = COALESCE(samples.parent_sha256, excluded.parent_sha256),
                    derivation_note = COALESCE(samples.derivation_note, excluded.derivation_note)
                """,
                (
                    record.sha256,
                    record.filename,
                    record.size,
                    record.file_format,
                    record.arch,
                    record.bits,
                    record.endianness,
                    record.stored_path,
                    record.parent_sha256,
                    record.derivation_note,
                    record.created_at,
                ),
            )
            self._conn.commit()
        return self.get_sample(record.sha256) or record

    def get_sample(self, sha256_or_prefix: str) -> SampleRecord | None:
        needle = sha256_or_prefix.strip().lower()
        if not needle:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM samples WHERE sha256 = ?", (needle,)
            ).fetchone()
            if row is None and len(needle) >= 6:
                rows = self._conn.execute(
                    "SELECT * FROM samples WHERE sha256 LIKE ? LIMIT 2",
                    (f"{needle}%",),
                ).fetchall()
                if len(rows) == 1:
                    row = rows[0]
            return self._row_to_sample(row) if row else None

    def list_samples(self, limit: int = 50) -> list[SampleRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM samples ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_sample(r) for r in rows]

    def list_children(self, parent_sha256: str) -> list[SampleRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM samples WHERE parent_sha256 = ? ORDER BY created_at ASC",
                (parent_sha256,),
            ).fetchall()
            return [self._row_to_sample(r) for r in rows]

    def delete_sample(self, sha256: str) -> bool:
        with self._lock:
            self._conn.execute("DELETE FROM annotations WHERE sample_sha256 = ?", (sha256,))
            self._conn.execute("DELETE FROM artifacts WHERE sample_sha256 = ?", (sha256,))
            self._conn.execute("DELETE FROM jobs WHERE sample_sha256 = ?", (sha256,))
            self._conn.execute("DELETE FROM backend_cache WHERE sample_sha256 = ?", (sha256,))
            cur = self._conn.execute("DELETE FROM samples WHERE sha256 = ?", (sha256,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_sample(row: sqlite3.Row) -> SampleRecord:
        return SampleRecord(
            sha256=row["sha256"],
            filename=row["filename"],
            size=row["size"],
            file_format=row["file_format"],
            arch=row["arch"],
            bits=row["bits"],
            endianness=row["endianness"],
            stored_path=row["stored_path"],
            parent_sha256=row["parent_sha256"],
            derivation_note=row["derivation_note"],
            created_at=row["created_at"],
        )

    # ------------------------------------------------------------------
    # Annotations (Live Symbol Overlay)
    # ------------------------------------------------------------------

    def add_annotation(self, record: AnnotationRecord) -> AnnotationRecord:
        with self._lock:
            # For renames on the same address, replace the prior rename so latest wins.
            if record.kind == "rename":
                self._conn.execute(
                    "DELETE FROM annotations WHERE sample_sha256 = ? AND address = ? AND kind = 'rename'",
                    (record.sample_sha256, record.address),
                )
            self._conn.execute(
                """
                INSERT INTO annotations (
                    id, sample_sha256, address, kind, value, verified, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.sample_sha256,
                    record.address,
                    record.kind,
                    record.value,
                    1 if record.verified else 0,
                    record.source,
                    record.created_at,
                ),
            )
            self._conn.commit()
        return record

    def list_annotations(
        self,
        sample_sha256: str,
        address: int | None = None,
        kind: str | None = None,
    ) -> list[AnnotationRecord]:
        clauses = ["sample_sha256 = ?"]
        params: list[Any] = [sample_sha256]
        if address is not None:
            clauses.append("address = ?")
            params.append(address)
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        sql = f"SELECT * FROM annotations WHERE {' AND '.join(clauses)} ORDER BY created_at ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [
                AnnotationRecord(
                    id=r["id"],
                    sample_sha256=r["sample_sha256"],
                    address=r["address"],
                    kind=r["kind"],
                    value=r["value"],
                    verified=bool(r["verified"]),
                    source=r["source"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Artifacts
    # ------------------------------------------------------------------

    def add_artifact(self, record: ArtifactRecord) -> ArtifactRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO artifacts (
                    id, sample_sha256, kind, title, mime_type, path, byte_size, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.sample_sha256,
                    record.kind,
                    record.title,
                    record.mime_type,
                    record.path,
                    record.byte_size,
                    record.created_at,
                ),
            )
            self._conn.commit()
        return record

    def get_artifact(self, artifact_id: str) -> ArtifactRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
            ).fetchone()
            if not row:
                return None
            return ArtifactRecord(
                id=row["id"],
                sample_sha256=row["sample_sha256"],
                kind=row["kind"],
                title=row["title"],
                mime_type=row["mime_type"],
                path=row["path"],
                byte_size=row["byte_size"],
                created_at=row["created_at"],
            )

    def list_artifacts(self, sample_sha256: str | None = None, limit: int = 50) -> list[ArtifactRecord]:
        with self._lock:
            if sample_sha256:
                rows = self._conn.execute(
                    "SELECT * FROM artifacts WHERE sample_sha256 = ? ORDER BY created_at DESC LIMIT ?",
                    (sample_sha256, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM artifacts ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                ArtifactRecord(
                    id=r["id"],
                    sample_sha256=r["sample_sha256"],
                    kind=r["kind"],
                    title=r["title"],
                    mime_type=r["mime_type"],
                    path=r["path"],
                    byte_size=r["byte_size"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Jobs
    # ------------------------------------------------------------------

    def create_job(self, record: JobRecord) -> JobRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    id, sample_sha256, kind, status, result_artifact_id,
                    summary_json, error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.id,
                    record.sample_sha256,
                    record.kind,
                    record.status,
                    record.result_artifact_id,
                    json.dumps(record.summary),
                    record.error,
                    record.created_at,
                    record.updated_at,
                ),
            )
            self._conn.commit()
        return record

    def update_job(
        self,
        job_id: str,
        *,
        status: str,
        result_artifact_id: str | None = None,
        summary: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> JobRecord | None:
        now = utc_now_iso()
        with self._lock:
            current = self.get_job(job_id)
            if current is None:
                return None
            self._conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    result_artifact_id = ?,
                    summary_json = ?,
                    error = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    result_artifact_id if result_artifact_id is not None else current.result_artifact_id,
                    json.dumps(summary if summary is not None else current.summary),
                    error if error is not None else current.error,
                    now,
                    job_id,
                ),
            )
            self._conn.commit()
            return self.get_job(job_id)

    def get_job(self, job_id: str) -> JobRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            return JobRecord(
                id=row["id"],
                sample_sha256=row["sample_sha256"],
                kind=row["kind"],
                status=row["status"],
                result_artifact_id=row["result_artifact_id"],
                summary=json.loads(row["summary_json"] or "{}"),
                error=row["error"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            )

    def list_jobs(self, sample_sha256: str | None = None, limit: int = 30) -> list[JobRecord]:
        with self._lock:
            if sample_sha256:
                rows = self._conn.execute(
                    "SELECT * FROM jobs WHERE sample_sha256 = ? ORDER BY created_at DESC LIMIT ?",
                    (sample_sha256, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                JobRecord(
                    id=r["id"],
                    sample_sha256=r["sample_sha256"],
                    kind=r["kind"],
                    status=r["status"],
                    result_artifact_id=r["result_artifact_id"],
                    summary=json.loads(r["summary_json"] or "{}"),
                    error=r["error"],
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]

    # ------------------------------------------------------------------
    # Backend Cache
    # ------------------------------------------------------------------

    @staticmethod
    def _make_cache_key(sample_sha256: str, backend: str, kind: str, target: str = "") -> str:
        return f"{sample_sha256}:{backend}:{kind}:{target}"

    def get_cached(
        self,
        sample_sha256: str,
        backend: str,
        kind: str,
        target: str = "",
    ) -> Any | None:
        key = self._make_cache_key(sample_sha256, backend, kind, target)
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM backend_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            try:
                return json.loads(row["payload_json"])
            except json.JSONDecodeError:
                return None

    def set_cached(
        self,
        sample_sha256: str,
        backend: str,
        kind: str,
        payload: Any,
        target: str = "",
    ) -> None:
        key = self._make_cache_key(sample_sha256, backend, kind, target)
        now = utc_now_iso()
        payload_json = json.dumps(payload)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO backend_cache (
                    cache_key, sample_sha256, backend, kind, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at
                """,
                (key, sample_sha256, backend, kind, payload_json, now),
            )
            self._conn.commit()

    def clear_cache(self, sample_sha256: str | None = None) -> int:
        with self._lock:
            if sample_sha256 is not None:
                cur = self._conn.execute(
                    "DELETE FROM backend_cache WHERE sample_sha256 = ?",
                    (sample_sha256,),
                )
            else:
                cur = self._conn.execute("DELETE FROM backend_cache")
            self._conn.commit()
            return cur.rowcount
