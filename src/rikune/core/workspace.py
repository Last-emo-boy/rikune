"""SHA-256 content-addressed sample workspace with parent-child lineage."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from rikune.config import RikuneConfig
from rikune.core.models import SampleLineageNode, SampleRecord
from rikune.core.store import SQLiteStore


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def quick_sniff_format(header: bytes) -> str:
    if header.startswith(b"MZ"):
        return "pe"
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"\x00asm"):
        return "wasm"
    if header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        return "macho"
    return "raw"


class SampleWorkspace:
    """Manages immutable sample storage and sample derivation lineage."""

    def __init__(self, config: RikuneConfig, store: SQLiteStore) -> None:
        self.config = config
        self.store = store
        self.config.ensure_dirs()

    def _bucket_path(self, sha256: str) -> Path:
        return self.config.samples_dir / sha256[:2] / sha256

    def open_file(
        self,
        source_path: str | Path,
        *,
        parent_sha256: str | None = None,
        derivation_note: str | None = None,
    ) -> SampleRecord:
        src = Path(source_path).expanduser().resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Sample file not found: {src}")

        sha256 = compute_sha256(src)
        bucket = self._bucket_path(sha256)
        bucket.mkdir(parents=True, exist_ok=True)
        dest = bucket / "sample.bin"
        if not dest.exists():
            shutil.copyfile(src, dest)
            dest.chmod(0o444)

        with dest.open("rb") as fh:
            header = fh.read(16)

        record = SampleRecord(
            sha256=sha256,
            filename=src.name,
            size=dest.stat().st_size,
            file_format=quick_sniff_format(header),
            stored_path=str(dest),
            parent_sha256=parent_sha256,
            derivation_note=derivation_note,
        )
        return self.store.upsert_sample(record)

    def derive_bytes(
        self,
        data: bytes,
        *,
        filename: str,
        parent_sha256: str,
        derivation_note: str,
    ) -> SampleRecord:
        parent = self.store.get_sample(parent_sha256)
        if parent is None:
            raise KeyError(f"Parent sample not found: {parent_sha256}")

        sha256 = compute_sha256_bytes(data)
        bucket = self._bucket_path(sha256)
        bucket.mkdir(parents=True, exist_ok=True)
        dest = bucket / "sample.bin"
        if not dest.exists():
            dest.write_bytes(data)
            dest.chmod(0o444)

        record = SampleRecord(
            sha256=sha256,
            filename=filename,
            size=len(data),
            file_format=quick_sniff_format(data[:16]),
            stored_path=str(dest),
            parent_sha256=parent.sha256,
            derivation_note=derivation_note,
        )
        return self.store.upsert_sample(record)

    def resolve(self, sample_id_or_path: str) -> SampleRecord:
        """Resolve an existing sample by sha256/prefix, or auto-open if a local path is passed."""
        existing = self.store.get_sample(sample_id_or_path)
        if existing is not None:
            return existing
        candidate = Path(sample_id_or_path).expanduser()
        if candidate.is_file():
            return self.open_file(candidate)
        raise KeyError(f"Sample not found by ID or path: {sample_id_or_path}")

    def sample_path(self, sample: SampleRecord) -> Path:
        path = Path(sample.stored_path)
        if not path.is_file():
            raise FileNotFoundError(f"Stored sample missing on disk: {path}")
        return path

    def delete(self, sample_id: str) -> bool:
        sample = self.store.get_sample(sample_id)
        if sample is None:
            return False
        bucket = self._bucket_path(sample.sha256)
        if bucket.exists():
            for child in bucket.rglob("*"):
                if child.is_file():
                    child.chmod(0o644)
            shutil.rmtree(bucket, ignore_errors=True)
        return self.store.delete_sample(sample.sha256)

    def lineage(self, sample_id: str) -> SampleLineageNode:
        """Build the full ancestry-to-descendants tree containing sample_id."""
        sample = self.resolve(sample_id)
        # Walk up to root ancestor while preventing cycles.
        seen: set[str] = {sample.sha256}
        root = sample
        while root.parent_sha256 and root.parent_sha256 not in seen:
            parent = self.store.get_sample(root.parent_sha256)
            if parent is None:
                break
            seen.add(parent.sha256)
            root = parent

        visited: set[str] = set()

        def _build(node: SampleRecord) -> SampleLineageNode:
            visited.add(node.sha256)
            children = [
                _build(child)
                for child in self.store.list_children(node.sha256)
                if child.sha256 not in visited
            ]
            return SampleLineageNode(
                sha256=node.sha256,
                filename=node.filename,
                file_format=node.file_format,
                size=node.size,
                derivation_note=node.derivation_note,
                children=children,
            )

        return _build(root)
