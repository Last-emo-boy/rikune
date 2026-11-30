"""Unit tests for core workspace, lineage, store, response guard, and async jobs."""

from __future__ import annotations

from pathlib import Path

from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine


def test_sample_open_lineage_and_delete(engine: RikuneEngine, tmp_path: Path) -> None:
    raw = tmp_path / "outer.bin"
    raw.write_bytes(b"MZ" + b"\x00" * 64 + b"hello-outer")

    parent = engine.open_sample(raw)
    assert parent.size == len(raw.read_bytes())
    assert engine.workspace.resolve(parent.sha256[:10]).sha256 == parent.sha256

    child = engine.derive_sample(
        parent.sha256,
        data=b"\x7fELF" + b"\x00" * 32,
        filename="unpacked_stage2.elf",
        derivation_note="decrypted via unicorn",
    )
    assert child.parent_sha256 == parent.sha256
    assert child.file_format == "elf"

    tree = engine.sample_lineage(child.sha256)
    assert tree.sha256 == parent.sha256
    assert len(tree.children) == 1
    assert tree.children[0].sha256 == child.sha256
    assert tree.children[0].derivation_note == "decrypted via unicorn"

    assert engine.delete_sample(child.sha256) is True
    assert engine.store.get_sample(child.sha256) is None


def test_response_guard_spills_and_paginates(tmp_path: Path) -> None:
    eng = RikuneEngine(RikuneConfig(home=tmp_path / "home", max_inline_chars=200))
    try:
        small = eng.guard.bound_payload({"ok": True}, sample_sha256=None, kind="t", title="small")
        assert small == {"ok": True}

        big = eng.guard.bound_payload(
            {"blob": "A" * 1000}, sample_sha256=None, kind="t", title="big"
        )
        assert big["truncated"] is True
        art_id = big["artifact_id"]

        page1 = eng.read_artifact(art_id, offset=0, limit=300)
        assert page1["returned_chars"] == 300
        assert page1["has_more"] is True

        page2 = eng.read_artifact(art_id, offset=page1["next_offset"], limit=2000)
        assert page2["has_more"] is False
        assert "AAAA" in page2["content"]
    finally:
        eng.close()


def test_job_runner_executes_and_persists_artifact(engine: RikuneEngine) -> None:
    job = engine.jobs.submit(
        sample_sha256="deadbeef",
        kind="unit_test",
        fn=lambda: {"count": 42, "items": [1, 2, 3]},
        summary_builder=lambda r: {"count": r["count"]},
    )
    done = engine.jobs.wait(job.id, timeout=5.0)
    assert done is not None
    assert done.status == "completed"
    assert done.summary == {"count": 42}
    assert done.result_artifact_id is not None

    art = engine.read_artifact(done.result_artifact_id)
    assert '"count": 42' in art["content"]
