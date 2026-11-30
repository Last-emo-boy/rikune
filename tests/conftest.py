"""Shared pytest fixtures including a natively compiled complex_crackme binary."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from rikune.config import RikuneConfig
from rikune.engine import RikuneEngine

CRACKME_SRC = Path(__file__).resolve().parent / "fixtures" / "crackmes" / "complex_crackme.c"


@pytest.fixture(scope="session")
def compiled_crackme(tmp_path_factory: pytest.TempPathFactory) -> Path:
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        pytest.skip("C compiler not available to build crackme fixture")
    out_dir = tmp_path_factory.mktemp("crackme_bin")
    out_bin = out_dir / "complex_crackme"
    subprocess.run([cc, "-O1", "-o", str(out_bin), str(CRACKME_SRC)], check=True)
    return out_bin


@pytest.fixture
def engine(tmp_path: Path) -> RikuneEngine:
    cfg = RikuneConfig(home=tmp_path / "rikune_home")
    eng = RikuneEngine(cfg)
    yield eng
    eng.close()
