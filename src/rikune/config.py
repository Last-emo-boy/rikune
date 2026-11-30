"""Runtime configuration for Rikune v2."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path


def _default_home() -> Path:
    env = os.environ.get("RIKUNE_HOME")
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".rikune").resolve()


def _detect_ghidra_headless() -> Path | None:
    explicit = os.environ.get("GHIDRA_HEADLESS")
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file():
            return candidate.resolve()

    ghidra_home = os.environ.get("GHIDRA_HOME")
    if ghidra_home:
        for name in ("analyzeHeadless", "analyzeHeadless.bat"):
            candidate = Path(ghidra_home).expanduser() / "support" / name
            if candidate.is_file():
                return candidate.resolve()

    found = shutil.which("analyzeHeadless")
    return Path(found).resolve() if found else None


@dataclass(frozen=True)
class RikuneConfig:
    """Immutable configuration object injected across all Rikune services."""

    home: Path = field(default_factory=_default_home)
    rizin_bin: str | None = field(
        default_factory=lambda: os.environ.get("RIKUNE_RIZIN_BIN") or shutil.which("rizin")
    )
    ghidra_headless: Path | None = field(default_factory=_detect_ghidra_headless)
    bridge_url: str | None = field(default_factory=lambda: os.environ.get("RIKUNE_BRIDGE_URL") or None)
    bridge_api_key: str | None = field(
        default_factory=lambda: os.environ.get("RIKUNE_BRIDGE_API_KEY") or None
    )
    rules_dir: Path | None = field(default_factory=lambda: _default_rules_dir())
    max_inline_chars: int = field(
        default_factory=lambda: int(os.environ.get("RIKUNE_MAX_INLINE_CHARS", "24000"))
    )
    max_workers: int = field(
        default_factory=lambda: int(os.environ.get("RIKUNE_MAX_WORKERS", "2"))
    )
    command_timeout_s: int = field(
        default_factory=lambda: int(os.environ.get("RIKUNE_COMMAND_TIMEOUT_S", "180"))
    )

    @property
    def db_path(self) -> Path:
        return self.home / "rikune.sqlite"

    @property
    def samples_dir(self) -> Path:
        return self.home / "samples"

    @property
    def artifacts_dir(self) -> Path:
        return self.home / "artifacts"

    @property
    def ghidra_projects_dir(self) -> Path:
        return self.home / "ghidra-projects"

    def ensure_dirs(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.samples_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.ghidra_projects_dir.mkdir(parents=True, exist_ok=True)


def _default_rules_dir() -> Path | None:
    env = os.environ.get("RIKUNE_RULES_DIR")
    if env:
        p = Path(env).expanduser().resolve()
        return p if p.exists() else None
    repo_rules = Path(__file__).resolve().parents[2] / "rules"
    if repo_rules.is_dir():
        return repo_rules
    return None
