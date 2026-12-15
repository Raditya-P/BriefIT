"""Runtime configuration for BriefIT (strictly local-first, zero cloud egress by default)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_float(key: str, default: float) -> float:
    raw = os.environ.get(key)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(key: str, default: int) -> int:
    raw = os.environ.get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    vault_root: Path
    host: str = "127.0.0.1"
    port: int = 8000
    abstain_threshold: float = 0.55
    top_k: int = 5
    max_upload_mb: int = 25
    max_query_chars: int = 500
    rate_limit_per_min: int = 120
    # "extractive" (default, 100% offline) or "ollama" (loopback-only)
    synthesis_mode: str = "extractive"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "briefit.db"

    @property
    def uploads_dir(self) -> Path:
        return self.vault_root / "uploads"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.vault_root.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)


def load_settings(
    data_dir: str | Path | None = None,
    vault_root: str | Path | None = None,
) -> Settings:
    base_data = Path(data_dir or os.environ.get("BRIEFIT_DATA_DIR", "vault/data")).resolve()
    base_vault = Path(vault_root or os.environ.get("BRIEFIT_VAULT_ROOT", "vault/docs")).resolve()
    mode = os.environ.get("BRIEFIT_SYNTHESIS_MODE", "extractive").strip().lower()
    if mode not in ("extractive", "ollama"):
        mode = "extractive"
    return Settings(
        data_dir=base_data,
        vault_root=base_vault,
        host=os.environ.get("BRIEFIT_HOST", "127.0.0.1"),
        port=_env_int("BRIEFIT_PORT", 8000),
        abstain_threshold=_env_float("BRIEFIT_ABSTAIN_THRESHOLD", 0.55),
        top_k=_env_int("BRIEFIT_TOP_K", 5),
        max_upload_mb=_env_int("BRIEFIT_MAX_UPLOAD_MB", 25),
        max_query_chars=_env_int("BRIEFIT_MAX_QUERY_CHARS", 500),
        rate_limit_per_min=_env_int("BRIEFIT_RATE_LIMIT_PER_MIN", 120),
        synthesis_mode=mode,
        ollama_url=os.environ.get("BRIEFIT_OLLAMA_URL", "http://127.0.0.1:11434"),
        ollama_model=os.environ.get("BRIEFIT_OLLAMA_MODEL", "qwen2.5:3b"),
    )
