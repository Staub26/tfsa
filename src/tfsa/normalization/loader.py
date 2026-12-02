"""Leitura defensiva de relatórios JSON."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_MAX_BYTES = 100 * 1024 * 1024


class ReportParseError(Exception):
    """Relatório ausente, vazio, grande demais, inválido ou com estrutura inesperada."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason  # missing | empty | too_large | invalid_json | unexpected_structure


def load_json_report(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    p = Path(path)
    if not p.is_file():
        raise ReportParseError("missing", f"relatório não encontrado: {p}")
    size = p.stat().st_size
    if size == 0:
        raise ReportParseError("empty", f"relatório vazio: {p}")
    if size > max_bytes:
        raise ReportParseError("too_large", f"relatório excede {max_bytes} bytes: {p} ({size})")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ReportParseError("invalid_json", f"JSON inválido em {p}: {exc}") from exc
