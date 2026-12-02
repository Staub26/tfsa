"""Tipos e utilitários compartilhados pelos normalizadores."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tfsa.model.finding import Finding
from tfsa.model.severity import Tool
from tfsa.normalization.paths import normalize_path


@dataclass
class NormalizationContext:
    target_root: str
    base_dir: str | None = None
    report_file: str | None = None
    tool_version: str | None = None
    run_id: str | None = None
    executed_at: datetime | None = None


@dataclass(frozen=True)
class SkippedRecord:
    pointer: str
    reason: str


@dataclass
class NormalizationResult:
    """Invariante: len(findings) + len(skipped) == source_records."""

    tool: Tool
    findings: list[Finding] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_records: int = 0


def clean(value: Any) -> str | None:
    if isinstance(value, str):
        v = value.strip()
        return v or None
    return None


def prune(d: dict[str, Any]) -> dict[str, Any]:
    """Remove None e strings vazias; preserva 0/False/listas preenchidas."""
    return {k: v for k, v in d.items() if v is not None and v != "" and v != [] and v != {}}


def to_cwe(raw: Any) -> list[str]:
    """Aceita '732', 732, 'CWE-732' ou listas; devolve ['CWE-732']."""
    items = raw if isinstance(raw, list) else [raw]
    out: list[str] = []
    for item in items:
        if item is None or isinstance(item, bool):
            continue
        m = re.fullmatch(r"\s*(?:CWE-)?(\d+)\s*", str(item), flags=re.I)
        if m:
            cwe = f"CWE-{int(m.group(1))}"
            if cwe not in out:
                out.append(cwe)
    return out


def to_line(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n >= 1 else None


def resolve_path(
    raw: Any, ctx: NormalizationContext, warnings: list[str], pointer: str, base_dir: str | None = None
) -> tuple[str | None, str | None]:
    """Devolve (caminho_normalizado, caminho_original). Nunca inventa caminho."""
    original = clean(raw)
    if original is None:
        return None, None
    try:
        res = normalize_path(original, ctx.target_root, base_dir if base_dir is not None else ctx.base_dir)
    except ValueError as exc:
        warnings.append(f"{pointer}: caminho não normalizável ({exc}): {original!r}")
        return None, original
    if not res.inside_target:
        warnings.append(f"{pointer}: arquivo fora do diretório analisado: {res.path}")
    return res.path, original
