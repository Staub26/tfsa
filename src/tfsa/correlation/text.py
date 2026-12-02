"""Tokenização determinística para a evidência temática (heurística documentada em docs/correlation.md)."""
from __future__ import annotations

import re

from tfsa.config import CorrelationConfig

_TOKEN = re.compile(r"[a-z0-9]+")
# Palavras funcionais do inglês (lista mínima e fixa); palavras de domínio genéricas ficam em CorrelationConfig.generic_tokens.
BUILTIN_STOPWORDS = frozenset(
    "a an and are as at be been by can could do does for from has have if in into is it its not of on or "
    "over per than that the their then these this those to under via was were when which will with without would you your all any may must".split()
)


def stem(token: str, prefix_len: int) -> str:
    return token[:prefix_len] if len(token) > prefix_len else token


def stopword_set(cfg: CorrelationConfig) -> frozenset[str]:
    return BUILTIN_STOPWORDS | {w.lower() for w in cfg.generic_tokens} | {w.lower() for w in cfg.extra_stopwords}


def tokens(text: str | None, cfg: CorrelationConfig) -> frozenset[str]:
    """Radicais dos tokens informativos de ``text`` (sublinhado e hífen separam palavras)."""
    if not text:
        return frozenset()
    stops = stopword_set(cfg)
    out = set()
    for t in _TOKEN.findall(text.lower()):
        if len(t) < cfg.min_token_length or t.isdigit() or t in stops:
            continue
        out.add(stem(t, cfg.stem_prefix_len))
    return frozenset(out)


def context_tokens(resource: str | None, cfg: CorrelationConfig) -> frozenset[str]:
    """Radicais do tipo/rótulo do recurso: aparecem em quase todo texto sobre ele e não discriminam."""
    if not resource:
        return frozenset()
    return frozenset(stem(t, cfg.stem_prefix_len) for t in _TOKEN.findall(resource.lower()) if len(t) >= cfg.min_token_length)
