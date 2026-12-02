"""Verificações de integridade (arquivos, origem->normalizado, reprodutibilidade, consolidação)."""
from tfsa.integrity.checks import AUTHENTICITY_NOTE, run_integrity

__all__ = ["AUTHENTICITY_NOTE", "run_integrity"]
