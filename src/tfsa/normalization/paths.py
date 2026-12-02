"""Normalização de caminhos de arquivo para comparação entre ferramentas.

Cada ferramenta usa uma convenção distinta (absoluto, relativo à raiz analisada,
relativo ao diretório de execução). O resultado é um caminho POSIX relativo à raiz
analisada quando o arquivo está dentro dela; caso contrário, o caminho absoluto
normalizado, com ``inside_target=False``. Não acessa o sistema de arquivos
(não resolve links simbólicos).
"""
from __future__ import annotations

import posixpath
from typing import NamedTuple


class NormalizedPath(NamedTuple):
    path: str
    inside_target: bool


def normalize_path(raw: str, target_root: str, base_dir: str | None = None) -> NormalizedPath:
    """Normaliza ``raw``.

    * Caminho absoluto: usado como está.
    * Caminho relativo: resolvido contra ``base_dir`` (diretório onde a ferramenta
      rodou); se ``base_dir`` for None, contra ``target_root``.
    """
    if raw is None or not str(raw).strip():
        raise ValueError("caminho vazio")
    root = posixpath.normpath(target_root.replace("\\", "/"))
    if not posixpath.isabs(root):
        raise ValueError("target_root deve ser absoluto")
    s = str(raw).strip().replace("\\", "/")
    if not posixpath.isabs(s):
        base = posixpath.normpath((base_dir or root).replace("\\", "/"))
        if not posixpath.isabs(base):
            raise ValueError("base_dir deve ser absoluto")
        s = posixpath.join(base, s)
    full = posixpath.normpath(s)
    if full == root:
        return NormalizedPath(".", True)
    prefix = root.rstrip("/") + "/"
    if full.startswith(prefix):
        return NormalizedPath(full[len(prefix):], True)
    return NormalizedPath(full, False)
