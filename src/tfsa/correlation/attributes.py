"""Caminhos de atributo Terraform informados pelas ferramentas (quando informam).

* KICS: sufixo do ``search_key`` (``tipo[rótulo].a.b`` => ``("a", "b")``).
* Checkov: ``check_result.evaluated_keys`` (``"a/b"``, índices ``[0]`` descartados; o pseudo-atributo
  ``resource_type`` é ignorado).
* tfsec e Terrascan: não informam atributo (conjunto vazio = dado indisponível, não "sem atributo").
"""
from __future__ import annotations

import re

from tfsa.model.finding import Finding
from tfsa.model.severity import Tool
from tfsa.normalization.kics import parse_search_key

_INDEX = re.compile(r"^\[\d+\]$")
AttrPath = tuple[str, ...]


def attribute_paths(f: Finding) -> frozenset[AttrPath]:
    if f.tool is Tool.KICS:
        _, _, segs = parse_search_key(f.evidence.get("search_key"))
        return frozenset({tuple(segs)}) if segs else frozenset()
    if f.tool is Tool.CHECKOV:
        result = f.evidence.get("check_result")
        keys = result.get("evaluated_keys") if isinstance(result, dict) else None
        out: set[AttrPath] = set()
        for k in keys or []:
            if not isinstance(k, str):
                continue
            segs = tuple(s for s in k.split("/") if s and not _INDEX.match(s))
            if segs and segs != ("resource_type",):
                out.add(segs)
        return frozenset(out)
    return frozenset()
