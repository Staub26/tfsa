"""Orquestra as verificações e devolve ``IntegrityReport``.

Um hash SHA-256 prova que o CONTEÚDO de um arquivo é idêntico ao do hash registrado (integridade).
NÃO prova autenticidade/origem: quem altera o arquivo e o manifesto juntos não é detectado.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from tfsa.correlation.relations import finding_relations
from tfsa.integrity.consolidation import group_failures, partition_failures, separation_failures
from tfsa.integrity.source import declared_total, diagnostic_mismatches, source_mismatches
from tfsa.model.consolidated import ConsolidatedFinding, PairLink
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.report import IntegrityCheck, IntegrityReport, Metric
from tfsa.model.run import AnalyzerId
from tfsa.model.severity import Tool
from tfsa.pipeline import LoadedTarget, sha256_file

AUTHENTICITY_NOTE = (
    "Os hashes SHA-256 verificam a INTEGRIDADE do conteúdo (o arquivo é idêntico ao registrado no manifesto), "
    "não a AUTENTICIDADE ou a origem: quem puder alterar um arquivo e o manifesto simultaneamente não é detectado. "
    "Para autenticidade seria necessária assinatura digital ou guarda externa do hash do manifesto (não implementado)."
)
MAX_FAILS = 20


def _check(cid: str, desc: str, checked: int, fails: list[str], notes: str | None = None) -> IntegrityCheck:
    return IntegrityCheck(id=cid, description=desc, status="failed" if fails else "passed", n_checked=checked, n_failed=len(fails), failures=fails[:MAX_FAILS], notes=notes)


def _skip(cid: str, desc: str, status: str, notes: str) -> IntegrityCheck:
    return IntegrityCheck(id=cid, description=desc, status=status, notes=notes)


def run_integrity(lt: LoadedTarget, findings: list[Finding], groups: list[ConsolidatedFinding], links: list[PairLink],
                  diagnostics: list[ConfigDiagnostic], metrics: list[Metric]) -> IntegrityReport:
    run_dir = lt.run_dir
    checks: list[IntegrityCheck] = []

    # 1. hashes dos relatórios originais
    fails, n = [], 0
    for t in lt.tools:
        for rf in t.record.report_files:
            n += 1
            p = run_dir / rf.path
            if not p.is_file():
                fails.append(f"ausente: {rf.path}")
            elif p.stat().st_size != rf.size_bytes:
                fails.append(f"tamanho difere: {rf.path} ({p.stat().st_size} != {rf.size_bytes})")
            elif sha256_file(p) != rf.sha256:
                fails.append(f"SHA-256 difere: {rf.path}")
    d1 = "Relatórios originais preservados: existência, tamanho e SHA-256 conferem com o manifesto"
    checks.append(_check("raw_report_hashes", d1, n, fails) if n else _skip("raw_report_hashes", d1, "not_applicable", "nenhum relatório original registrado"))

    # 2. arquivos Terraform analisados
    d2 = "Arquivos .tf analisados continuam idênticos aos do manifesto (SHA-256)"
    tinfo, cur = lt.target, Path(lt.target.path)
    if not tinfo.terraform_files:
        checks.append(_skip("terraform_files_unchanged", d2, "not_applicable", "manifesto sem lista de arquivos"))
    elif not cur.is_dir():
        checks.append(_skip("terraform_files_unchanged", d2, "not_checked", f"diretório do alvo não encontrado neste ambiente: {tinfo.path}"))
    else:
        fails = []
        for f in tinfo.terraform_files:
            p = cur / f["path"]
            if not p.is_file():
                fails.append(f"ausente: {f['path']}")
            elif sha256_file(p) != f["sha256"]:
                fails.append(f"alterado desde a análise: {f['path']}")
        checks.append(_check("terraform_files_unchanged", d2, len(tinfo.terraform_files), fails))

    ok_tools = [t for t in lt.tools if t.record.status.is_ok]
    # 3. contagens: manifesto x relatório bruto re-normalizado
    fails, n = [], 0
    for t in ok_tools:
        n += 1
        name = t.record.analyzer.value
        if t.load_error:
            fails.append(f"{name}: {t.load_error}")
            continue
        sec = t.record.analyzer.is_security_tool
        got, want = (len(t.findings), t.record.n_findings) if sec else (len(t.diagnostics), t.record.n_diagnostics)
        if want != got:
            fails.append(f"{name}: manifesto={want} re-normalizado={got}")
        if t.record.n_source_records is not None and t.source_records is not None and t.record.n_source_records != t.source_records:
            fails.append(f"{name}: registros de origem manifesto={t.record.n_source_records} relatório={t.source_records}")
        if t.source_records is not None and len(t.findings) + len(t.skipped) + len(t.diagnostics) != t.source_records:
            fails.append(f"{name}: achados+ignorados != registros de origem")
    d3 = "Contagens do manifesto == relatório bruto re-normalizado; achados + ignorados == registros de origem"
    checks.append(_check("counts_manifest_vs_source", d3, n, fails) if n else _skip("counts_manifest_vs_source", d3, "not_applicable", "nenhuma ferramenta OK"))

    # 4. totais declarados pela própria ferramenta
    fails, n, na = [], 0, []
    for t in ok_tools:
        if t.raw_doc is None or not t.record.analyzer.is_security_tool:
            continue
        d = declared_total(Tool(t.record.analyzer.value), t.raw_doc)
        if d is None:
            na.append(t.record.analyzer.value)
            continue
        n += 1
        if d != t.source_records:
            fails.append(f"{t.record.analyzer.value}: ferramenta declara {d}, registros lidos {t.source_records}")
    d4 = "Total de registros lido == total declarado pela própria ferramenta no relatório"
    note4 = f"sem total declarado verificável: {', '.join(na)}" if na else None
    checks.append(_check("tool_declared_totals", d4, n, fails, note4) if n else _skip("tool_declared_totals", d4, "not_applicable", note4 or "nenhuma ferramenta com total declarado"))

    # 5. rastreabilidade origem -> normalizado
    fails, n = [], 0
    for t in ok_tools:
        if t.raw_doc is None:
            continue
        for f in t.findings:
            n += 1
            fails += [f"{f.finding_id}: {m}" for m in source_mismatches(f, t.raw_doc)]
        for d in t.diagnostics:
            n += 1
            fails += [f"{d.diagnostic_id}: {m}" for m in diagnostic_mismatches(d, t.raw_doc)]
    d5 = "Cada registro normalizado confere, campo a campo, com o registro original apontado por JSON Pointer"
    checks.append(_check("source_traceability", d5, n, fails) if n else _skip("source_traceability", d5, "not_applicable", "sem registros"))

    # 6. normalized.json (escrito no scan) == re-normalização atual
    fails, n, miss = [], 0, []
    for t in ok_tools:
        if t.normalized_json is None:
            miss.append(t.record.analyzer.value)
            continue
        n += 1
        a = {x["finding_id"]: {k: v for k, v in x.items() if k != "executed_at"} for x in t.normalized_json.get("findings", [])}
        b = {f.finding_id: {k: v for k, v in f.model_dump(mode="json").items() if k != "executed_at"} for f in t.findings}
        ad = {x["diagnostic_id"]: x for x in t.normalized_json.get("diagnostics", [])}
        bd = {d.diagnostic_id: d.model_dump(mode="json") for d in t.diagnostics}
        if a != b or ad != bd:
            fails.append(f"{t.record.analyzer.value}: normalized.json difere da re-normalização do relatório bruto ({len(a)}+{len(ad)} x {len(b)}+{len(bd)} registros; a versão do normalizador pode ter mudado)")
    d6 = "normalized.json do scan == re-normalização determinística do relatório bruto"
    note6 = f"sem normalized.json: {', '.join(miss)}" if miss else None
    checks.append(_check("normalization_reproducible", d6, n, fails, note6) if n else _skip("normalization_reproducible", d6, "not_checked", note6 or "sem ferramentas OK"))

    # 7-9. consolidação
    checks.append(_check("partition", "Todo achado bruto aparece em exatamente um grupo consolidado (nenhum descartado ou duplicado)", len(findings), partition_failures(findings, groups)))
    checks.append(_check("group_consistency", "Grupos e vínculos consistentes (ferramentas, severidades por ferramenta, referências)", len(groups) + len(links), group_failures(findings, groups, links)))
    sep = separation_failures(findings, diagnostics)
    val = next((t for t in lt.tools if t.record.analyzer is AnalyzerId.TERRAFORM_VALIDATE), None)
    if val is not None and val.record.status.is_ok and val.record.n_findings not in (None, 0):
        sep.append("registro do Terraform Validate declara achados de segurança")
    checks.append(_check("diagnostics_separated", "Diagnósticos do Terraform Validate separados dos achados de segurança", len(findings) + len(diagnostics), sep))

    # 10. identidades das métricas
    mfail: list[str] = []
    for m in metrics:
        if m.id not in ("exclusive_findings_by_tool", "severity_distribution_by_tool"):
            continue
        key = "class" if m.id == "exclusive_findings_by_tool" else "severity"
        per: Counter[str] = Counter()
        den: dict[str, int] = {}
        for v in m.values:
            if v.value is not None and key in v.key:
                per[v.key["tool"]] += int(v.value)
                den[v.key["tool"]] = int(v.denominator or 0)
        mfail += [f"{m.id}/{t}: soma {s} != N_t {den[t]}" for t, s in per.items() if s != den[t]]
    checks.append(_check("metric_partitions", "Identidades das métricas: Σ classes == N_t e Σ severidades == N_t", len(metrics), mfail))

    overall = "failed" if any(c.status == "failed" for c in checks) else ("passed_with_unchecked" if any(c.status == "not_checked" for c in checks) else "passed")
    return IntegrityReport(overall=overall, checks=checks, authenticity_note=AUTHENTICITY_NOTE)
