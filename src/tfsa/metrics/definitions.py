"""Definição formal de cada métrica (fonte única para o JSON, o HTML e docs/metrics.md).

Convenções: N_t = nº de achados brutos da ferramenta t; U_t = nº de unidades (N_t menos duplicatas exatas
colapsadas); "ferramentas OK" = ferramentas de SEGURANÇA com estado OK_WITH_FINDINGS ou OK_NO_FINDINGS.
Terraform Validate nunca entra em métricas de segurança. Nenhuma métrica usa 0 para dado ausente.
"""
from __future__ import annotations

from tfsa.model.report import MetricDefinition as D

OK = "ferramentas de segurança com estado OK_*"
NOTE_NO_TRUTH = "Não há gabarito (ground truth); contagens dependem das regras de correlação, que são heurísticas documentadas."

DEFINITIONS: dict[str, tuple[str, D]] = {
    "raw_findings_by_tool": ("Achados brutos por ferramenta", D(
        formula="N_t = |{achados normalizados da ferramenta t}|", numerator="contagem de achados de t", denominator="n/a (contagem)", unit="achados",
        inclusion=f"{OK}", exclusion="ferramentas UNAVAILABLE/EXEC_ERROR/TIMEOUT/INVALID_REPORT (não_aplicável)",
        undefined_when="nunca indefinida; zero só quando a ferramenta rodou OK_NO_FINDINGS",
        limitations="Contagem de registros, não de vulnerabilidades reais; ferramentas têm conjuntos de regras diferentes.")),
    "raw_findings_total": ("Total de achados brutos", D(
        formula="Σ_t N_t", numerator="soma de N_t", denominator="n/a", unit="achados", inclusion=OK, exclusion="demais ferramentas",
        undefined_when="nenhuma ferramenta OK", limitations="Soma achados de ferramentas sobrepostas; não é número de problemas distintos.")),
    "consolidated_findings": ("Achados consolidados (faixa)", D(
        formula="possible_not_merged = U − Σ_{g∈MATCHED}(u_g − 1);  possible_merged = possible_not_merged − Σ_{g∈POSSIBLE}(u_g − 1)",
        numerator="n/a", denominator="n/a", unit="achados consolidados",
        inclusion=f"U = Σ_t U_t sobre {OK}; u_g = unidades do grupo g", exclusion="vínculos não resolvidos (ambíguos/não mútuos) não são fundidos em nenhum cenário",
        undefined_when="nenhuma ferramenta OK",
        limitations=f"Achados de uma mesma ferramenta são tratados como distintos (exceto duplicatas exatas). {NOTE_NO_TRUTH}")),
    "confirmed_unique_findings": ("Achados únicos confirmados", D(
        formula="|MATCHED| + |DISTINCT sem vínculos pendentes|", numerator="grupos com identidade decidida", denominator="n/a", unit="grupos",
        inclusion=f"grupos de {OK}", exclusion="POSSIBLE_MATCH e DISTINCT com vínculos não resolvidos (identidade incerta)",
        undefined_when="nenhuma ferramenta OK",
        limitations="'Sem vínculos' significa ausência de EVIDÊNCIA de contraparte, não prova de que o problema é exclusivo da ferramenta.")),
    "possible_duplicates": ("Possíveis duplicatas", D(
        formula="grupos POSSIBLE_MATCH (unit=groups) e achados neles contidos (unit=findings)", numerator="contagem", denominator="n/a", unit="grupos | achados",
        inclusion=f"{OK}", exclusion="MATCHED e DISTINCT", undefined_when="nenhuma ferramenta OK",
        limitations="POSSIBLE_MATCH só nasce de melhor vínculo mútuo e único; outros indícios ficam em 'unresolved_links'.")),
    "unresolved_links": ("Vínculos não resolvidos", D(
        formula="|{vínculos entre achados de ferramentas diferentes com evidência, não usados para agrupar}|", numerator="contagem", denominator="n/a", unit="vínculos",
        inclusion="vínculos ambíguos, não mútuos ou que tocam grupos já confirmados", exclusion="vínculos usados em grupos", undefined_when="nenhuma ferramenta OK",
        limitations="Sinaliza incerteza que NÃO foi resolvida; os achados envolvidos permanecem separados.")),
    "severity_distribution_by_tool": ("Distribuição de severidade por ferramenta", D(
        formula="c_{t,s} = |{achados de t com severidade normalizada s}|;  proporção = c_{t,s}/N_t", numerator="c_{t,s}", denominator="N_t", unit="achados",
        inclusion=f"{OK}; todas as severidades da escala incluindo UNKNOWN", exclusion="ferramentas não OK", undefined_when="nunca (contagens); a proporção é indefinida se N_t = 0",
        limitations="UNKNOWN = severidade ausente ou sem correspondência segura (não é 'baixa'). Mesmo nome de severidade ≠ mesmo impacto entre ferramentas.")),
    "severity_validity_coverage_by_tool": ("Cobertura de severidade válida", D(
        formula="|{achados de t com severidade ≠ UNKNOWN}| / N_t", numerator="achados com severidade válida", denominator="N_t", unit="razão [0,1]",
        inclusion=OK, exclusion="ferramentas não OK", undefined_when="N_t = 0",
        limitations="Determina a elegibilidade das métricas de divergência de severidade.")),
    "category_distribution_by_tool": ("Distribuição de categorias por ferramenta", D(
        formula="c_{t,k} = |{achados de t com categoria original k}|", numerator="c_{t,k}", denominator="achados de t COM categoria", unit="achados",
        inclusion=f"{OK} que informam categoria", exclusion="achados sem categoria (reportados em 'category_coverage_by_tool')",
        undefined_when="a ferramenta não informa categoria em nenhum achado",
        limitations="Vocabulários de categoria são específicos de cada ferramenta; não são comparáveis sem mapeamento explícito.")),
    "category_coverage_by_tool": ("Cobertura de categoria", D(
        formula="|{achados de t com categoria}| / N_t", numerator="achados com categoria", denominator="N_t", unit="razão [0,1]",
        inclusion=OK, exclusion="ferramentas não OK", undefined_when="N_t = 0", limitations="Ver 'category_distribution_by_tool'.")),
    "affected_files": ("Arquivos afetados", D(
        formula="|{file_path ≠ null}| (conjuntos distintos)", numerator="arquivos distintos", denominator="n/a", unit="arquivos",
        inclusion=f"{OK}; por ferramenta e no conjunto (scope=all)", exclusion="achados sem arquivo (ver 'findings_without_file')", undefined_when="nenhuma ferramenta OK",
        limitations="Depende da normalização de caminhos; arquivo afetado ≠ arquivo vulnerável.")),
    "findings_without_file": ("Achados sem arquivo", D(
        formula="|{achados com file_path = null}|", numerator="contagem", denominator="n/a", unit="achados", inclusion=OK, exclusion="ferramentas não OK",
        undefined_when="nenhuma ferramenta OK", limitations="Esses achados não participam da correlação (sem base de comparação).")),
    "tool_execution": ("Execução das ferramentas", D(
        formula="contagens por estado: ok (OK_*), unavailable (UNAVAILABLE), failed (EXEC_ERROR, TIMEOUT, INVALID_REPORT); attempted = total", numerator="contagem do estado", denominator="attempted", unit="ferramentas",
        inclusion="todos os analisadores registrados para o alvo, incluindo Terraform Validate", exclusion="analisadores desabilitados e não selecionados", undefined_when="nenhum analisador registrado",
        limitations="Estado reflete processo+relatório (ver docs/execution.md); não mede qualidade da análise.")),
    "durations": ("Duração das análises (s)", D(
        formula="duração de cada ferramenta (relógio de parede do adaptador, inclui detecção de versão); total = Σ durações das ferramentas executadas", numerator="segundos", denominator="n/a", unit="s",
        inclusion="ferramentas que chegaram a executar", exclusion="UNAVAILABLE (nada executado → não_aplicável)", undefined_when="nenhuma ferramenta executada",
        limitations="Execução sequencial; durações dependem do ambiente e não são comparáveis entre máquinas.")),
    "shared_findings_by_tool_pair": ("Achados compartilhados por par de ferramentas", D(
        formula="m_{a,b} = |{g ∈ MATCHED(cross_tool): a∈tools(g) ∧ b∈tools(g)}|", numerator="m_{a,b}", denominator="n/a", unit="grupos",
        inclusion="pares de ferramentas OK", exclusion="POSSIBLE_MATCH", undefined_when="menos de 2 ferramentas OK",
        limitations="Grupos de 3 ferramentas contam em cada um dos 3 pares.")),
    "exclusive_findings_by_tool": ("Achados exclusivos/compartilhados por ferramenta", D(
        formula="N_t = shared_confirmed_t + possibly_shared_t + no_counterpart_evidence_t (partição)", numerator="achados de t na classe", denominator="N_t", unit="achados",
        inclusion=f"{OK}", exclusion="ferramentas não OK", undefined_when="menos de 2 ferramentas OK (sem outra ferramenta, 'exclusivo' seria trivial e enganoso)",
        limitations="no_counterpart_evidence = ausência de evidência, não prova de exclusividade; ferramentas cobrem regras distintas.")),
    "agreement_by_tool_pair": ("Concordância por par de ferramentas", D(
        formula="J_{a,b} = m_{a,b} / (U_a + U_b − m_{a,b})", numerator="m_{a,b}", denominator="U_a + U_b − m_{a,b}", unit="razão [0,1] (Jaccard sobre unidades)",
        inclusion="pares de ferramentas OK; apenas grupos MATCHED", exclusion="POSSIBLE_MATCH (ver 'possible_matches_by_tool_pair')", undefined_when="menos de 2 ferramentas OK ou denominador = 0 (ambas sem achados)",
        limitations="Mede sobreposição de achados, NÃO correção; ferramentas com regras diferentes divergem por cobertura, não por erro. " + NOTE_NO_TRUTH)),
    "possible_matches_by_tool_pair": ("Possíveis correspondências por par", D(
        formula="p_{a,b} = |{g ∈ POSSIBLE_MATCH: a∈tools(g) ∧ b∈tools(g)}|", numerator="p_{a,b}", denominator="n/a", unit="grupos", inclusion="pares de ferramentas OK", exclusion="MATCHED",
        undefined_when="menos de 2 ferramentas OK", limitations="Incerteza não resolvida; complementa 'agreement_by_tool_pair'.")),
    "severity_divergence_by_tool_pair": ("Divergência de severidade por par", D(
        formula="D_{a,b} = |{g: sev_a(g) ≠ sev_b(g)}| / |E_{a,b}|,  E_{a,b} = {g ∈ MATCHED(cross_tool): a,b∈tools(g) ∧ sev_a(g) ≠ UNKNOWN ∧ sev_b(g) ≠ UNKNOWN}",
        numerator="grupos elegíveis com severidades diferentes", denominator="|E_{a,b}| (grupos elegíveis)", unit="razão [0,1]",
        inclusion="grupos MATCHED com severidade VÁLIDA e comparável nas duas ferramentas (elegibilidade dinâmica por par)", exclusion="grupos em que alguma das duas ferramentas tem severidade UNKNOWN; POSSIBLE_MATCH",
        undefined_when="|E_{a,b}| = 0 (nenhum grupo elegível, p.ex. ferramenta sem severidade) ou par sem grupos confirmados",
        limitations="Igualdade de rótulo não implica igual impacto; TRACE do KICS foi mapeado para INFO por decisão metodológica. Severidade ausente NUNCA é tratada como baixa.")),
    "severity_distance_by_tool_pair": ("Distância média de severidade por par", D(
        formula="Δ_{a,b} = Σ_{g∈E_{a,b}} |rank(sev_a(g)) − rank(sev_b(g))| / |E_{a,b}|,  rank: INFO=1 … CRITICAL=5", numerator="soma das distâncias", denominator="|E_{a,b}|", unit="níveis ordinais",
        inclusion="mesma elegibilidade de 'severity_divergence_by_tool_pair'", exclusion="idem", undefined_when="|E_{a,b}| = 0",
        limitations="Escala ordinal: a distância é aproximada, não uma diferença de risco.")),
    "severity_divergence_overall": ("Divergência de severidade (agregada)", D(
        formula="Σ_{pares} divergentes / Σ_{pares} elegíveis", numerator="pares (grupo, ferramenta-a, ferramenta-b) divergentes", denominator="pares elegíveis", unit="razão [0,1]",
        inclusion="todos os pares elegíveis", exclusion="idem", undefined_when="nenhum par elegível", limitations="Um grupo de 3 ferramentas contribui com até 3 pares.")),
    "severity_comparison_exclusions": ("Comparações de severidade excluídas", D(
        formula="|{g ∈ MATCHED(cross_tool) com a,b: sev_a = UNKNOWN ∨ sev_b = UNKNOWN}|", numerator="grupos excluídos", denominator="grupos MATCHED com a e b", unit="grupos",
        inclusion="pares com ≥ 1 grupo confirmado", exclusion="n/a", undefined_when="par sem grupos confirmados", limitations="Explica por que 'severity_divergence_by_tool_pair' pode ser indefinida.")),
    "category_divergence_by_tool_pair": ("Divergência de categoria por par", D(
        formula="|{g: cat_a(g) ≠ cat_b(g)}| / |{g elegíveis}| com categorias mapeadas para rótulo canônico comum", numerator="grupos elegíveis com categorias canônicas diferentes", denominator="grupos MATCHED com categoria comparável nas duas fontes", unit="razão [0,1]",
        inclusion="grupos MATCHED em que ambas as ferramentas informam categoria E há equivalência explícita configurada (metrics.category_equivalences)", exclusion="categoria ausente; vocabulários sem mapeamento",
        undefined_when="categoria ausente em alguma ferramenta, ou sem mapeamento de equivalência (padrão), ou nenhum grupo elegível",
        limitations="Sem mapeamento explícito, categorias de ferramentas diferentes NÃO são comparadas (strings iguais podem ter semânticas diferentes).")),
    "correlated_percentage_by_tool": ("% de achados correlacionados (confirmados)", D(
        formula="C_t = |{achados de t em grupos MATCHED cross_tool}| / N_t;  agregado: Σ_t numerador / Σ_t N_t", numerator="achados de t em grupos confirmados com outra ferramenta", denominator="N_t (achados brutos de t)", unit="razão [0,1]",
        inclusion=f"{OK}, exigindo ≥ 2 ferramentas OK", exclusion="ferramentas não OK; duplicatas exatas contam como achados", undefined_when="N_t = 0 ou menos de 2 ferramentas OK",
        limitations="Depende da cobertura das outras ferramentas e da conservadora regra de confirmação; baixo valor não implica baixa qualidade.")),
    "possibly_correlated_percentage_by_tool": ("% de achados possivelmente correlacionados", D(
        formula="P_t = |{achados de t classe possibly_shared}| / N_t", numerator="achados de t em POSSIBLE_MATCH ou com vínculos não resolvidos", denominator="N_t", unit="razão [0,1]",
        inclusion=f"{OK}, exigindo ≥ 2 ferramentas OK", exclusion="idem", undefined_when="N_t = 0 ou menos de 2 ferramentas OK", limitations="Incerteza: não é duplicidade confirmada.")),
    "consolidation_reduction": ("Redução bruto → consolidado", D(
        formula="absolute = N_raw − consolidated;  ratio = absolute / N_raw  (por cenário)", numerator="achados eliminados por consolidação", denominator="N_raw (ratio)", unit="achados | razão [0,1]",
        inclusion="cenários possible_not_merged e possible_merged", exclusion="n/a", undefined_when="N_raw = 0 (ratio) ou nenhuma ferramenta OK",
        limitations="Redução ≠ melhoria de qualidade; reflete sobreposição entre ferramentas.")),
    "config_diagnostics": ("Diagnósticos de configuração (Terraform Validate)", D(
        formula="erros = |{diagnósticos severity=error}|; avisos = |{severity=warning}|", numerator="contagem", denominator="n/a", unit="diagnósticos",
        inclusion="Terraform Validate com estado OK_*", exclusion="NUNCA entram em métricas de segurança", undefined_when="Terraform Validate não executado com sucesso (não_aplicável)",
        limitations="Erros de configuração não são vulnerabilidades.")),
    "correlation_pairs_evaluated": ("Pares avaliados pela correlação", D(
        formula="contagens de pares entre achados de ferramentas diferentes no mesmo arquivo, por desfecho", numerator="contagem", denominator="n/a", unit="pares",
        inclusion="pares de ferramentas diferentes no mesmo arquivo", exclusion="pares da mesma ferramenta", undefined_when="nunca", limitations="Transparência do processo; não é métrica de qualidade.")),
}
