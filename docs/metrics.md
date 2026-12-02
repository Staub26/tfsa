# Métricas

> Arquivo **gerado** por `scripts/gen_metrics_doc.py` a partir de `src/tfsa/metrics/definitions.py`; não edite à mão.
> Os mesmos textos aparecem em `consolidated.json` (campo `metrics[].definition`) e em `report.html`.

## Princípios

* **Nenhuma métrica usa 0 para representar dado ausente.** Cada valor tem um estado:
  `computed` (calculado; zero é permitido quando é uma contagem/razão real), `undefined` (os dados disponíveis não permitem
  calcular: denominador zero, severidade/categoria ausente, ferramentas insuficientes) ou `not_applicable` (a ferramenta ou etapa
  não foi executada com sucesso). Valores não calculados têm `value = null` e um `reason`; o esquema do modelo recusa o contrário.
* **Elegibilidade dinâmica.** Divergência de severidade e de categoria só são calculadas por **par de ferramentas** quando as duas
  fontes fornecem valores válidos e comparáveis nos grupos confirmados. Hoje isso ocorre entre tfsec e KICS; se o Checkov passar a
  informar severidade (p.ex. com chave de API) ou o Terrascan for executado, os respectivos pares passam a ser elegíveis sem mudar o código.
* **Só ferramentas de segurança com estado `OK_*` entram nos cálculos comparativos.** Terraform Validate (diagnósticos de
  configuração) nunca entra em métricas de segurança.
* **Notação.** N_t = achados brutos da ferramenta t; U_t = unidades de t (N_t menos duplicatas exatas colapsadas); m_{a,b} = grupos
  MATCHED de escopo `cross_tool` que contêm a e b; E_{a,b} = grupos elegíveis para comparação de severidade.
* **Não há pontuação de segurança agregada.** Contagens de achados não são contagens de vulnerabilidades reais.
* **Sem gabarito.** Não existe ground truth: as métricas comparativas dependem das regras de correlação (`docs/correlation.md`).

## Definições

### `raw_findings_by_tool` — Achados brutos por ferramenta

* **Fórmula:** N_t = |{achados normalizados da ferramenta t}|
* **Numerador:** contagem de achados de t
* **Denominador:** n/a (contagem)
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** ferramentas UNAVAILABLE/EXEC_ERROR/TIMEOUT/INVALID_REPORT (não_aplicável)
* **Indefinida quando:** nunca indefinida; zero só quando a ferramenta rodou OK_NO_FINDINGS
* **Limitações:** Contagem de registros, não de vulnerabilidades reais; ferramentas têm conjuntos de regras diferentes.

### `raw_findings_total` — Total de achados brutos

* **Fórmula:** Σ_t N_t
* **Numerador:** soma de N_t
* **Denominador:** n/a
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** demais ferramentas
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** Soma achados de ferramentas sobrepostas; não é número de problemas distintos.

### `consolidated_findings` — Achados consolidados (faixa)

* **Fórmula:** possible_not_merged = U − Σ_{g∈MATCHED}(u_g − 1);  possible_merged = possible_not_merged − Σ_{g∈POSSIBLE}(u_g − 1)
* **Numerador:** n/a
* **Denominador:** n/a
* **Unidade:** achados consolidados
* **Inclusão:** U = Σ_t U_t sobre ferramentas de segurança com estado OK_*; u_g = unidades do grupo g
* **Exclusão:** vínculos não resolvidos (ambíguos/não mútuos) não são fundidos em nenhum cenário
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** Achados de uma mesma ferramenta são tratados como distintos (exceto duplicatas exatas). Não há gabarito (ground truth); contagens dependem das regras de correlação, que são heurísticas documentadas.

### `confirmed_unique_findings` — Achados únicos confirmados

* **Fórmula:** |MATCHED| + |DISTINCT sem vínculos pendentes|
* **Numerador:** grupos com identidade decidida
* **Denominador:** n/a
* **Unidade:** grupos
* **Inclusão:** grupos de ferramentas de segurança com estado OK_*
* **Exclusão:** POSSIBLE_MATCH e DISTINCT com vínculos não resolvidos (identidade incerta)
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** 'Sem vínculos' significa ausência de EVIDÊNCIA de contraparte, não prova de que o problema é exclusivo da ferramenta.

### `possible_duplicates` — Possíveis duplicatas

* **Fórmula:** grupos POSSIBLE_MATCH (unit=groups) e achados neles contidos (unit=findings)
* **Numerador:** contagem
* **Denominador:** n/a
* **Unidade:** grupos | achados
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** MATCHED e DISTINCT
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** POSSIBLE_MATCH só nasce de melhor vínculo mútuo e único; outros indícios ficam em 'unresolved_links'.

### `unresolved_links` — Vínculos não resolvidos

* **Fórmula:** |{vínculos entre achados de ferramentas diferentes com evidência, não usados para agrupar}|
* **Numerador:** contagem
* **Denominador:** n/a
* **Unidade:** vínculos
* **Inclusão:** vínculos ambíguos, não mútuos ou que tocam grupos já confirmados
* **Exclusão:** vínculos usados em grupos
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** Sinaliza incerteza que NÃO foi resolvida; os achados envolvidos permanecem separados.

### `severity_distribution_by_tool` — Distribuição de severidade por ferramenta

* **Fórmula:** c_{t,s} = |{achados de t com severidade normalizada s}|;  proporção = c_{t,s}/N_t
* **Numerador:** c_{t,s}
* **Denominador:** N_t
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_*; todas as severidades da escala incluindo UNKNOWN
* **Exclusão:** ferramentas não OK
* **Indefinida quando:** nunca (contagens); a proporção é indefinida se N_t = 0
* **Limitações:** UNKNOWN = severidade ausente ou sem correspondência segura (não é 'baixa'). Mesmo nome de severidade ≠ mesmo impacto entre ferramentas.

### `severity_validity_coverage_by_tool` — Cobertura de severidade válida

* **Fórmula:** |{achados de t com severidade ≠ UNKNOWN}| / N_t
* **Numerador:** achados com severidade válida
* **Denominador:** N_t
* **Unidade:** razão [0,1]
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** ferramentas não OK
* **Indefinida quando:** N_t = 0
* **Limitações:** Determina a elegibilidade das métricas de divergência de severidade.

### `category_distribution_by_tool` — Distribuição de categorias por ferramenta

* **Fórmula:** c_{t,k} = |{achados de t com categoria original k}|
* **Numerador:** c_{t,k}
* **Denominador:** achados de t COM categoria
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_* que informam categoria
* **Exclusão:** achados sem categoria (reportados em 'category_coverage_by_tool')
* **Indefinida quando:** a ferramenta não informa categoria em nenhum achado
* **Limitações:** Vocabulários de categoria são específicos de cada ferramenta; não são comparáveis sem mapeamento explícito.

### `category_coverage_by_tool` — Cobertura de categoria

* **Fórmula:** |{achados de t com categoria}| / N_t
* **Numerador:** achados com categoria
* **Denominador:** N_t
* **Unidade:** razão [0,1]
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** ferramentas não OK
* **Indefinida quando:** N_t = 0
* **Limitações:** Ver 'category_distribution_by_tool'.

### `affected_files` — Arquivos afetados

* **Fórmula:** |{file_path ≠ null}| (conjuntos distintos)
* **Numerador:** arquivos distintos
* **Denominador:** n/a
* **Unidade:** arquivos
* **Inclusão:** ferramentas de segurança com estado OK_*; por ferramenta e no conjunto (scope=all)
* **Exclusão:** achados sem arquivo (ver 'findings_without_file')
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** Depende da normalização de caminhos; arquivo afetado ≠ arquivo vulnerável.

### `findings_without_file` — Achados sem arquivo

* **Fórmula:** |{achados com file_path = null}|
* **Numerador:** contagem
* **Denominador:** n/a
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** ferramentas não OK
* **Indefinida quando:** nenhuma ferramenta OK
* **Limitações:** Esses achados não participam da correlação (sem base de comparação).

### `tool_execution` — Execução das ferramentas

* **Fórmula:** contagens por estado: ok (OK_*), unavailable (UNAVAILABLE), failed (EXEC_ERROR, TIMEOUT, INVALID_REPORT); attempted = total
* **Numerador:** contagem do estado
* **Denominador:** attempted
* **Unidade:** ferramentas
* **Inclusão:** todos os analisadores registrados para o alvo, incluindo Terraform Validate
* **Exclusão:** analisadores desabilitados e não selecionados
* **Indefinida quando:** nenhum analisador registrado
* **Limitações:** Estado reflete processo+relatório (ver docs/execution.md); não mede qualidade da análise.

### `durations` — Duração das análises (s)

* **Fórmula:** duração de cada ferramenta (relógio de parede do adaptador, inclui detecção de versão); total = Σ durações das ferramentas executadas
* **Numerador:** segundos
* **Denominador:** n/a
* **Unidade:** s
* **Inclusão:** ferramentas que chegaram a executar
* **Exclusão:** UNAVAILABLE (nada executado → não_aplicável)
* **Indefinida quando:** nenhuma ferramenta executada
* **Limitações:** Execução sequencial; durações dependem do ambiente e não são comparáveis entre máquinas.

### `shared_findings_by_tool_pair` — Achados compartilhados por par de ferramentas

* **Fórmula:** m_{a,b} = |{g ∈ MATCHED(cross_tool): a∈tools(g) ∧ b∈tools(g)}|
* **Numerador:** m_{a,b}
* **Denominador:** n/a
* **Unidade:** grupos
* **Inclusão:** pares de ferramentas OK
* **Exclusão:** POSSIBLE_MATCH
* **Indefinida quando:** menos de 2 ferramentas OK
* **Limitações:** Grupos de 3 ferramentas contam em cada um dos 3 pares.

### `exclusive_findings_by_tool` — Achados exclusivos/compartilhados por ferramenta

* **Fórmula:** N_t = shared_confirmed_t + possibly_shared_t + no_counterpart_evidence_t (partição)
* **Numerador:** achados de t na classe
* **Denominador:** N_t
* **Unidade:** achados
* **Inclusão:** ferramentas de segurança com estado OK_*
* **Exclusão:** ferramentas não OK
* **Indefinida quando:** menos de 2 ferramentas OK (sem outra ferramenta, 'exclusivo' seria trivial e enganoso)
* **Limitações:** no_counterpart_evidence = ausência de evidência, não prova de exclusividade; ferramentas cobrem regras distintas.

### `agreement_by_tool_pair` — Concordância por par de ferramentas

* **Fórmula:** J_{a,b} = m_{a,b} / (U_a + U_b − m_{a,b})
* **Numerador:** m_{a,b}
* **Denominador:** U_a + U_b − m_{a,b}
* **Unidade:** razão [0,1] (Jaccard sobre unidades)
* **Inclusão:** pares de ferramentas OK; apenas grupos MATCHED
* **Exclusão:** POSSIBLE_MATCH (ver 'possible_matches_by_tool_pair')
* **Indefinida quando:** menos de 2 ferramentas OK ou denominador = 0 (ambas sem achados)
* **Limitações:** Mede sobreposição de achados, NÃO correção; ferramentas com regras diferentes divergem por cobertura, não por erro. Não há gabarito (ground truth); contagens dependem das regras de correlação, que são heurísticas documentadas.

### `possible_matches_by_tool_pair` — Possíveis correspondências por par

* **Fórmula:** p_{a,b} = |{g ∈ POSSIBLE_MATCH: a∈tools(g) ∧ b∈tools(g)}|
* **Numerador:** p_{a,b}
* **Denominador:** n/a
* **Unidade:** grupos
* **Inclusão:** pares de ferramentas OK
* **Exclusão:** MATCHED
* **Indefinida quando:** menos de 2 ferramentas OK
* **Limitações:** Incerteza não resolvida; complementa 'agreement_by_tool_pair'.

### `severity_divergence_by_tool_pair` — Divergência de severidade por par

* **Fórmula:** D_{a,b} = |{g: sev_a(g) ≠ sev_b(g)}| / |E_{a,b}|,  E_{a,b} = {g ∈ MATCHED(cross_tool): a,b∈tools(g) ∧ sev_a(g) ≠ UNKNOWN ∧ sev_b(g) ≠ UNKNOWN}
* **Numerador:** grupos elegíveis com severidades diferentes
* **Denominador:** |E_{a,b}| (grupos elegíveis)
* **Unidade:** razão [0,1]
* **Inclusão:** grupos MATCHED com severidade VÁLIDA e comparável nas duas ferramentas (elegibilidade dinâmica por par)
* **Exclusão:** grupos em que alguma das duas ferramentas tem severidade UNKNOWN; POSSIBLE_MATCH
* **Indefinida quando:** |E_{a,b}| = 0 (nenhum grupo elegível, p.ex. ferramenta sem severidade) ou par sem grupos confirmados
* **Limitações:** Igualdade de rótulo não implica igual impacto; TRACE do KICS foi mapeado para INFO por decisão metodológica. Severidade ausente NUNCA é tratada como baixa.

### `severity_distance_by_tool_pair` — Distância média de severidade por par

* **Fórmula:** Δ_{a,b} = Σ_{g∈E_{a,b}} |rank(sev_a(g)) − rank(sev_b(g))| / |E_{a,b}|,  rank: INFO=1 … CRITICAL=5
* **Numerador:** soma das distâncias
* **Denominador:** |E_{a,b}|
* **Unidade:** níveis ordinais
* **Inclusão:** mesma elegibilidade de 'severity_divergence_by_tool_pair'
* **Exclusão:** idem
* **Indefinida quando:** |E_{a,b}| = 0
* **Limitações:** Escala ordinal: a distância é aproximada, não uma diferença de risco.

### `severity_divergence_overall` — Divergência de severidade (agregada)

* **Fórmula:** Σ_{pares} divergentes / Σ_{pares} elegíveis
* **Numerador:** pares (grupo, ferramenta-a, ferramenta-b) divergentes
* **Denominador:** pares elegíveis
* **Unidade:** razão [0,1]
* **Inclusão:** todos os pares elegíveis
* **Exclusão:** idem
* **Indefinida quando:** nenhum par elegível
* **Limitações:** Um grupo de 3 ferramentas contribui com até 3 pares.

### `severity_comparison_exclusions` — Comparações de severidade excluídas

* **Fórmula:** |{g ∈ MATCHED(cross_tool) com a,b: sev_a = UNKNOWN ∨ sev_b = UNKNOWN}|
* **Numerador:** grupos excluídos
* **Denominador:** grupos MATCHED com a e b
* **Unidade:** grupos
* **Inclusão:** pares com ≥ 1 grupo confirmado
* **Exclusão:** n/a
* **Indefinida quando:** par sem grupos confirmados
* **Limitações:** Explica por que 'severity_divergence_by_tool_pair' pode ser indefinida.

### `category_divergence_by_tool_pair` — Divergência de categoria por par

* **Fórmula:** |{g: cat_a(g) ≠ cat_b(g)}| / |{g elegíveis}| com categorias mapeadas para rótulo canônico comum
* **Numerador:** grupos elegíveis com categorias canônicas diferentes
* **Denominador:** grupos MATCHED com categoria comparável nas duas fontes
* **Unidade:** razão [0,1]
* **Inclusão:** grupos MATCHED em que ambas as ferramentas informam categoria E há equivalência explícita configurada (metrics.category_equivalences)
* **Exclusão:** categoria ausente; vocabulários sem mapeamento
* **Indefinida quando:** categoria ausente em alguma ferramenta, ou sem mapeamento de equivalência (padrão), ou nenhum grupo elegível
* **Limitações:** Sem mapeamento explícito, categorias de ferramentas diferentes NÃO são comparadas (strings iguais podem ter semânticas diferentes).

### `correlated_percentage_by_tool` — % de achados correlacionados (confirmados)

* **Fórmula:** C_t = |{achados de t em grupos MATCHED cross_tool}| / N_t;  agregado: Σ_t numerador / Σ_t N_t
* **Numerador:** achados de t em grupos confirmados com outra ferramenta
* **Denominador:** N_t (achados brutos de t)
* **Unidade:** razão [0,1]
* **Inclusão:** ferramentas de segurança com estado OK_*, exigindo ≥ 2 ferramentas OK
* **Exclusão:** ferramentas não OK; duplicatas exatas contam como achados
* **Indefinida quando:** N_t = 0 ou menos de 2 ferramentas OK
* **Limitações:** Depende da cobertura das outras ferramentas e da conservadora regra de confirmação; baixo valor não implica baixa qualidade.

### `possibly_correlated_percentage_by_tool` — % de achados possivelmente correlacionados

* **Fórmula:** P_t = |{achados de t classe possibly_shared}| / N_t
* **Numerador:** achados de t em POSSIBLE_MATCH ou com vínculos não resolvidos
* **Denominador:** N_t
* **Unidade:** razão [0,1]
* **Inclusão:** ferramentas de segurança com estado OK_*, exigindo ≥ 2 ferramentas OK
* **Exclusão:** idem
* **Indefinida quando:** N_t = 0 ou menos de 2 ferramentas OK
* **Limitações:** Incerteza: não é duplicidade confirmada.

### `consolidation_reduction` — Redução bruto → consolidado

* **Fórmula:** absolute = N_raw − consolidated;  ratio = absolute / N_raw  (por cenário)
* **Numerador:** achados eliminados por consolidação
* **Denominador:** N_raw (ratio)
* **Unidade:** achados | razão [0,1]
* **Inclusão:** cenários possible_not_merged e possible_merged
* **Exclusão:** n/a
* **Indefinida quando:** N_raw = 0 (ratio) ou nenhuma ferramenta OK
* **Limitações:** Redução ≠ melhoria de qualidade; reflete sobreposição entre ferramentas.

### `config_diagnostics` — Diagnósticos de configuração (Terraform Validate)

* **Fórmula:** erros = |{diagnósticos severity=error}|; avisos = |{severity=warning}|
* **Numerador:** contagem
* **Denominador:** n/a
* **Unidade:** diagnósticos
* **Inclusão:** Terraform Validate com estado OK_*
* **Exclusão:** NUNCA entram em métricas de segurança
* **Indefinida quando:** Terraform Validate não executado com sucesso (não_aplicável)
* **Limitações:** Erros de configuração não são vulnerabilidades.

### `correlation_pairs_evaluated` — Pares avaliados pela correlação

* **Fórmula:** contagens de pares entre achados de ferramentas diferentes no mesmo arquivo, por desfecho
* **Numerador:** contagem
* **Denominador:** n/a
* **Unidade:** pares
* **Inclusão:** pares de ferramentas diferentes no mesmo arquivo
* **Exclusão:** pares da mesma ferramenta
* **Indefinida quando:** nunca
* **Limitações:** Transparência do processo; não é métrica de qualidade.
