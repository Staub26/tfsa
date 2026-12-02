# Auditoria Técnica, Acadêmica e Plano de Evolução — Framework `tfsa`

**Projeto analisado:** `tfsa` (`v0.2.0`) — *Padronização e agregação de resultados de ferramentas de análise de segurança para Terraform (protótipo acadêmico)*  
**Diretório raiz:** `/home/pesquisador/tfsa/tfsa`  
**Escopo da auditoria:** Inspeção integral de código-fonte, configuração, documentação, esquemas JSON, testes automatizados e artefatos de execuções reais preservados (`docs/evidence/` e `reports/`).

---

## Sumário Executivo da Auditoria

O `tfsa` é um framework CLI em Python 3.12 muito acima da média de protótipos acadêmicos em termos de rigor de engenharia, separação de responsabilidades, segurança de execução e honestidade metodológica. O sistema separa claramente os achados de segurança (`Finding`) dos diagnósticos de configuração do `terraform validate` (`ConfigDiagnostic`), recusa inventar dados ausentes (usando `UNKNOWN` para severidades e `undefined`/`not_applicable` com motivo nas métricas), preserva os relatórios originais com hash SHA-256 e rastreabilidade por JSON Pointer (RFC 6901), e gera relatórios offline determinísticos em JSON, HTML autocontido e CSV com proteção contra injeção de fórmulas.

Contudo, a inspeção cruzada entre o código, a documentação e a execução real mais recente com as **5 ferramentas funcionando simultaneamente** (`reports/20261028T205940Z-27ef2f/`, de 2026-10-28) revelou **achados críticos e altos** que não haviam aparecido nos testes anteriores (quando `terrascan` dava timeout e `terraform` não estava instalado):

1. **Regressão metodológica no filtro de contexto ubíquo (`context_df`) ao integrar a 4ª ferramenta de segurança:** `build_units()` agrupa todas as unidades por `(file_path, resource)` **somando todas as ferramentas**. Quando 4 ferramentas concordam sobre um mesmo problema em um recurso pequeno (`len(us) == 4 >= context_df_min_units`), radicais legítimos do problema atingem `df >= 0.5` e são descartados como contexto ubíquo, chegando a **destruir um grupo `MATCHED` triplo pré-existente** (`azurerm_security_center_subscription_pricing.pricing` em `security_center.tf`).
2. **Desalinhamento semântico do Terrascan na normalização e correlação:** Em `terrascan.py`, `rule_name` (identificador camelCase curto como `"networkPolicyEnabled"`) é mapeado para `title`, enquanto o enunciado completo (equivalente ao título em Checkov/tfsec) fica em `description`; além disso, `line` aponta para a linha inicial do bloco `resource` com `end_line = None`, gerando `span = 1` (falso "intervalo estreito"). Isso impede `rule_title_match`, gera falsos conflitos posicionais contra `tfsec`/`kics` e divide um mesmo problema detectado pelas 4 ferramentas (`aks.tf`: `Network Policy`) em dois grupos `MATCHED` disjuntos.
3. **Defasagem documental e lacunas de verificação para Terrascan e Terraform Validate:** Os documentos e docstrings ainda afirmam que Terrascan (`TIMEOUT`) e Terraform Validate (`UNAVAILABLE`) nunca concluíram em execução real, embora haja uma execução real completa de 5 ferramentas em `reports/20261028T205940Z-27ef2f/`. Além disso, `declared_total`, `source_mismatches`, `normalization_reproducible` (para `diagnostics`) e `SkippedRecord` no `terraform_validate` apresentavam lacunas de cobertura.
4. **Ausência de repositório Git:** A pasta raiz `/home/pesquisador/tfsa/tfsa` não possui `.git` inicializado (`fatal: not a git repository`), apesar de conter `.gitignore`.

---

## A. Visão Geral

### A.1 Descrição do Projeto Existente
O projeto implementa um pipeline em duas fases desacopladas (`scan` online/local e `report` estritamente offline) para:
1. Executar de forma segura e coordenada **Checkov**, **tfsec**, **KICS**, **Terrascan** e **Terraform Validate** sobre alvos Terraform (sem provisionar infraestrutura).
2. Preservar relatórios originais (`raw/`), logs (`logs/`) e metadados de execução (`manifest.json`, `record.json`).
3. Normalizar achados de segurança para o modelo canônico (`Finding`) e diagnósticos de configuração para `ConfigDiagnostic`.
4. Correlacionar e deduplicar achados (`ConsolidatedFinding`, `PairLink`) de maneira determinística, explicável e não destrutiva.
5. Calcular 24 métricas formais com estados explícitos (`computed`, `undefined`, `not_applicable`) e executar 10 verificações de integridade e reprodutibilidade.
6. Exportar relatórios consolidados em `consolidated.json`, `report.html` (autocontido) e `findings.csv`.

### A.2 Arquitetura Identificada e Tecnologias
* **Linguagem e Runtime:** Python `>=3.12` (executado em 3.12.3 via `.venv`).
* **Dependências principais (`pyproject.toml`):** `pydantic>=2.5` (esquemas e invariantes), `typer>=0.12` (CLI), `jinja2>=3.1` (template HTML), `pyyaml>=6.0` (configuração), `pytest>=8` (dev).
* **Frontend / Backend:** Não há arquitetura cliente-servidor HTTP; trata-se de uma aplicação CLI (`tfsa`) com geração de relatório HTML estático autocontido (CSS/JS inline em `src/tfsa/reporting/templates/report.html.j2`).
* **Estrutura de pacotes (`src/tfsa/`):**
  * `cli.py` — Interface de linha de comando (`list-tools`, `scan`, `validate`, `report`, `version`).
  * `config.py` — Configuração validada por Pydantic (`Settings`, `AnalyzerConfig`, `CorrelationConfig`, `MetricsConfig`).
  * `model/` — Modelos canônicos (`run.py`, `severity.py`, `finding.py`, `diagnostic.py`, `consolidated.py`, `report.py`).
  * `adapters/` — Execução segura (`runner.py`), contrato e máquina de estados (`base.py`) e 5 adaptadores concretos (`checkov.py`, `tfsec.py`, `kics.py`, `terrascan.py`, `terraform_validate.py`).
  * `normalization/` — Leitura defensiva (`loader.py`), paths POSIX (`paths.py`), JSON Pointer (`pointer.py`), utilitários (`common.py`) e 5 parsers (`checkov.py`, `tfsec.py`, `kics.py`, `terrascan.py`, `terraform_validate.py`).
  * `orchestration/orchestrator.py` — Seleção de ferramentas/alvos, isolamento de exceções, coleta de hashes `.tf`/commit Git do alvo e gravação de `manifest.json`.
  * `pipeline.py` — Carregamento de uma execução (`load_run`) via re-normalização dos relatórios em `raw/`.
  * `correlation/` — Perfilagem (`attributes.py`, `text.py`), avaliação par-a-par (`rules.py`), agrupamento (`engine.py`) e classificação de relação (`relations.py`).
  * `metrics/` — Catálogo único de definições (`definitions.py`) e motor de cálculo (`compute.py`).
  * `integrity/` — Fidelidade à origem (`source.py`), consistência de partição/grupos (`consolidation.py`) e orquestrador de auditoria interna (`checks.py`).
  * `reporting/` — Montagem do relatório (`builder.py`), orquestração de saída (`generate.py`) e escritores (`json_writer.py`, `html_writer.py`, `csv_writer.py`).
  * `scripts/` — `export_schema.py` (gera `docs/schema/*.schema.json`) e `gen_metrics_doc.py` (gera `docs/metrics.md`).

### A.3 Fluxo Real de Funcionamento
```text
[Config YAML + CLI]
        │
        ▼
  Orchestrator.run() ──► para cada (Target, AnalyzerId) sequencialmente:
        │                   └─ Adapter.run():
        │                        1. check_available() / get_version()
        │                        2. run_process(shell=False, env sanitizado)
        │                        3. locate_report() ─► raw/<relatório>
        │                        4. parse() ─► Finding[] ou ConfigDiagnostic[]
        │                        5. write_result_files() ─► record.json + normalized.json
        ▼
  manifest.json (sha256 dos raw/, sha256 dos .tf do alvo, git_commit, configs)
        │
        ▼  [Fase offline: tfsa report ou automático pós-scan]
  load_run() ──► re-lê raw/ e re-executa normalizadores (NÃO lê normalized.json como fonte)
        │
        ▼
  build_report() per target:
        ├─ correlate(findings) ─► groups (MATCHED / POSSIBLE_MATCH / DISTINCT) + links
        ├─ compute_metrics(...) ─► 24 métricas (computed / undefined / not_applicable)
        ├─ run_integrity(...) ─► 10 verificações (incl. comparação com normalized.json)
        └─ write_json / write_html / write_csv
```

---

## B. Estado Atual

### B.1 Estado do Controle de Versão (Git)
* Verificado via `git status`, `git branch -a`, `git log -n 5`: `/home/pesquisador/tfsa/tfsa` **não é um repositório Git** (`fatal: not a git repository`).
* Existe `.gitignore` ignorando `__pycache__/`, `*.pyc`, `.venv/`, `.pytest_cache/`, `*.egg-info/`, `reports/`, `.terraform/`, `*.tfstate*`, `.env`.
* Há três execuções armazenadas em `reports/`: `20261028T204900Z-8d8da5` (somente `tfsec`), `20261028T204927Z-02934e` (`checkov` ausente, demais 4 OK) e `20261028T205940Z-27ef2f` (todas as 5 ferramentas `OK_WITH_FINDINGS`), além de `out/terraform_azure/` (cópia de `etapa4-real-1`). Nenhuma delas deve ser removida.

### B.2 Funcionalidades Implementadas, Parcialmente Implementadas e Ausentes

| Categoria | Estado | Evidência verificada |
|---|---|---|
| Execução coordenada sequencial das 5 ferramentas | **Implementada** | `orchestration/orchestrator.py`, `adapters/*`, validado em `reports/20261028T205940Z-27ef2f` |
| Segurança de processo e recusa de comandos destrutivos | **Implementada** | `adapters/runner.py` (`FORBIDDEN_TERRAFORM_ARGS`, `SENSITIVE_ENV_PREFIXES`, `shell=False`) |
| Preservação de `raw/`, logs e `manifest.json` com SHA-256 | **Implementada** | `adapters/base.py`, `orchestration/orchestrator.py` |
| Normalização canônica de Checkov, tfsec, KICS, Terrascan, Validate | **Implementada (com ressalva Terrascan)** | `normalization/*.py`; Terrascan funciona no JSON real mas mapeia `rule_name` para `title` |
| Motor de correlação e deduplicação explicável | **Implementada (necessita revisão metodológica)** | `correlation/*.py`; regressão de `context_df` com 4 ferramentas e desalinhamento de `terrascan` |
| Cálculo de 24 métricas com estado `undefined`/`not_applicable` | **Implementada** | `metrics/definitions.py`, `metrics/compute.py` |
| 10 verificações de integridade e reprodutibilidade | **Implementada (lacunas menores)** | `integrity/*.py`; faltava `declared_total` do Terrascan e checagem de `diagnostics` em `normalization_reproducible` |
| Relatórios JSON, HTML autocontido, CSV seguro e esquema JSON | **Implementada** | `reporting/*.py`, `docs/schema/*.schema.json` |
| Documentação `README.md` na raiz e atualização pós-execução 5 ferramentas | **Ausente / Desatualizada** | Sem `README.md` na raiz; `docs/execution.md` e `tests/fixtures/` ainda descrevem Terrascan/Terraform como nunca executados |
| Suporte a formato SARIF | **Ausente** | Apenas JSON nativo de cada ferramenta é suportado |
| Mapeamento configurado de equivalência de categorias | **Parcial (infraestrutura pronta, tabela vazia)** | `category_equivalences: {}` em `config/default.yaml`; `category_divergence_by_tool_pair` sempre `undefined` |
| Validação contra gabarito (*ground truth*) rotulado | **Ausente (limitação explícita)** | Não há conjunto anotado de equivalências para medir precisão e revocação |

---

## C. Avaliação por Componente

### C.1 Orquestração e Execução (`orchestration/`, `adapters/`)
* **Pontos fortes:**
  * `Orchestrator` isola exceções internas de adaptadores (`_crash_result`), impedindo que a indisponibilidade ou erro de uma ferramenta interrompa as demais.
  * `runner.py` é exemplar em segurança: `shell=False`, `stdin=DEVNULL`, `start_new_session=True`, remoção de credenciais (`AWS_*`, `AZURE_*`, `ARM_*`, `GOOGLE_*`, `TF_VAR_*`, `TF_TOKEN_*`, `BC_*`, `PRISMA_*`, `GITHUB_TOKEN`, `GH_TOKEN`), variáveis não interativas (`TF_IN_AUTOMATION=1`, `TF_INPUT=0`, `CHECKPOINT_DISABLE=1`) e bloqueio de subcomandos perigosos do Terraform (`apply`, `destroy`, `plan`, `import`, `refresh`, `state`, `force-unlock`, `login`, `console`) mesmo via `extra_args`.
  * A política de classificação (`RunStatus`) nunca confia isoladamente no código de saída: relatório JSON válido prevalece sobre exit code inesperado (registrando aviso), e relatórios vazios com erro de parsing são marcados como `EXEC_ERROR` (análise inconclusiva).
* **Fragilidades observadas:**
  * **Checkov (`3.4.0` instalada vs `3.3.29` documentada):** Comando `checkov -d <dir> -o json --output-file-path <raw_dir> --quiet --skip-download`. Correto para evitar telemetria/upload à Prisma Cloud. Sem API key, `severity`, `description`, `guideline` e `bc_category` retornam `null` (comportamento real verificado).
  * **tfsec (`1.28.14`):** Em modo de manutenção / descontinuado em favor do Trivy (`tfsec is joining the Trivy family` no stderr). Comando `<target> --format json --out <file> --no-color --no-module-downloads` mantém análise offline e funciona perfeitamente (exit code 1 para achados ou erro).
  * **KICS (`2.1.20`):** Exige diretório externo de queries (`-q`, via `options.queries_path` ou `KICS_QUERIES_PATH`), pois o binário distribuído não embute `assets/queries`. O tratamento de códigos `{0, 20, 30, 40, 50}` está alinhado à documentação oficial; o código `60` (`CRITICAL`) não está em `result_exit_codes` (gera aviso caso ocorra com relatório válido, ou `EXEC_ERROR` se falhar sem relatório — decisão conservadora documentada, mas merece atenção se houver achados CRITICAL no KICS).
  * **Terrascan (`1.19.9`):** **Projeto oficialmente arquivado pela Tenable** (integração legada). Em ambiente isolado sem rede, tenta consultar `registry.terraform.io/v1/providers/hashicorp/random/versions` e entra em backoff de retry até atingir `TIMEOUT`. Com acesso à rede (`reports/20261028T205940Z-27ef2f`), concluiu em `1.66s` com exit code `3` e `14` violações válidas.
  * **Terraform Validate (`1.17.0`):** Copia o alvo para `workdir/` isolado (ignorando `.git`, `.terraform`, `*.tfstate*`, `crash.log`) para nunca sujar o repositório analisado, executa `terraform init -backend=false -input=false -no-color` e depois `terraform validate -json -no-color`, removendo `workdir/` ao final. Na execução real sobre TerraGoat `terraform/azure`, produziu 35 diagnósticos (34 erros e 1 warning) porque o TerraGoat possui código legado incompatível com a versão mais recente do provider `hashicorp/azurerm` baixada pelo `init` sem lockfile (`.terraform.lock.hcl`).
  * **Medição de duração (`adapters/base.py:227,337,356`):** Usa `datetime.now(UTC)` (wall clock) para calcular `duration_seconds`, enquanto os passos em `runner.py` usam `time.monotonic()`. No registro real `reports/20261028T205940Z-27ef2f/terraform_azure/terraform_validate/record.json`, o passo `init` durou `8.31s` e o `validate` `0.728s` (`9.038s` somados), mas o `duration_seconds` total do adaptador ficou registrado como **`7.136s`** (menor que um dos seus subpassos!) devido a ajuste de relógio de parede (NTP/WSL2).
  * **Kill de árvore de processos (`runner.py`):** Como `start_new_session=True` já é passado a `subprocess.run`, em timeout apenas o processo filho direto é encerrado pelo `subprocess.run`; processos netos do mesmo grupo podem sobreviver (limitação já documentada no código).
  * **Execução sequencial:** Os adaptadores rodam sequencialmente; adequado para reprodutibilidade e isolamento, embora aumente o tempo total em grandes repositórios.

### C.2 Modelo Canônico e Normalização (`model/`, `normalization/`)
* **Separação original vs normalizado vs inferido:** Bem respeitada em quase todo o projeto (`severity_original`/`severity`/`severity_note`, `file_path_original`/`file_path`, `KICS derive_address` apenas quando coerente com `resource_type`, mantendo `resource_name` em `evidence`).
* **Rastreabilidade:** Garantida por `SourceRef(report_file, pointer)` usando RFC 6901 e re-verificada em `integrity/source.py`.
* **Invariante de preservação:** `len(findings) + len(skipped) == source_records`. Funciona para as 4 ferramentas de segurança, mas **não existia para `terraform_validate`**, cujo `ValidateResult` não possuía `skipped` (se um diagnóstico sem `summary` fosse pulado, `counts_manifest_vs_source` acusaria erro).
* **Fragilidade no `checkov.py`:** Se `results.failed_checks` for um tipo inválido (não-lista, ex.: string ou int), `enumerate(failed)` itera caracteres ou levanta `TypeError` em vez de `ReportParseError("unexpected_structure")`.
* **Problema semântico no `terrascan.py`:** O JSON real do Terrascan (`reports/.../terrascan/raw/terrascan.json`) possui:
  * `rule_name`: identificador camelCase sem espaços (ex.: `"networkPolicyEnabled"`, `"reme_noSecurityGroupAssociated"`, `"postgreSqlLogsEnabled"`).
  * `description`: frase descritiva em inglês idêntica ou muito próxima aos títulos de Checkov e tfsec (ex.: `"Ensure AKS cluster has Network Policy configured."`, `"Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server"`).
  * Ao mapear `rule_name -> title` e `description -> description`, `terrascan` fica sem título em linguagem natural, e `line` (apenas início do bloco `resource`, ex.: linha 1, 44, 73, 98, 105) tem `end_line = None`.

### C.3 Motor de Correlação e Deduplicação (`correlation/`)
O motor apresenta um desenho conceitual sólido e transparente:
* Não agrupa por arquivo ou severidade isolados.
* Trata identificadores diferentes como sinal inconclusivo (`outcome=None`), não como prova de distinção.
* Exige reciprocidade estrita no topo para `MATCHED` e melhor vínculo mútuo e único para `POSSIBLE_MATCH` (evitando o fecho transitivo espúrio).
* Exige consistência interna completa de clique (`_Merger`: todo par dentro de um grupo precisa ter vínculo no grafo e no máximo 1 unidade por ferramenta).
* Registra todos os vínculos não resolvidos em `links` com motivo explícito.

Entretanto, a auditoria identificou **3 problemas metodológicos reais** comprovados sobre a execução completa de 5 ferramentas (`reports/20261028T205940Z-27ef2f/`):

1. **Contaminação cross-tool no filtro `context_df` (`engine.py:49-60`):**
   * O código agrupa todas as unidades de um mesmo `(file, resource)` **independentemente da ferramenta** e ativa o corte se `len(us) >= context_df_min_units` (4).
   * Se um recurso possui 1 único problema detectado por 4 ferramentas (`CKV_AZURE_19`, `AVD-AZU-0045`, `kics:819d50fd...`, `AC_AZURE_0385` em `security_center.tf`), então `len(us) == 4` e radicais do próprio problema (`prici`, `stand`, `tier`, `secur`) aparecem em `>= 50%` das unidades do recurso, entrando em `extra_ctx`.
   * Consequência real medida: na execução de 3 ferramentas (`etapa4-real-1`), `CKV_AZURE_19 + kics:819d50fd + AVD-AZU-0045` formavam um grupo **`MATCHED` triplo**. Na execução de 4 ferramentas (`20261028T205940Z-27ef2f`), a mera entrada do Terrascan **expulsou `AVD-AZU-0045` do grupo confirmado** (fazendo `shared_findings_by_tool_pair` entre `checkov` e `tfsec` cair de 11 para 10 e entre `kics` e `tfsec` cair de 6 para 5!).
   * O mesmo fenômeno apagou todos os tokens temáticos de `azurerm_postgresql_configuration.thrtottling_config` e `azurerm_postgresql_configuration.example` em `sql.tf` (4 unidades = 1 por ferramenta).

2. **Interpretação posicional de `line` de bloco inteiro no Terrascan e no KICS (`rules.py:87, 108-123`):**
   * Quando `end_line` é `None` (caso de Terrascan e KICS), `make_unit` define `end = start`, dando `_span(u) == 1 <= narrow_span_max_lines (5)`, classificando qualquer achado com `end_line = None` como **localização estreita** (`narrow = True`).
   * No Terrascan, porém, `line` é frequentemente a linha de abertura do bloco `resource` (não do atributo específico!). Em `sql.tf`, `azurerm_postgresql_server.example` abre na linha `73` e fecha na `96`: `terrascan:AC_AZURE_0408` aponta `L73` (`span=1`), enquanto `kics:0437633b` aponta `L88` (`span=1`) e `tfsec:AVD-AZU-0020` aponta `L87-87`. A relação de linhas resulta em **`disjoint`**, gerando **falso conflito posicional** e rebaixando para `topic_with_conflict` (`0.3`).
   * Por outro lado, em `aks.tf`, `kics:f5342045` e `terrascan:AC_AZURE_0158` apontam ambos `L1` (início do bloco `azurerm_kubernetes_cluster.k8s_cluster`). Por terem `span=1` e `L1 == L1`, disparam `location_and_topic` (`STRONG`, `0.8`), enquanto `checkov:CKV_AZURE_7` (`L1-35`) e `tfsec:AVD-AZU-0043` (`L1-35`) formam outro grupo `MATCHED` via `rule_title_match` (`0.85`). Resultado: **o mesmo problema real (`AKS Network Policy`) aparece duplicado em dois grupos `MATCHED` distintos** (`['kics', 'terrascan']` e `['checkov', 'tfsec']`).

3. **Normalização de título e camelCase (`rules.py:72-74`, `text.py:24-34`):**
   * `title_key` só lê `f.title`. Como o Terrascan coloca `networkPolicyEnabled` em `title` e `"Ensure AKS cluster has Network Policy configured."` em `description`, `rule_title_match` nunca encontra identidade de título entre Terrascan e Checkov/tfsec.
   * `text.py` usa `[a-z0-9]+` após `.lower()`, sem quebrar camelCase (`reme_securityCenterPricingTier` vira `['reme', 'securitycenterpricingtier']` -> radical `'secur'` apenas, perdendo `'center'`, `'pricing'`, `'tier'`).

### C.4 Auditoria Completa das Métricas (`metrics/`)

O framework define e calcula **24 métricas** (`src/tfsa/metrics/definitions.py` e `compute.py`), nenhuma delas constituindo um "score único de segurança" (decisão metodologicamente acertada e explicitada). Abaixo está a auditoria exaustiva de todas as 24 métricas:

| # | ID (`definitions.py`) | Objetivo | Fórmula | Numerador / Denominador | Unidade | Condição de Validade / Indefinição | Limitações e Interpretação Correta |
|---|---|---|---|---|---|---|---|
| 1 | `raw_findings_by_tool` | Volume bruto por ferramenta | $N_t = |F_t|$ | Contagem / n/a | achados | Ferramenta `OK_*`; não OK $\to$ `not_applicable` | Contagem de registros reportados; não mede vulnerabilidades reais |
| 2 | `raw_findings_total` | Volume bruto somado | $\sum_{t \in OK} N_t$ | Soma / n/a | achados | $\ge 1$ ferramenta `OK_*` | Soma achados sobrepostos de ferramentas distintas; não é total de problemas |
| 3 | `consolidated_findings` | Faixa de achados consolidados | `not_merged` $= U - \sum_{M}(u_g-1)$; `merged` $= \text{not\_merged} - \sum_{P}(u_g-1)$ | n/a / n/a | achados consolidados | $\ge 1$ ferramenta `OK_*` | Depende de heurísticas de correlação; intra-ferramenta só colapsa duplicatas exatas |
| 4 | `confirmed_unique_findings` | Grupos com identidade decidida | $|MATCHED| + |DISTINCT_{\text{sem links}}|$ | Grupos decididos / n/a | grupos | $\ge 1$ ferramenta `OK_*` | Exclui incertos (`POSSIBLE_MATCH` e `DISTINCT` com links); "sem links" $\neq$ exclusividade provada |
| 5 | `possible_duplicates` | Incerteza agrupada | $|POSSIBLE\_MATCH|$ (grupos) e $\sum |m_g|$ (achados) | Contagem / n/a | grupos \| achados | $\ge 1$ ferramenta `OK_*` | Apenas melhores vínculos mútuos únicos; outros indícios ficam em `unresolved_links` |
| 6 | `unresolved_links` | Incerteza não agrupada | $|\{l \in links : l.\text{group\_id} = \text{null}\}|$ | Contagem / n/a | vínculos | $\ge 1$ ferramenta `OK_*` | Mede pares com indício não agrupado (ambiguidade, não reciprocidade, cross-group) |
| 7 | `severity_distribution_by_tool` | Perfil de severidade por ferramenta | $c_{t,s}$, proporção $= c_{t,s}/N_t$ | $c_{t,s}$ / $N_t$ | achados | Tool `OK_*`; valor sempre `computed` (contagem); `UNKNOWN` incluído | `UNKNOWN` não é severidade baixa; rótulos iguais têm semânticas diferentes por ferramenta |
| 8 | `severity_validity_coverage_by_tool` | Elegibilidade de severidade | $|\{f \in F_t : sev \neq UNKNOWN\}| / N_t$ | Válidos / $N_t$ | razão $[0,1]$ | $N_t > 0$ (se $N_t=0 \to$ `undefined`) | Explica por que certas ferramentas saem do cálculo de divergência (ex.: Checkov = 0.0) |
| 9 | `category_distribution_by_tool` | Perfil de categorias originais | $c_{t,k}$ por categoria original | $c_{t,k}$ / com categoria | achados | Ao menos 1 achado com `category` | Vocabulários próprios não normalizados (KICS vs Terrascan) |
| 10 | `category_coverage_by_tool` | Completude de categoria | $|\{f \in F_t : cat \neq null\}| / N_t$ | Com categoria / $N_t$ | razão $[0,1]$ | $N_t > 0$ | Indica ausência estrutural do campo em Checkov (sem API) e tfsec (0.0) |
| 11 | `affected_files` | Dispersão por arquivos `.tf` | $|\{file\_path \neq null\}|$ (global e por tool) | Arquivos distintos / n/a | arquivos | $\ge 1$ ferramenta `OK_*` | Depende da normalização de paths; arquivo com achado $\neq$ arquivo vulnerável |
| 12 | `findings_without_file` | Achados fora da correlação por falta de path | $|\{f : file\_path = null\}|$ | Contagem / n/a | achados | $\ge 1$ ferramenta `OK_*` | Esses achados nunca são correlacionados |
| 13 | `tool_execution` | Taxa de sucesso operacional | Contagens `ok`, `unavailable`, `failed`, `attempted` | Contagem / `attempted` | ferramentas | $\ge 1$ analisador selecionado | Inclui `terraform_validate`; avalia processo+relatório, não qualidade de detecção |
| 14 | `durations` | Custo temporal da execução | Duração por adaptador, soma das executadas e wall-clock total | Segundos / n/a | s | `UNAVAILABLE` $\to$ `not_applicable` | Execução sequencial; `Adapter._finish` usa UTC wall-clock em vez de `monotonic()` |
| 15 | `shared_findings_by_tool_pair` | Interseção confirmada par a par | $m_{a,b} = |\{g \in MATCHED_{cross}: a,b \in tools(g)\}|$ | $m_{a,b}$ / n/a | grupos | $\ge 2$ ferramentas de segurança `OK_*` | Grupos de 3+ ferramentas contam em todos os seus subpares; sensível a `context_df` |
| 16 | `exclusive_findings_by_tool` | Partição de achados por relação | $N_t = \text{shared} + \text{possibly} + \text{no\_evidence}$ | Classe / $N_t$ | achados | $\ge 2$ ferramentas `OK_*` | `no_counterpart_evidence` não prova exclusividade real (pode ser diferença de regras ou falso negativo da correlação) |
| 17 | `agreement_by_tool_pair` | Índice de Jaccard par a par | $J_{a,b} = m_{a,b} / (U_a + U_b - m_{a,b})$ | $m_{a,b}$ / $(U_a+U_b-m_{a,b})$ | razão $[0,1]$ | $\ge 2$ tools OK e união $> 0$ | Mede sobreposição sob regras heurísticas, não acurácia/correção |
| 18 | `possible_matches_by_tool_pair` | Pares com correspondência provável | $p_{a,b} = |\{g \in POSSIBLE: a,b \in tools(g)\}|$ | $p_{a,b}$ / n/a | grupos | $\ge 2$ ferramentas `OK_*` | Complementa $m_{a,b}$ registrando incerteza mútua não confirmada |
| 19 | `severity_divergence_by_tool_pair` | Taxa de discordância de severidade | $|\{g \in E_{a,b}: sev_a \neq sev_b\}| / |E_{a,b}|$ | Divergentes / $|E_{a,b}|$ | razão $[0,1]$ | $|E_{a,b}| > 0$ (grupos `MATCHED` com ambos $\neq UNKNOWN$) | Depende do mapeamento (ex.: `TRACE->INFO`); igualdade nominal não garante igual impacto |
| 20 | `severity_distance_by_tool_pair` | Magnitude média da divergência | $\sum_{E_{a,b}} |rank(sev_a)-rank(sev_b)| / |E_{a,b}|$ | Soma distâncias / $|E_{a,b}|$ | níveis ordinais | $|E_{a,b}| > 0$ | Escala ordinal (INFO=1..CRITICAL=5) não é métrica linear de risco |
| 21 | `severity_divergence_overall` | Divergência agregada entre pares | $\sum \text{divergentes} / \sum \text{elegíveis}$ | Pares divergentes / elegíveis | razão $[0,1]$ | $\sum |E_{a,b}| > 0$ | **Viés de ponderação:** um grupo de 3 ferramentas contribui com até 3 pares (peso 3x) |
| 22 | `severity_comparison_exclusions` | Transparência de elegibilidade | Grupos `MATCHED` excluídos por `UNKNOWN` | Excluídos / grupos do par | grupos | $\ge 1$ grupo `MATCHED` no par | Explica perda amostral em `severity_divergence` |
| 23 | `category_divergence_by_tool_pair` | Discordância taxonômica | Divergentes canônicos / elegíveis mapeados | Divergentes / mapeados | razão $[0,1]$ | Ambos têm `category` + mapeamento em `category_equivalences` | Sempre `undefined` com `category_equivalences: {}` |
| 24 | `correlated_percentage_by_tool`, `possibly_correlated_percentage_by_tool`, `consolidation_reduction`, `config_diagnostics`, `correlation_pairs_evaluated` | Taxa de correlação, redução de volume, erros Terraform e auditoria de pares | $C_t = \text{shared}_t/N_t$; $P_t = \text{possibly}_t/N_t$; $\Delta = N_{\text{raw}} - \text{consol}$; erros/avisos; pares por desfecho | Conforme fórmula | razão / achados / diag. / pares | $\ge 2$ OK para taxas comparativas; Validate OK para diagnósticos | Note: na soma global de `consolidated_findings`, se uma ferramenta tiver duplicatas exatas intra-ferramenta, `U_t < N_t`, mas em `possible_not_merged` a fórmula corretamente parte de $U$ e `consolidation_reduction` compara $N_{\text{raw}} - \text{consolidated}$ |

*Nota sobre contagem total:* Acima constam agrupadas no item 24 cinco métricas distintas, totalizando exatamente as **24 entradas de `DEFINITIONS`** em `src/tfsa/metrics/definitions.py` (todas com `status` explícito e verificado por `test_every_metric_has_a_complete_definition_and_vice_versa`).

**Observações críticas sobre as métricas:**
* Em `severity_divergence_overall`, grupos com 3 ou 4 ferramentas contribuem com $\binom{k}{2}$ pares (3 ou 6 pares), pesando mais que pares de 2 ferramentas — isso já é documentado na limitação ("Um grupo de 3 ferramentas contribui com até 3 pares").
* Não há métrica de **acobertura sintática/estrutural de código** estilo TerraMetrics (ex.: nº de recursos, linhas HCL, blocos analisados para normalizar densidade de achados por KLOC ou por recurso), o que seria valioso para comparar alvos de tamanhos distintos sem confundir quantidade de achados com insegurança.
* `metrics/compute.py:168` e `correlated_percentage_by_tool` para `scope="all"` usam `N_t` no denominador (soma correta de achados brutos).

### C.5 Integridade e Relatórios (`integrity/`, `reporting/`)
* As 10 verificações em `integrity/checks.py` garantem cadeia auditável: `raw_report_hashes`, `terraform_files_unchanged`, `counts_manifest_vs_source`, `tool_declared_totals`, `source_traceability`, `normalization_reproducible`, `partition`, `group_consistency`, `diagnostics_separated` e `metric_partitions`.
* **Lacunas encontradas no código original:**
  1. `integrity/source.py:80-92`: `declared_total` não implementava `Tool.TERRASCAN`, ignorando `results.scan_summary.violated_policies` (`14` na execução real).
  2. `integrity/source.py:58-62`: `source_mismatches` para `TERRASCAN` não validava `title` (`rule_name`), `category` nem `resource` (`resource_type.resource_name`), e `diagnostic_mismatches` não validava `detail` nem `end_line`.
  3. `integrity/checks.py:126-138`: `normalization_reproducible` conferia apenas `findings` de `normalized.json` e ignorava `diagnostics`, fazendo o `terraform_validate` passar trivialmente (`{} == {}`) mesmo se `diagnostics` em `normalized.json` fosse adulterado.
  4. `integrity/consolidation.py:55`: `separation_failures` não verificava duplicidade de `diagnostic_id`.
* **Relatórios (`reporting/`):**
  * `html_writer.py` + `report.html.j2`: HTML totalmente autocontido, com escape automático do Jinja2, `data-*` atributos testados para consistência 1:1 com o JSON e filtros JS client-side funcionando.
  * `csv_writer.py`: Neutraliza células iniciadas por `=`, `+`, `-`, `@`, `\t`, `\r` prefixando `'`, prevenindo CSV Formula Injection.
  * `json_writer.py`: Serialização Pydantic validada contra `docs/schema/consolidated_report.schema.json`.

### C.6 Testes Automatizados (`tests/`)
* Suíte existente antes das alterações: **328 testes passando + 1 módulo `e2e` pulado** (requer `TERRAGOAT_PATH`).
* Pontos fortes: testes unitários rigorosos para invariantes de modelo, normalizadores reais (Checkov/tfsec/KICS), rastreabilidade RFC 6901, correlação sintética e caracterização real, partição aleatória (property-like), métricas com denominadores zero e severidades ausentes, integridade contra adulteração de `raw/`, consistência HTML×JSON, segurança do runner e CLI.
* Lacunas encontradas:
  * Não havia fixtures **reais** de `terrascan` nem de `terraform_validate` em `tests/fixtures/` (apenas sintéticas), apesar de existirem saídas reais em `reports/20261028T205940Z-27ef2f/`.
  * Consequentemente, `test_normalizers_real.py` e `test_traceability.py` não cobriam Terrascan nem Terraform Validate com dados reais.

---

## D. Problemas Identificados

| ID | Severidade | Componente / Arquivo | Descrição e Evidência | Consequência | Solução Recomendada |
|---|---|---|---|---|---|
| **PROB-01** | **ALTO** | `src/tfsa/correlation/engine.py:49-60` | Filtro `context_df` conta unidades por `(file, resource)` somando **todas as ferramentas**. Evidência real em `reports/20261028T205940Z-27ef2f`: ao incluir o Terrascan em `security_center.tf` (`pricing`, 4 achados = 1 por ferramenta), tokens de `AVD-AZU-0045` tornam-se "ubíquos" e o grupo `MATCHED` triplo `checkov+kics+tfsec` perde o `tfsec` (caindo `checkov+tfsec` de 11 para 10 e `kics+tfsec` de 6 para 5). | Penaliza a correlação justamente quando mais ferramentas concordam sobre o mesmo problema em um recurso com poucos achados. | Calcular frequência documental **por ferramenta** (ou filtrar apenas tokens que aparecem em $\ge 2$ unidades distintas da *mesma* ferramenta no recurso), submetendo a mudança metodológica ao autor (Grupo de Alto Impacto). |
| **PROB-02** | **ALTO** | `src/tfsa/normalization/terrascan.py:63-64`, `src/tfsa/correlation/rules.py:72-88, 108-123` | Terrascan coloca ID camelCase em `rule_name` (mapeado para `title`) e o título descritivo em `description`; além disso, `line` aponta início do bloco `resource` com `end_line=None` (`span=1`, tratado como "estreito"). Evidência: `aks.tf` (`Network Policy`) gera dois grupos `MATCHED` separados (`kics+terrascan` e `checkov+tfsec`); `sql.tf` (`AC_AZURE_0408`) gera falso conflito posicional contra `kics` (`L73` vs `L88`). | Subestima correlação com Terrascan, impede `rule_title_match` e pode dividir um mesmo problema em dois grupos `MATCHED` distintos. | Extrair título legível ou considerar `description` em `title_key` quando `title` não tiver palavras suficientes; quebrar camelCase na tokenização; e não tratar ponto único na linha de abertura do bloco como localização estreita conflitante sem conhecer o fim do bloco (mudança metodológica sujeita a aprovação). |
| **PROB-03** | **ALTO** | `docs/` e `tests/fixtures/` vs `reports/20261028T205940Z-27ef2f/` | `docs/execution.md`, `docs/severity-mapping.md`, `docs/correlation.md`, docstrings em `terrascan.py` / `terraform_validate.py` e `tests/fixtures/README.md` afirmam que Terrascan e Terraform Validate nunca concluíram em execução real, mas `reports/20261028T205940Z-27ef2f/` contém execução real bem-sucedida das 5 ferramentas (`terrascan` 14 achados, `terraform_validate` 35 diagnósticos). | Documentação contradiz artefatos presentes no próprio diretório; falta validação em testes sobre as saídas reais dessas duas ferramentas. | Atualizar documentação com ambos os cenários (offline/sandbox vs execução com rede), promover saídas reais para `tests/fixtures/` e adicionar testes reais (**implementado nesta evolução**). |
| **PROB-04** | **MÉDIO** | `src/tfsa/integrity/source.py:22-92` | `declared_total` não suportava `Tool.TERRASCAN` (`results.scan_summary.violated_policies`); `source_mismatches` para `TERRASCAN` não conferia `title`, `category`, `resource`; `diagnostic_mismatches` não conferia `detail` nem `end_line`. | Verificação `tool_declared_totals` ignorava Terrascan (`sem total declarado verificável: terrascan`) e rastreabilidade era parcial. | Implementar checagem completa para `TERRASCAN` e `ConfigDiagnostic` (**implementado nesta evolução**). |
| **PROB-05** | **MÉDIO** | `src/tfsa/integrity/checks.py:126-138`, `consolidation.py:55` | `normalization_reproducible` ignorava `diagnostics` ao comparar `normalized.json` do scan com a re-normalização; `separation_failures` não checava unicidade de `diagnostic_id`. | Adulteração de `diagnostics` em `normalized.json` passaria na checagem de reprodutibilidade. | Comparar também `diagnostics` em `normalization_reproducible` e checar unicidade de `diagnostic_id` (**implementado nesta evolução**). |
| **PROB-06** | **MÉDIO** | `src/tfsa/normalization/terraform_validate.py`, `adapters/terraform_validate.py`, `pipeline.py` | `ValidateResult` sem `skipped: list[SkippedRecord]` quebra a invariante `diagnostics + skipped == source_records` se um diagnóstico sem `summary` for pulado; `TerraformValidateAdapter.parse` não validava `warning_count`; `init_timeout_seconds: null` quebrava `float(None)`; `load_run` não encapsulava erros de `targets`/`started_at` em `RunLoadError`. | Falha de invariante em `counts_manifest_vs_source` ou exceção não tratada na CLI em manifestos/configurações defeituosas. | Adicionar `skipped` ao `ValidateResult`, checar `warning_count` (excluindo `bool`), proteger `init_timeout_seconds` e estender `try/except` em `load_run` (**implementado nesta evolução**). |
| **PROB-07** | **MÉDIO** | `src/tfsa/normalization/checkov.py:42` | `failed = results.get("failed_checks") or []` não verifica se `failed_checks` é `list`. | `TypeError` não tratado em JSON malformado onde `failed_checks` seja int/str/dict, escapando de `ReportParseError`. | Validar `isinstance(raw_failed, list)` e levantar `ReportParseError("unexpected_structure", ...)` (**implementado nesta evolução**). |
| **PROB-08** | **MÉDIO** | `src/tfsa/adapters/base.py:227,356` | `Adapter._finish` mede `duration_seconds` usando diferença de `datetime.now(UTC)` (wall clock), sujeita a saltos NTP/WSL2 (evidência: `terraform_validate` registrou `7.136s` total para passo `init` de `8.31s`). | Durações por ferramenta inconsistentes com durações dos seus próprios passos. | Medir duração do adaptador com `time.monotonic()` (**implementado nesta evolução**). |
| **PROB-09** | **BAIXO** | `src/tfsa/orchestration/orchestrator.py`, `adapters/base.py`, `pipeline.py` | Função `_sha256`/`sha256_file` duplicada 3 vezes; `resolve_targets` busca `*.tf` sem excluir `.terraform/` (diferente de `_write_manifest` que exclui `.terraform`). | Duplicação de código e possível falso positivo de diretório alvo caso só exista `.terraform`. | Reutilizar helper único de SHA-256 e ignorar `.terraform` em `resolve_targets` (**implementado nesta evolução**). |
| **PROB-10** | **BAIXO** | `src/tfsa/adapters/runner.py`, raiz do projeto | Em timeout, apenas o filho direto recebe kill (netos no grupo podem sobreviver se o subprocesso ignorar/derivar); falta `README.md` na raiz do projeto; não há inicialização Git em `/home/pesquisador/tfsa/tfsa`. | Limitação operacional documentada em timeouts complexos e ausência de guia de entrada na raiz. | Criar `README.md` (**implementado nesta evolução**); inicializar Git e avaliar `os.killpg` com `Popen` como melhoria futura controlada. |
| **PROB-11** | **INFORMATIVO** | Escopo de formatos e ferramentas | Apenas JSON nativo (sem SARIF); `tfsec` em manutenção e `terrascan` arquivado pela Tenable; `Checkov` sem severidade/categoria offline (sem API key Prisma); `terraform_validate` depende da compatibilidade da versão de provider baixada pelo `init` com os `.tf` legados do TerraGoat. | Limita comparação de severidade ao par `kics × tfsec` e `kics × terrascan`; categorias não comparáveis sem `category_equivalences`. | Documentar explicitamente no TC como achado empírico da pesquisa; avaliar suporte opcional a SARIF/Trivy como trabalho futuro. |

---

## E. Fundamentação Teórica e Aderência Acadêmica

### E.1 Análise Comparativa dos Trabalhos Relacionados

> **Nota metodológica de transparência:** A consulta aos 5 artigos abaixo foi realizada por meio de buscas bibliográficas em índices públicos, metadados acadêmicos, resumos oficiais (*abstracts*) e repositórios públicos associados (como arXiv e GitHub), **não** tendo sido lidos os PDFs integrais completos de todas as publicações nesta sessão. Todos os dados listados como fatos dos artigos refletem estritamente o que foi confirmado nessas fontes; as comparações e oportunidades de aproveitamento são recomendações técnicas desta auditoria.

#### 1. Singh et al. (2024) — *Fortifying Cloud DevSecOps Security Using Terraform Infrastructure as Code Analysis Tools*
* **Autores confirmados:** Rashika Singh, Abel Yeboah-Ofori, Saurabh Kumar e Aishat Ganiyu.
* **Objetivo:** Analisar desafios de segurança em IaaS/IaC com Terraform e demonstrar a adoção de ferramentas de análise estática (SAST para IaC) em fluxos DevSecOps para detectar erros de configuração antes do `terraform apply` (*shift-left*).
* **Metodologia e Ferramentas:** Avaliação aplicada de ferramentas de análise estática para Terraform (incluindo Checkov, tfsec, Terrascan e KICS) contra riscos como exposição de rede, armazenamento inseguro, ausência de criptografia e credenciais expostas em scripts Terraform. *(Detalhes numéricos específicos de experimentos do artigo não confirmados integralmente sem acesso ao texto completo).*
* **Métricas / Contribuições:** Sistematiza práticas de integração em estágios de pré-commit, PR e avaliação de plano, mitigando vetores de ataque como RCE, injeção, MITM e alteração não autorizada.
* **Limitações vs `tfsa`:** Trata as ferramentas de análise em pipelines ou comparações qualitativas sem propor um esquema canônico unificado ou motor de correlação automática pós-análise entre múltiplas ferramentas.
* **Conceitos aproveitáveis no `tfsa`:** Reforça a justificativa de segurança estática *pré-deploy* (recusando `apply`/`destroy`), o alinhamento das 4 ferramentas de segurança e a possibilidade futura de estender o `tfsa` para aceitar JSON de `terraform plan` no Checkov.

#### 2. Begoug et al. (2024) — *TerraMetrics: An Open Source Tool for Infrastructure-as-Code (IaC) Quality Metrics in Terraform*
* **Autores e Publicação confirmados:** Mahi Begoug, Moataz Chouchen e Ali Ouni, *ICPC '24 (32nd IEEE/ACM International Conference on Program Comprehension)*, pp. 450–454; repositório `stilab-ets/terametrics`.
* **Objetivo:** Medir, caracterizar e apoiar a manutenibilidade e compreensibilidade de código Terraform (HCL).
* **Metodologia e Métricas propostas:** Análise estática direta sobre código HCL para extrair um catálogo de **40 métricas de qualidade estrutural** medidas primordialmente no **nível de bloco** (complexidade, tamanho, acoplamento e propriedades sintáticas de blocos `.tf`).
* **Contribuições e Limitações:** Fornece ferramenta aberta dedicada à qualidade estrutural de HCL; contudo, **não é um scanner de vulnerabilidades de segurança** nem consolida relatórios de terceiros.
* **Diferença fundamental para o `tfsa`:** O `tfsa` calcula métricas de **consolidação, divergência e cobertura de segurança** derivadas das saídas de analisadores externos, enquanto o TerraMetrics mede **qualidade estrutural intrínseca do código HCL**. Conforme recomendado pelo escopo do TC, essas dimensões não devem ser confundidas.
* **Conceitos aproveitáveis:** A granularidade **em nível de bloco** (`tipo.rótulo`) do TerraMetrics valida a decisão do `tfsa` de usar `resource` (`tipo.rótulo`) como unidade chave de ancoragem; futuramente, métricas simples de tamanho estrutural (nº de recursos `.tf`, LOC HCL) podem servir como **denominador de contexto** (densidade de achados por bloco), sem jamais misturar qualidade estrutural com severidade de risco.

#### 3. Kosbar & Hamdaqa (2025) — *Smells-sus: Sustainability Smells in IaC*
* **Autores e Publicação confirmados:** Seif Kosbar e Mohammad Hamdaqa (Polytechnique Montréal), *2025* (arXiv / IEEE/ACM MSR '25).
* **Objetivo:** Identificar, definir e medir a prevalência de *sustainability smells* (padrões que causam desperdício de recursos, subutilização ou custo financeiro/energético desnecessário) em scripts Terraform.
* **Metodologia e Ferramentas:** Abordagem de teoria fundamentada mapeando boas práticas de AWS, Azure e GCP para definir **7 sustainability smells**, validados por pesquisa com 19 praticantes; análise empírica em **28.327 scripts Terraform** de 395 repositórios (1.860 inspecionados manualmente e 26.467 analisados em escala).
* **Contribuições e Achados:** Identificou que o smell mais prevalente foi *Monolithic Infrastructure* (~9,67% dos scripts) e mostrou que a causa raiz depende da combinação entre estrutura do script, parâmetros de configuração e contexto de implantação.
* **Limitações e Diferenças vs `tfsa`:** Foca em eficiência/sustentabilidade (não em vulnerabilidades de segurança nem agregação de múltiplos scanners).
* **Conceitos aproveitáveis:** Demonstra que achados em IaC vão além de segurança clássica (assim como o `tfsa` já separa `ConfigDiagnostic` de `Finding` de segurança). Para trabalhos futuros, o modelo canônico do `tfsa` poderia acomodar um terceiro eixo tipado (`SustainabilitySmell` ou campo `domain = security | config_diagnostic | sustainability`) sem contaminar as métricas de segurança.

#### 4. Rahman, Parnin e Williams (2019) — *The Seven Sins: Security Smells in Infrastructure as Code Scripts*
* **Autores e Publicação confirmados:** Akond Rahman, Chris Parnin e Laurie Williams (NC State University), *ICSE '19 (41st International Conference on Software Engineering)*.
* **Objetivo:** Definir uma taxonomia empírica de *security smells* recorrentes em scripts IaC e criar detecção automatizada.
* **Metodologia e Ferramentas:** Análise qualitativa de **1.726 scripts IaC** (Puppet/Chef/Ansible) para construir a taxonomia dos "sete pecados" e desenvolvimento do linter estático **SLIC** (*Security Linter for Infrastructure as Code scripts*), aplicado sobre **15.232 scripts** de 293 repositórios (encontrando **21.201 ocorrências**, com mediana de vida de 20 meses para segredos hardcoded e até 98 meses).
* **Métricas / Taxonomia ("Seven Sins"):** (1) *Admin by default*, (2) *Empty password*, (3) *Hard-coded secret*, (4) *Invalid IP address binding* (`0.0.0.0`), (5) *Suspicious comment*, (6) *Use of HTTP without TLS*, (7) *Use of weak cryptographic algorithms*.
* **Limitações e Diferenças vs `tfsa`:** SLIC foi concebido para linguagens de gerenciamento de configuração (Puppet etc.) com análise baseada em regras AST próprias de uma única ferramenta, sem consolidar scanners heterogêneos de Terraform.
* **Conceitos aproveitáveis:** A taxonomia dos *Seven Sins* oferece um **candidato ideal de vocabulário canônico de alto nível** para configurar `metrics.category_equivalences` (ou mapear temas comuns entre KICS, Terrascan, Checkov e tfsec, especialmente para `Hard-coded secret`, `HTTP without TLS` e `Invalid IP binding`), permitindo que `category_divergence_by_tool_pair` passe a ser efetivamente computada em experimentos controlados do TC.

#### 5. Saavedra e Ferreira (2022) — *GLITCH: Automated Polyglot Security Smell Detection in Infrastructure as Code*
* **Autores e Publicação confirmados:** Nuno Saavedra e João F. Ferreira, *ASE '22 (37th IEEE/ACM International Conference on Automated Software Engineering)*; preprint `arXiv:2205.14371`; repositório `sr-lab/GLITCH`.
* **Objetivo:** Superar a fragmentação entre ferramentas específicas de cada tecnologia IaC propondo detecção **poliglota** automatizada de security smells.
* **Metodologia e Ferramentas:** Traduz scripts de múltiplas tecnologias (originalmente Ansible, Chef e Puppet; posteriormente estendido para outras como Terraform/Docker) para uma **Representação Intermediária (IR) unificada**, sobre a qual os detectores de security smells são implementados uma única vez. Avaliado sobre **196.755 scripts** (>12,2 milhões de LOC), alcançando maior precisão e revocação frente a ferramentas específicas anteriores.
* **Diferenças fundamentais vs `tfsa`:** O GLITCH unifica **antes da detecção** (IR única no nível da AST da infraestrutura); o `tfsa` unifica **após a detecção** (modelo canônico de resultados provenientes de scanners heterogêneos independentes de mercado).
* **Conceitos aproveitáveis:** O conceito de IR por propriedades de recursos/atributos do GLITCH inspira a extração estrutural no `tfsa`: quanto mais o `tfsa` consegue normalizar o par `(recurso, caminho_de_atributo)` (como já faz entre `checkov.evaluated_keys` e `kics.search_key`), maior a precisão da correlação sem depender apenas de texto livre.

### E.2 Comparação com os Objetivos do TC (Seção 14)

| Objetivo do TC | Classificação | Justificativa com Evidências (Código, Testes e Execuções) |
|---|---|---|
| **1. Comparar os resultados provenientes de Checkov, tfsec, Terraform Validate, Terrascan e KICS** | **IMPLEMENTADO E VALIDADO** (com ressalva sobre cobertura experimental de Terrascan/Validate nos testes antes desta auditoria) | Todos os 5 adaptadores e normalizadores existem (`adapters/`, `normalization/`), foram executados com sucesso em conjunto na execução real `reports/20261028T205940Z-27ef2f/` sobre TerraGoat `terraform/azure` (175 Checkov, 86 tfsec, 93 KICS, 14 Terrascan, 35 diagnósticos Validate), separando corretamente o Terraform Validate. |
| **2. Considerar tipos de vulnerabilidades, severidades, categorias e formatos de relatórios** | **PARCIALMENTE IMPLEMENTADO** | Severidades (com `UNKNOWN` explícito) e categorias originais estão modeladas e medidas. Porém: (a) **apenas JSON** é suportado (SARIF não foi implementado); (b) `category_equivalences` está vazio (`{}`), mantendo `category_divergence_by_tool_pair` sempre `undefined` mesmo quando KICS e Terrascan informam categorias; (c) Terrascan `rule_name` (camelCase) está no campo `title` em vez do enunciado legível. |
| **3. Desenvolver um framework capaz de coletar, processar, correlacionar e apresentar os resultados** | **IMPLEMENTADO E VALIDADO** (correlação **NECESSITA REVISÃO METODOLÓGICA** para cenários 4+ ferramentas e Terrascan) | Pipeline CLI completo (`scan` + `report` offline), normalização determinística, correlação explicável, 24 métricas, 10 checagens de integridade e saída JSON/HTML/CSV passando em 328 testes unitários/integração. Todavia, `context_df` cross-tool e semântica de `title`/linha do Terrascan causam perda de grupos confirmados na execução real de 5 ferramentas (PROB-01 e PROB-02). |
| **4. Aplicar o framework sobre ambientes Terraform selecionados** | **IMPLEMENTADO E VALIDADO** (parcialmente restrito a `terraform/azure` do TerraGoat) | Aplicado sobre `terragoat/terraform/azure` (commit `729f8da`, 17 arquivos `.tf`) em `etapa4-real-1` (3 OK + 1 TIMEOUT + 1 UNAVAILABLE) e em `reports/20261028T205940Z-27ef2f` (5/5 OK). Os demais diretórios do TerraGoat (`terraform/aws`, `terraform/gcp`, etc.) ainda não possuem execuções registradas no projeto. |
| **5. Verificar a consistência das métricas e a capacidade de unificação** | **IMPLEMENTADO, MAS NÃO VALIDADO CONTRA GABARITO** / **NECESSITA REVISÃO METODOLÓGICA** (correlação 4+ tools) | Consistência matemática e partição das métricas são garantidas por invariantes Pydantic e verificadas em runtime (`metric_partitions`, `partition`, `group_consistency`). Entretanto, **não há ground truth anotado** para medir precisão/revocação da unificação, e o comportamento de unificação com 4 ferramentas apresentou regressão em `security_center.tf` e fragmentação em `aks.tf`. |

#### Funcionalidades Extras em Relação aos Objetivos
* **Suite de Integridade de 10 verificações (`integrity/`):** Altamente útil e academicamente defensável para garantir autenticidade/reprodutibilidade dos experimentos do TC (embora não pedida explicitamente nos 5 tópicos, é um grande diferencial positivo, sem complexidade excessiva).
* **Suporte a múltiplos alvos em uma execução (`targets[]`):** Útil e limpo para futuras execuções em AWS/GCP/Azure do TerraGoat.

---

## F. Validação Experimental — TerraGoat (`terraform/azure`)

Comparação direta entre a execução preservada da Etapa 4 (`docs/evidence/etapa4-real-report/consolidated.json`) e a execução real completa mais recente com as 5 ferramentas operacionais (`reports/20261028T205940Z-27ef2f/report/terraform_azure/consolidated.json`), ambas sobre o mesmo alvo (`terragoat/terraform/azure`, commit `729f8da62c6a85ce4af5ad3d123de97776d954c4`, 17 arquivos `.tf`):

| Dimensão | `etapa4-real-1` (3 ferramentas OK) | `20261028T205940Z-27ef2f` (5 ferramentas OK) | Observação da Auditoria |
|---|---|---|---|
| **Checkov** | v3.3.29 — `OK_WITH_FINDINGS` (175 achados, 100% `UNKNOWN`) | v3.4.0 — `OK_WITH_FINDINGS` (175 achados, 100% `UNKNOWN`) | Conjunto de achados preservado entre v3.3.29 e v3.4.0 |
| **tfsec** | v1.28.14 — `OK_WITH_FINDINGS` (86 achados: 8C/6H/53M/19L) | v1.28.14 — `OK_WITH_FINDINGS` (86 achados: 8C/6H/53M/19L) | Idêntico |
| **KICS** | v2.1.20 — `OK_WITH_FINDINGS` (93 achados: 20H/50M/10L/13I) | v2.1.20 — `OK_WITH_FINDINGS` (93 achados: 20H/50M/10L/13I) | Idêntico |
| **Terrascan** | v1.19.9 — `TIMEOUT` (45s; DNS `registry.terraform.io`) | v1.19.9 — `OK_WITH_FINDINGS` (14 achados: 5H/8M/1L; 1.66s) | Todas as 5 categorias originais preenchidas |
| **Terraform Validate** | `UNAVAILABLE` | v1.17.0 — `OK_WITH_FINDINGS` (35 diagnósticos: 34 errors, 1 warning) | Erros devido a recursos/argumentos depreciados no provider `azurerm` atual vs código legado do TerraGoat; 0 achados de segurança (separados) |
| **Total achados brutos** | 354 | **368** (+14 Terrascan) | 0 ignorados (`skipped=0`) |
| **Grupos `MATCHED`** | 29 (18 C+K, 6 C+K+T, 5 C+T) | **33** (19 C+K, 5 C+K+T, 5 C+T, 4 K+Ts) | **Anomalia:** C+K+T caiu de 6 para 5 porque `AVD-AZU-0045` foi expulso pelo `context_df` em `security_center.tf` |
| **Grupos `POSSIBLE_MATCH`** | 43 (95 achados) | **46** (102 achados) | 2 C+Ts e 2 T+Ts adicionados |
| **Grupos `DISTINCT`** | 195 | **195** | — |
| **Vínculos não resolvidos** | 104 | **137** | — |
| **Consolidados (`not_merged` / `merged`)** | 319 / 267 | **330 / 274** | Redução de 10.3% (`not_merged`) a 25.5% (`merged`) |
| **Divergência de severidade** | `kics × tfsec`: 3/6 (0.500) | `kics × tfsec`: **2/5 (0.400)**; `kics × terrascan`: **3/4 (0.750)**; agregado: **5/9 (0.556)** | A queda de 6 para 5 pares elegíveis em `kics × tfsec` reflete diretamente o bug do `context_df` |
| **Integridade (`overall`)** | `passed` (no ambiente original) / `passed_with_unchecked` (fora dele) | `passed_with_unchecked` (aqui, pois `/home/pesquisador/terragoat` não está montado) | `tool_declared_totals` verificava apenas 3 de 4 ferramentas (faltava Terrascan) |

---

## G. Plano de Sugestões de Melhoria e Evolução

### Grupo 1 — Correções Prioritárias (Implementação Imediata — Baixo Risco e Alta Confiança)
1. **Completar rastreabilidade e totais declarados do Terrascan e Validate (`src/tfsa/integrity/source.py`):**
   * *Problema:* `declared_total` ignorava Terrascan (`results.scan_summary.violated_policies`); `source_mismatches` do Terrascan não validava `title`, `category`, `resource`; `diagnostic_mismatches` não validava `detail` e `end_line`.
   * *Critério de validação:* `tool_declared_totals` passa a checar `4` ferramentas (`n_checked == 4` na execução real de 5 ferramentas) e testes unitários provam detecção de divergências.
2. **Completar verificação de reprodutibilidade e unicidade de diagnósticos (`src/tfsa/integrity/checks.py`, `consolidation.py`):**
   * *Problema:* `normalization_reproducible` não comparava `diagnostics` de `normalized.json`; `separation_failures` não verificava duplicação de `diagnostic_id`.
   * *Critério de validação:* Teste de integração detectando adulteração de `diagnostics` em `normalized.json`.
3. **Preservar `SkippedRecord` no `terraform_validate` e blindar parsers (`normalization/terraform_validate.py`, `adapters/terraform_validate.py`, `normalization/checkov.py`, `pipeline.py`):**
   * *Problema:* Faltava `skipped` em `ValidateResult`, checagem de `warning_count`, proteção contra `bool` e `init_timeout_seconds=None`, validação de tipo de `failed_checks` no Checkov e captura de erros estruturais no `load_run`.
   * *Critério de validação:* Novos testes unitários de robustez aprovados; invariante `diagnostics + skipped == source_records` mantida.
4. **Corrigir medição de duração monotônica em `Adapter._finish` (`src/tfsa/adapters/base.py`):**
   * *Problema:* Duração calculada via `datetime.now(UTC)` sujeita a saltos de relógio (inconsistente com `StepRecord.duration_seconds`).
   * *Critério de validação:* Todos os testes de adaptadores/orquestrador passam; duração é sempre não-negativa e coerente com os passos.

### Grupo 2 — Melhorias Recomendadas (Implementação Imediata / Curto Prazo)
5. **Eliminar duplicação de `_sha256` e ignorar `.terraform` em `resolve_targets` (`orchestration/orchestrator.py`).**
6. **Incorporar fixtures reais de Terrascan e Terraform Validate em `tests/fixtures/` e ampliar testes reais (`test_normalizers_real.py`, `test_traceability.py`).**
7. **Atualizar documentação (`docs/execution.md`, `docs/severity-mapping.md`, `docs/correlation.md`, `docs/evidence/README.md`) e criar `README.md` na raiz do projeto**, refletindo fielmente os resultados da execução completa de 5 ferramentas sem apagar o registro das limitações do ambiente isolado.

### Mudanças de Maior Impacto (Requerem Aprovação Metodológica Antes da Implementação — Seção 18)
As alterações abaixo **modificam os critérios de correlação e/ou valores medidos das métricas** (alterando números consolidados e asserções de caracterização nos testes); por isso são documentadas aqui para decisão explícita do autor:

1. **[IMPACTO ALTO] Corrigir o cálculo de `context_df` em `src/tfsa/correlation/engine.py`:**
   * *Proposta:* Contar frequência documental **por ferramenta** (`(u.tool, u.file, u.resource)` ou exigindo presença em $\ge 2$ unidades da mesma ferramenta antes de considerar um radical como contexto ubíquo de um recurso), em vez de somar unidades de ferramentas distintas.
   * *Impacto esperado:* Preserva `AVD-AZU-0045` no grupo `MATCHED` triplo `['checkov', 'kics', 'tfsec']` em `security_center.tf` mesmo com 4 ferramentas executadas, restaurando a consistência monotônica (adicionar uma 4ª ferramenta não deve destruir grupos confirmados das outras 3).
   * *Consequência metodológica:* Altera a lógica do filtro de tokens ubíquos descrita em `docs/correlation.md` e os resultados de `reports/20261028T205940Z-27ef2f/` (provavelmente também em `sql.tf`).
2. **[IMPACTO ALTO] Corrigir representação de título e linha de bloco do Terrascan (`src/tfsa/normalization/terrascan.py`, `src/tfsa/correlation/rules.py`, `src/tfsa/correlation/text.py`):**
   * *Proposta:* (a) Normalizar camelCase em `text.py` ou no `title_key`; (b) em `terrascan.py`, considerar mapear um título legível ou incluir `description` na avaliação de `title_key` (preservando `rule_name` em `evidence` ou `rule_aliases`), pois `description` do Terrascan tem correspondência direta com os títulos de Checkov/tfsec; (c) distinguir ferramenta que reporta **linha única de abertura do bloco** de ferramenta que reporta **linha exata do atributo**, evitando que `line` de início de bloco com `end_line=None` dispare `narrow=True` ou falso conflito `disjoint` contra linhas internas do mesmo recurso.
   * *Consequência metodológica:* Aumenta a correlação do Terrascan (especialmente `aks.tf`, `sql.tf`, `application_gateway.tf`, `key_vault.tf`), modificando os grupos `MATCHED`/`POSSIBLE_MATCH` e as contagens de caracterização existentes.
3. **[IMPACTO MÉDIO] Definir mapeamento inicial de `metrics.category_equivalences` inspirado nos *Seven Sins* / taxonomia comum:**
   * *Proposta:* Preencher um mapeamento explícito e auditável em `config/` (ex.: mapeando `Encryption`, `Access Control` / `Identity and Access Management`, `Networking and Firewall` / `Infrastructure Security`, `Observability` / `Logging and Monitoring`, `Availability` / `Resilience`, `Best Practices` / `Security Best Practices`) para habilitar `category_divergence_by_tool_pair` entre KICS e Terrascan.
   * *Consequência metodológica:* Torna a métrica `category_divergence_by_tool_pair` computada no par `kics × terrascan` sob uma taxonomia explícita definida pelo autor.

### Grupo 3 — Melhorias Futuras (Fora do Escopo Imediato do Protótipo)
* **Validação empírica com *ground truth*:** Criar conjunto anotado manualmente pelo autor (ex.: 100 pares amostrados de `terragoat/terraform/azure` e `terragoat/terraform/aws`) para medir precisão, revocação e F1 do motor de correlação.
* **Suporte a SARIF 2.1.0 e sucessor do tfsec (Trivy):** Adicionar adaptador para `trivy config --format json/sarif`, mitigando a obsolescência de `tfsec` e do arquivado `terrascan`.
* **Expansão experimental do TerraGoat:** Executar e validar alvos `terraform/aws` e `terraform/gcp` (incluindo subdiretórios de módulos) e inicializar repositório Git com versionamento formal e `os.killpg` em `runner.py`.
* **Métricas estruturais de contexto (inspiradas no TerraMetrics) e extensão de *Sustainability Smells* (Smells-sus):** Adicionar contagem de blocos/recursos HCL como denominador de contexto sem misturar com risco de segurança.
