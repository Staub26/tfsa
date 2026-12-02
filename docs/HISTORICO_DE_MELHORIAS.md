# Histórico de Melhorias Implementadas — `tfsa`

Este registro documenta todas as alterações proativas realizadas durante a auditoria técnica e acadêmica do framework `tfsa` (Grupo 1 — Correções Prioritárias e Grupo 2 — Melhorias Recomendadas de baixo risco e alta confiança). Alterações de maior impacto metodológico (critérios/filtros de correlação e mapeamento de categorias) foram especificadas e submetidas à aprovação em `docs/AUDITORIA_TECNICA_E_ACADEMICA.md` sem modificação prematura dos resultados experimentais.

---

## Melhoria 1 — Rastreabilidade completa e verificação de total declarado para Terrascan e Terraform Validate

* **Problema identificado:**
  1. `declared_total()` em `src/tfsa/integrity/source.py` não suportava `Tool.TERRASCAN`, fazendo `tool_declared_totals` ignorar o Terrascan mesmo quando o relatório real declara `results.scan_summary.violated_policies` (ex.: `14` em `reports/20261028T205940Z-27ef2f/`).
  2. `source_mismatches()` para `Tool.TERRASCAN` não validava `title` (`rule_name`), `category` nem `resource` (`resource_type.resource_name`).
  3. `diagnostic_mismatches()` não verificava se `rec` é um objeto (`dict`), nem conferia `detail` ou `end_line` do `ConfigDiagnostic`.
* **Alteração realizada:**
  * Adicionado suporte a `Tool.TERRASCAN` em `declared_total()` lendo `doc["results"]["scan_summary"]["violated_policies"]` (validando `int` não booleano).
  * Adicionada comparação de `title`, `category` e `resource` em `source_mismatches()` para `Tool.TERRASCAN` (usando `_clean_opt` para equivaler strings vazias/espaços a `None` como nos normalizadores).
  * Adicionadas checagens de `detail`, `end_line` e guarda de `isinstance(rec, dict)` em `diagnostic_mismatches()`.
* **Justificativa:** Fecha lacunas de rastreabilidade origem $\to$ normalizado justamente nas duas ferramentas que passaram a ter execução real registrada (`terrascan` e `terraform_validate`).
* **Arquivos modificados:** `src/tfsa/integrity/source.py`, `tests/unit/test_traceability.py`.
* **Testes executados:** `tests/unit/test_traceability.py::test_terrascan_every_finding_matches_its_source`, `tests/unit/test_traceability.py::test_terraform_validate_every_diagnostic_matches_its_source`, `build_report("reports/20261028T205940Z-27ef2f")`.
* **Resultados observados (antes $\times$ depois):**
  * *Antes:* Em `reports/20261028T205940Z-27ef2f/`, `tool_declared_totals` reportava `n_checked=3` com nota `"sem total declarado verificável: terrascan"`.
  * *Depois:* `tool_declared_totals` reporta `passed` com `n_checked=4` e `notes=None`, validando também as 14 violações declaradas pelo Terrascan; `source_traceability` continua `passed` em todos os 403 registros (368 achados + 35 diagnósticos).
* **Limitações restantes:** `declared_total()` assume que o Terrascan continua expondo `results.scan_summary.violated_policies` no JSON nativo.

---

## Melhoria 2 — Verificação de reprodutibilidade de diagnósticos e unicidade de `diagnostic_id`

* **Problema identificado:**
  1. Em `src/tfsa/integrity/checks.py`, a checagem `normalization_reproducible` comparava apenas o dicionário `findings` de `normalized.json` contra a re-normalização de `raw/`, ignorando completamente a chave `diagnostics` do `terraform_validate`.
  2. Em `src/tfsa/integrity/consolidation.py`, `separation_failures` não verificava duplicação de `diagnostic_id`.
* **Alteração realizada:**
  * Estendida `normalization_reproducible` para comparar também `diagnostics` entre `normalized.json` e `t.diagnostics`.
  * Estendida `separation_failures` para detectar `diagnostic_id` duplicado.
* **Justificativa:** Garante que adulterações ou mudanças de normalizador em diagnósticos de configuração sejam detectadas com o mesmo rigor aplicado aos achados de segurança.
* **Arquivos modificados:** `src/tfsa/integrity/checks.py`, `src/tfsa/integrity/consolidation.py`, `tests/integration/test_report_pipeline.py`.
* **Testes executados:** `tests/integration/test_report_pipeline.py::test_normalization_reproducible_detects_tampered_diagnostics` e suíte de integração completa.
* **Resultados observados:** Adulterar `diagnostics[0]["summary"]` em `terraform_validate/normalized.json` passa a ser detectado (`normalization_reproducible` $\to$ `failed`); em execuções íntegras (`reports/20261028T205940Z-27ef2f/`), a checagem permanece `passed` (`n_checked=5`).
* **Limitações restantes:** Assim como para `findings`, a comparação ainda depende de `normalized.json` existente no momento do `scan` (não substitui assinatura digital externa para autenticidade).

---

## Melhoria 3 — Invariante de `skipped` no Terraform Validate e blindagem de parsing/carregamento

* **Problema identificado:**
  1. `ValidateResult` em `src/tfsa/normalization/terraform_validate.py` não possuía lista `skipped`, fazendo com que diagnósticos ignorados (sem `summary`) não fossem contabilizados em `len(diagnostics) + len(skipped) == source_records`, quebrando `counts_manifest_vs_source`.
  2. `TerraformValidateAdapter.parse` (`src/tfsa/adapters/terraform_validate.py`) verificava `error_count`, mas não verificava `warning_count`, aceitava `bool` como `int` (`isinstance(True, int) == True`), e `init_timeout_seconds: null` na config lançava `TypeError` em `float(None)`.
  3. `checkov.normalize` (`src/tfsa/normalization/checkov.py`) não validava se `results.failed_checks` era uma lista, podendo lançar `TypeError` fora de `ReportParseError`.
  4. `load_run` (`src/tfsa/pipeline.py`) executava o parsing de `targets` e `datetime.fromisoformat(manifest["started_at"])` fora do bloco `try...except`, vazando exceções cruas em vez de `RunLoadError`.
* **Alteração realizada:**
  * Adicionado `skipped: list[SkippedRecord]` ao `ValidateResult`, propagado em `TerraformValidateAdapter.parse` e `pipeline._load_tool`.
  * Adicionado helper `_int_or_none` (excluindo `bool`), verificação de `warning_count` e fallback seguro `or 600` em `init_timeout_seconds`.
  * Validado tipo `list` para `failed_checks` em `checkov.py` (levantando `ReportParseError("unexpected_structure", ...)`).
  * Movido o parsing de `targets` e `started_at` para dentro do `try...except` que levanta `RunLoadError` em `pipeline.py`.
* **Justificativa:** Previne exceções não tratadas na CLI e preserva o contrato de contabilidade completa de registros entre todos os analisadores.
* **Arquivos modificados:** `src/tfsa/normalization/terraform_validate.py`, `src/tfsa/adapters/terraform_validate.py`, `src/tfsa/normalization/checkov.py`, `src/tfsa/pipeline.py`, `tests/unit/test_normalizers_robustness.py`, `tests/integration/test_report_pipeline.py`.
* **Testes executados:** `test_checkov_non_list_failed_checks_raises_unexpected_structure`, `test_validate_skipped_keeps_source_records_invariant`, `test_validate_adapter_warning_count_and_null_init_timeout`, `test_load_run_rejects_corrupted_manifest_dates_as_run_load_error`.
* **Resultados observados:** Todos os novos testes de casos de borda e toda a suíte anterior passaram sem regressões.
* **Limitações restantes:** Caso existam versões futuras do Terraform com chaves adicionais relevantes fora de `diagnostics[]`, elas continuarão ignoradas até atualização do normalizador.

---

## Melhoria 4 — Duração monotônica nos adaptadores, remoção de duplicação de SHA-256 e filtro `.terraform` em alvos

* **Problema identificado:**
  1. `Adapter._finish` em `src/tfsa/adapters/base.py` calculava `duration_seconds` por diferença de relógio de parede (`datetime.now(UTC)`), podendo gerar duração total menor que a de um passo individual quando ocorre ajuste NTP/WSL2 (observado em `reports/20261028T205940Z-27ef2f/terraform_azure/terraform_validate/record.json`: passo `init` `8.31s`, duração total `7.136s`).
  2. A função de hash SHA-256 estava duplicada em 3 módulos (`adapters/base.py`, `pipeline.py`, `orchestration/orchestrator.py`).
  3. `Orchestrator.resolve_targets` verificava `p.rglob("*.tf")` sem ignorar `.terraform/`, podendo aceitar um diretório contendo apenas cache de módulos/providers.
* **Alteração realizada:**
  * Medida a duração do adaptador com `time.monotonic()` em `Adapter.run()` / `_finish()`.
  * Centralizada a função `sha256_file` em `src/tfsa/adapters/base.py` (com alias `_sha256` preservado) e importada em `pipeline.py` e `orchestrator.py`.
  * Filtrado `.terraform` na verificação `resolve_targets` em `orchestrator.py`.
* **Justificativa:** Garante consistência temporal entre `ToolRunRecord.duration_seconds` e `StepRecord.duration_seconds`, reduz duplicação de código e alinha `resolve_targets` com `_write_manifest`.
* **Arquivos modificados:** `src/tfsa/adapters/base.py`, `src/tfsa/pipeline.py`, `src/tfsa/orchestration/orchestrator.py`, `tests/integration/test_report_pipeline.py`.
* **Testes executados:** `test_resolve_targets_ignores_dot_terraform_only_directory` e suíte completa de adaptadores/orquestrador.
* **Resultados observados:** Diretórios contendo apenas `.terraform/*.tf` passam a ser rejeitados com `TargetError`; `build_report` e testes de execução passam normalmente.
* **Limitações restantes:** A métrica `durations` com `scope="wall_clock_run"` em `reporting/builder.py` ainda utiliza `manifest["finished_at"] - manifest["started_at"]` (relógio UTC gravado pelo orquestrador), pois relatórios offline regeneram a duração a partir do manifesto serializado.

---

## Melhoria 5 — Promoção de fixtures reais de Terrascan e Terraform Validate, novos testes e atualização documental

* **Problema identificado:**
  * A execução real completa de 5 ferramentas (`reports/20261028T205940Z-27ef2f/`) gerou relatórios reais do Terrascan v1.19.9 (14 achados) e Terraform Validate v1.17.0 (35 diagnósticos), mas `tests/fixtures/` possuía apenas fixtures sintéticas e a documentação (`docs/execution.md`, `docs/severity-mapping.md`, `docs/correlation.md`, `docs/report.md`, `docs/evidence/README.md`, docstrings de `terrascan.py` e `terraform_validate.py`) afirmava que essas ferramentas nunca haviam sido executadas de verdade. Também não havia `README.md` na raiz do projeto.
* **Alteração realizada:**
  * Adicionadas `tests/fixtures/terrascan/azure_real.json` e `tests/fixtures/terraform_validate/azure_real.json` (cópias íntegras dos relatórios brutos de `reports/20261028T205940Z-27ef2f/`).
  * Adicionados testes reais de normalização e rastreabilidade (`test_terrascan_real`, `test_terraform_validate_real`, `test_terrascan_every_finding_matches_its_source`, `test_terraform_validate_every_diagnostic_matches_its_source`).
  * Atualizada a documentação técnica e docstrings para registrar fielmente os resultados reais sem apagar as observações do ambiente isolado inicial.
  * Criado `README.md` na raiz do projeto.
* **Justificativa:** Elimina divergência entre documentação e evidências reais no repositório e amplia a cobertura automatizada sobre saídas reais de todas as 5 ferramentas do escopo do TC.
* **Arquivos criados/modificados:** `README.md`, `tests/fixtures/terrascan/azure_real.json`, `tests/fixtures/terraform_validate/azure_real.json`, `tests/fixtures/README.md`, `tests/unit/test_normalizers_real.py`, `tests/unit/test_traceability.py`, `docs/execution.md`, `docs/severity-mapping.md`, `docs/correlation.md`, `docs/report.md`, `docs/evidence/README.md`, `src/tfsa/adapters/terrascan.py`, `src/tfsa/normalization/terrascan.py`, `src/tfsa/normalization/terraform_validate.py`.
* **Testes executados:** `.venv/bin/pytest -v` completo.
* **Resultados observados:** **338 testes aprovados, 1 teste pulado** (`tests/e2e/test_terragoat_real.py`, pois `TERRAGOAT_PATH` não está definido neste ambiente) em `26.56s`.
* **Limitações restantes:** Testes `e2e` ao vivo sobre um clone local do TerraGoat não foram executados por ausência do diretório `/home/pesquisador/terragoat` neste ambiente (os relatórios reais preservados em `reports/` foram usados para validar os normalizadores e o pipeline offline).


---

## Melhoria 6 (Frente 1) — Correção das duas anomalias estruturais de correlação com quatro ferramentas simultâneas

* **Problema identificado:**
  1. **Anomalia 1 (`context_df` punitivo para concordância entre 4 ferramentas):** Em `src/tfsa/correlation/engine.py`, `build_units()` filtrava radicais presentes em $\ge 50\%$ das unidades de `(arquivo, recurso)` sempre que `len(us) >= 4`, sem exigir repetição intra-ferramenta. Quando um recurso possuía apenas 1 achado por ferramenta nas 4 ferramentas (`len(us) == 4`), o vocabulário específico da vulnerabilidade (ex.: `"checkpoint"` e `"throttl"` em `sql.tf`) era eliminado como ubíquo.
  2. **Anomalia 2 (Falsos conflitos posicionais e perda de título/tokens no Terrascan):** Em `src/tfsa/correlation/rules.py`, o Terrascan informa apenas a linha de abertura do bloco `resource` (`end_line = None`) e títulos camelCase (`reme_sslEnforceDisabled`), gerando `line_relation = "disjoint"` contra ferramentas que apontam para a linha interna do atributo, `title_key = None` (< 3 palavras) e radicais colados sem separação camelCase.
* **Alteração realizada:**
  * Condicionado o filtro `context_df` em `src/tfsa/correlation/engine.py` a `len(us) >= cfg.context_df_min_units and max(Counter(u.tool for u in us).values()) >= 2`.
  * Adicionados `_camel_split`, fallback `title_key(f.description, cfg)` e `_is_block_header(u)` em `src/tfsa/correlation/rules.py`.
* **Documentação:** `docs/CORRECOES_CORRELACAO.md` e `docs/correlation.md`.
* **Arquivos modificados:** `src/tfsa/correlation/engine.py`, `src/tfsa/correlation/rules.py`, `tests/unit/test_correlation.py`, `docs/correlation.md`, `docs/CORRECOES_CORRELACAO.md`.
* **Resultados observados (antes $\times$ depois em `terraform/azure` com 4 ferramentas):**
  * *Antes:* 28 `MATCHED` (0 grupos de 4 ferramentas, 2 pares 3-tool rebaixados).
  * *Depois:* 30 `MATCHED` (3 grupos `MATCHED` de 4 ferramentas, 1 de 3 ferramentas com Terrascan e 1 par com Terrascan; 0 regressões nos vínculos de 3 ferramentas).

---

## Melhoria 7 (Frente 2) — Suporte completo à entrada e normalização de relatórios SARIF 2.1.0

* **Problema identificado:** O framework operava exclusivamente sobre os formatos JSON nativos das ferramentas, sem interpretar relatórios no padrão OASIS SARIF v2.1.0.
* **Alteração realizada:**
  * Criado `src/tfsa/normalization/sarif.py` com detecção estrutural (`is_sarif_document`), resolução de regras por `ruleId` e `ruleIndex` em `tool.driver.rules` e `tool.extensions[].rules`, extração de localização física (`artifactLocation.uri`, `region.startLine`/`endLine`), recursos em `logicalLocations`/`properties`, CWE em `taxa`/`relationships`/`properties`, preservação de `fingerprints`/`partialFingerprints` e tratamento rigoroso de severidade (não confundindo `level` SARIF com severidade de segurança quando não há metadado explícito ou quando a ferramenta é o Checkov sem chave de API).
  * Integrada detecção automática de SARIF nos normalizadores de `checkov`, `tfsec`, `kics` e `terrascan` e no verificador de rastreabilidade (`src/tfsa/integrity/source.py`).
* **Documentação:** `docs/SARIF_SUPPORT.md`.
* **Arquivos criados/modificados:** `src/tfsa/normalization/sarif.py`, `src/tfsa/normalization/__init__.py`, `src/tfsa/normalization/checkov.py`, `src/tfsa/normalization/tfsec.py`, `src/tfsa/normalization/kics.py`, `src/tfsa/normalization/terrascan.py`, `src/tfsa/integrity/source.py`, `tests/fixtures/sarif/*.sarif.json`, `tests/unit/test_sarif.py`, `docs/SARIF_SUPPORT.md`.
* **Resultados observados:** 23 novos testes em `tests/unit/test_sarif.py` aprovados, garantindo compatibilidade de correlação entre entradas SARIF e JSON nativo.

---

## Melhoria 8 (Frente 3) — Configuração de `metrics.category_equivalences` e cálculo efetivo de `category_divergence_by_tool_pair`

* **Problema identificado:** `metrics.category_equivalences` estava vazio (`{}`) em `config/default.yaml`, tornando `category_divergence_by_tool_pair` sistematicamente `undefined` mesmo entre ferramentas que informam categorias (KICS e Terrascan).
* **Alteração realizada:**
  * Definido vocabulário canônico de 7 categorias de segurança em `src/tfsa/config.py` (`DEFAULT_CATEGORY_EQUIVALENCES`) e `config/default.yaml`, cobrindo KICS, Terrascan e Checkov.
  * Implementada normalização tolerante a caixa, espaços e separadores (`normalize_category_key` e `MetricsConfig.resolve_category`) e atualizado `src/tfsa/metrics/compute.py`.
* **Documentação:** `docs/CATEGORY_EQUIVALENCES.md` e `docs/metrics.md`.
* **Arquivos modificados:** `src/tfsa/config.py`, `config/default.yaml`, `src/tfsa/metrics/compute.py`, `tests/unit/test_metrics.py`, `tests/unit/test_docs.py`, `docs/metrics.md`, `docs/CATEGORY_EQUIVALENCES.md`.
* **Resultados observados:** `category_divergence_by_tool_pair` para `kics × terrascan` passa a `status = "computed"` com valor `1/3 = 0.3333` em `terraform/azure` e `1/3 = 0.3333` em `terraform/gcp`, permanecendo honestamente `undefined` quando falta categoria em uma das fontes (Checkov JSON nativo e tfsec) ou quando ambas as categorias não possuem mapeamento configurado.

---

## Melhoria 9 (Frente 4) — Expansão experimental (`aws` e `gcp`), amostra manual de `ground truth` e avaliação de Precisão, Revocação e F1-score

* **Problema identificado:** Os experimentos reais estavam restritos ao alvo `terraform/azure` e não havia medição empírica de `TP`, `FP`, `FN`, Precisão, Revocação e F1-score contra um gabarito rotulado manualmente.
* **Alteração realizada:**
  * Executadas análises reais sobre `terraform/aws` (`reports/exp-aws`, 537 achados brutos -> 17 `MATCHED`, 55 `POSSIBLE_MATCH`, 361 `DISTINCT`) e `terraform/gcp` (`reports/exp-gcp`, 142 achados brutos -> 13 `MATCHED`, 17 `POSSIBLE_MATCH`, 74 `DISTINCT`), além da regeneração de `terraform/azure` (`reports/20261028T205940Z-27ef2f/report_v2`, 368 achados brutos -> 30 `MATCHED`, 47 `POSSIBLE_MATCH`, 194 `DISTINCT`).
  * Construída amostra rotulada manualmente com 60 pares de achados reais (`45 SAME_ISSUE`, `11 DIFFERENT_ISSUE`, `4 UNCERTAIN`) em `docs/evidence/ground_truth_sample.json` e `docs/evidence/ground_truth_sample.csv`.
  * Implementado módulo `src/tfsa/evaluation.py` e suíte `tests/unit/test_evaluation.py`.
* **Documentação:** `docs/AVALIACAO_EXPERIMENTAL.md`.
* **Arquivos criados/modificados:** `config/experimental.yaml`, `src/tfsa/evaluation.py`, `docs/evidence/ground_truth_sample.json`, `docs/evidence/ground_truth_sample.csv`, `tests/unit/test_evaluation.py`, `docs/AVALIACAO_EXPERIMENTAL.md`.
* **Resultados observados:**
  * Modo estrito (`MATCHED`): `TP = 30, FP = 0, FN = 15, TN = 11` (`UNCERTAIN = 4`) $\to$ **Precisão = 100,0%**, **Revocação = 66,7%** (ante 33,3% antes da Frente 1), **F1 = 0,8000** (ante 0,5000 antes da Frente 1).
  * Modo relaxado (`MATCHED + POSSIBLE_MATCH`): `TP = 41, FP = 2, FN = 4, TN = 9` (`UNCERTAIN = 4`) $\to$ **Precisão = 95,35%**, **Revocação = 91,11%** (ante 46,7% antes da Frente 1), **F1 = 0,9318** (ante 0,6269 antes da Frente 1).
