# Modelo canônico de dados

Implementação em Pydantic v2 (`src/tfsa/model/`); esquemas JSON em `docs/schema/`
(gerados por `scripts/export_schema.py`).

## Decisão de projeto: dois níveis

* **`Finding`**: um registro por achado de ferramenta. Nunca é alterado nem descartado pela
  correlação. Contém a referência (`source_ref`) ao registro no relatório original.
* **`ConsolidatedFinding`**: grupo de `Finding` com estado de correlação (`MATCHED`,
  `POSSIBLE_MATCH`, `DISTINCT`), ferramentas, critério, confiança, sinais avaliados e
  justificativa. Os campos "estado da correlação", "lista de ferramentas" e "critério/confiança"
  pedidos no modelo ficam aqui, não no `Finding`. (Motor implementado na Etapa 4.)
* **`ConfigDiagnostic`**: diagnósticos do `terraform validate`. Tipo separado: não é
  vulnerabilidade e nunca entra nas métricas de segurança.

## Campos de `Finding`

| Campo | Observação |
|---|---|
| `finding_id` | `<ferramenta>-<12 hex>`; SHA-256 de ferramenta, regra, arquivo, linha, recurso e ponteiro; determinístico. |
| `run_id`, `executed_at` | Preenchidos pelo orquestrador. |
| `tool`, `tool_version` | |
| `rule_id`, `rule_aliases` | ID principal e alternativos (tfsec `long_id`, Checkov `bc_check_id`). |
| `title`, `description` | Como fornecidos; nulos se ausentes. |
| `severity_original`, `severity`, `severity_note` | Ver `severity-mapping.md`. |
| `category` | **Somente** se a ferramenta informar (KICS, Terrascan). tfsec e Checkov: nulo. |
| `file_path`, `file_path_original` | Relativo à raiz analisada (POSIX); original preservado. |
| `start_line`, `end_line` | Nulos se ausentes ou inválidos. KICS informa só uma linha. Checkov informa o bloco do recurso inteiro. |
| `resource` | `tipo.nome`. Nulo quando a ferramenta não informa (inclui o hash do Checkov `secrets`). |
| `cwe`, `other_ids` | `CWE-<n>`. Hoje só o KICS fornece CWE nos relatórios reais. |
| `remediation`, `references` | |
| `evidence` | Campos específicos da ferramenta (sem valores nulos/vazios). |
| `tool_fingerprint` | KICS `similarity_id`; demais ferramentas: nulo. |
| `source_ref` | `report_file` + JSON Pointer do registro original. |

## Invariantes validadas

`end_line` exige `start_line` e `end_line >= start_line`; linhas `>= 1`; CWE no formato `CWE-<n>`;
severidade original ausente ⇒ `UNKNOWN`; campos desconhecidos são rejeitados.
`ConsolidatedFinding`: `DISTINCT` tem exatamente 1 registro; `MATCHED`/`POSSIBLE_MATCH` exigem ≥ 2
registros de ≥ 2 ferramentas distintas e confiança explícita.

## Normalização: contrato

Cada normalizador devolve `NormalizationResult` com `findings`, `skipped` (registro + motivo),
`warnings` e `source_records`. **Invariante testada**: `len(findings) + len(skipped) == source_records`.
Nada é descartado em silêncio.

## Atualizações da Etapa 4
* **Correção na normalização do KICS**: `Finding.resource` passou a ser o endereço `tipo.rótulo` derivado do `search_key`. Antes era `tipo.nome`, com o valor do atributo
  `name` (interpolado) em vez do rótulo, o que impediria qualquer comparação entre ferramentas. `resource_name` e `resource_type` permanecem em `evidence`. Sem `search_key`
  coerente com `resource_type` (9 achados de segredos, 2 `variable.{{...}}`, 2 inconsistências do próprio KICS), `resource` é `null`.
* `ConsolidatedFinding` ganhou `scope` (`cross_tool` | `intra_tool_duplicate`) e `intra_tool_duplicates`.
* Novos modelos: `PairLink` (vínculo entre achados), e em `model/report.py`: `Metric`/`MetricValue` (estados `computed`/`undefined`/`not_applicable`; o esquema recusa valor para métrica não
  calculada), `IntegrityReport`, `ConsolidatedReport`.
