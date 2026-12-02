# Suporte ao Formato SARIF 2.1.0 (`tfsa`)

Implementação: `src/tfsa/normalization/sarif.py`  
Referência normativa: [OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

---

## 1. Visão Geral e Integração Arquitetural

O parser SARIF do `tfsa` converte documentos **SARIF 2.1.0** (`version == "2.1.0"`) em registros do modelo canônico `Finding`, mantendo a mesma invariante dos normalizadores JSON nativos:

$$\text{len(findings)} + \text{len(skipped)} = \text{source\_records}$$

* **Reutilização modular:** `tfsa.normalization.sarif.normalize(report, ctx, tool=...)` pode ser chamado diretamente ou via detecção automática (`is_sarif_document`) nos normalizadores de **Checkov**, **tfsec**, **KICS** e **Terrascan** (`NORMALIZERS[tool]`).
* **Rastreabilidade RFC 6901:** Cada achado gerado a partir de SARIF aponta para `/runs/{run_idx}/results/{result_idx}` em `Finding.source_ref.pointer`, sendo integralmente auditado por `source_mismatches()` e `declared_total()` em `src/tfsa/integrity/source.py`.

---

## 2. Estrutura Interpretada e Mapeamento para `Finding`

| Elemento SARIF 2.1.0 | Campo em `Finding` | Regra de Interpretação |
|---|---|---|
| `version` | *(validação)* | Deve ser `"2.1.0"`; versões diferentes ou ausentes levantam `ReportParseError("unexpected_structure")`. |
| `$schema` | `evidence.sarif_schema` | Preservado como metadado do relatório. |
| `runs[].tool.driver.name`, `version`, `semanticVersion` | `tool`, `tool_version`, `evidence.sarif_driver` | Identifica a ferramenta (quando não informada pelo chamador) e a versão do analisador. |
| `results[].ruleId`, `ruleIndex`, `rule.id`, `rule.index` + `tool.driver.rules[]` | `rule_id`, `rule_aliases`, `evidence.sarif_rule_index` | Resolve o descritor em `tool.driver.rules` tanto por índice (`ruleIndex`) quanto por `id` (`ruleId`). Sem `rule_id` resolvível $\to$ `SkippedRecord`. |
| `rule.shortDescription.text` / `rule.name` | `title` | Prioriza `shortDescription.text`, com fallback para `rule.name` ou `properties.title`. |
| `rule.fullDescription.text` / `results[].message.text` | `description`, `evidence.message_text`, `evidence.rule_full_description` | Preserva descrição completa da regra e texto da mensagem da ocorrência. |
| `locations[0].physicalLocation.artifactLocation.uri` (`uriBaseId`) | `file_path`, `file_path_original` | Remove prefixo `file://` antes de resolver contra `ctx.target_root` / `ctx.base_dir`; mantém o URI bruto em `file_path_original`. |
| `locations[0].physicalLocation.region.startLine`, `endLine`, `snippet.text` | `start_line`, `end_line`, `evidence.snippet` | Valida `start_line >= 1` e `end_line >= start_line`; intervalos inválidos geram aviso e são descartados. |
| `properties.resource`, `properties.search_key`, `logicalLocations[]` | `resource` | Extrai endereço Terraform `tipo.rótulo` (incluindo `derive_address` para `search_key` do KICS e exclusão de hashes de `secrets`). |
| `fingerprints`, `partialFingerprints` | `tool_fingerprint`, `evidence.fingerprints`, `evidence.partial_fingerprints` | Seleciona deterministicamente o primeiro fingerprint não vazio e preserva os mapas completos em `evidence`. |
| `rule.help.text` / `markdown`, `rule.helpUri` | `remediation`, `references` | Recomendação de correção e URLs de referência técnica. |
| `properties.category`, `properties.cwe`, `properties.tags` | `category`, `cwe` | Extrai categoria original e identificadores `CWE-<n>`. |

---

## 3. Tratamento de Severidade SARIF (Nível SARIF $\neq$ Severidade de Segurança)

O padrão SARIF define quatro níveis de notificação em `level`: `error`, `warning`, `note` e `none`. Conforme as diretrizes metodológicas do projeto, **o nível SARIF não é confundido automaticamente com a severidade de segurança do achado**.

A função `resolve_sarif_severity()` segue a ordem estrita abaixo:

1. **Propriedade textual explícita de severidade** em `result.properties` ou `rule.properties` (`severity`, `ProblemSeverity`, `security_severity`, `security_severity_label`): mapeada pela tabela `SEVERITY_MAP[tool]`.
2. **Propriedade numérica `security-severity`** (padrão CVSS $[0.0, 10.0]$ usado em SARIF de segurança):
   * $\ge 9.0 \to \text{CRITICAL}$
   * $\ge 7.0 \to \text{HIGH}$
   * $\ge 4.0 \to \text{MEDIUM}$
   * $> 0.0 \to \text{LOW}$
   * $= 0.0 \to \text{INFO}$
   *(Registrando `severity_original` com a nota numérica e documentando a derivação em `severity_note`).*
3. **Tag explícita da escala da ferramenta** em `properties.tags` (ex.: `"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, `"LOW"`, `"INFO"`, `"TRACE"`).
4. **Apenas `level` SARIF (`error`, `warning`, `note`, `none`) ou ausente:**
   * `severity` recebe **`UNKNOWN`**.
   * `severity_original` preserva o `level` bruto (ou `None` se ausente).
   * `evidence.sarif_level` guarda o nível SARIF normalizado e `severity_note` explicita que o nível SARIF não equivale automaticamente a severidade de segurança.

---

## 4. Compatibilidade e Diferenças entre JSON Nativo e SARIF

| Ferramenta | Suporte SARIF | Diferenças observadas em relação ao JSON nativo |
|---|---|---|
| **Checkov** | `-o sarif` (SARIF 2.1.0) | O SARIF padrão do Checkov omite `evaluated_keys` (`check_result`) e frequentemente omite o endereço do recurso Terraform quando não exportado em `logicalLocations`/`properties`, além de emitir `level="error"` sem severidade de segurança quando executado sem chave de API. |
| **tfsec** | `--format sarif` (SARIF 2.1.0) | Informa `ruleId`, `shortDescription`, `fullDescription`, `helpUri` e localização (`startLine`/`endLine`), mas no SARIF puro pode omitir o rótulo do recurso Terraform caso não conste em `properties`/`logicalLocations`. |
| **KICS** | `--report-formats sarif` (SARIF 2.1.0) | Inclui `ruleIndex`, `partialFingerprints` (`similarityId`), `category` e `cwe` nas `properties` da regra, porém o JSON nativo é mais rico em `search_key`, `actual_value` e `expected_value`. |
| **Terrascan** | `-o sarif` (SARIF 2.1.0) | Fornece `ruleId`, `shortDescription`, `level` e localização física (linha de início do bloco), com menor detalhamento de `resource_type`/`resource_name` que o JSON nativo. |

> **Conclusão metodológica:** O JSON nativo permanece como formato primário da execução padrão dos adaptadores por conter campos estruturais mais ricos para a correlação (`evaluated_keys`, `search_key`, `resource`), enquanto o parser SARIF 2.1.0 permite ingerir, normalizar, auditar e correlacionar relatórios SARIF padronizados de qualquer uma das quatro ferramentas.
