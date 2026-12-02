# Correções de Correlação e Estabilidade com Quatro Ferramentas (`tfsa`)

Este documento registra o diagnóstico, a causa raiz, as correções estruturais implementadas e os testes de regressão correspondentes às **duas anomalias de correlação** identificadas quando o framework combina simultaneamente **Checkov**, **tfsec**, **KICS** e **Terrascan** (mantendo o **Terraform Validate** separado em `ConfigDiagnostic`).

---

## 1. Anomalia 1 — Contaminação Cross-Tool no Filtro de Tokens Ubíquos (`context_df`)

### 1.1 Causa Raiz e Arquivos Envolvidos
* **Arquivo:** `src/tfsa/correlation/engine.py` (`build_units`, linhas 49–60).
* **Condição disparadora:** O filtro `context_df` agrupava todas as unidades de um mesmo `(file_path, resource)` **somando unidades de todas as ferramentas** e ativava a remoção de radicais quando `len(us) >= cfg.context_df_min_units` (padrão `4`) e `df[token] / len(us) >= cfg.context_df_ratio` (`0.5`).
* **Por que falhava com 4 ferramentas:** Quando um recurso possui **apenas 1 vulnerabilidade** (portanto, no máximo 1 unidade por ferramenta), em execuções com 3 ferramentas `len(us) = 3 < 4` e o filtro não era ativado. Ao adicionar a 4ª ferramenta (`terrascan`) reportando exatamente o mesmo problema, `len(us)` atingia `4` e os radicais temáticos que descrevem o próprio problema (compartilhados por $\ge 2$ ferramentas, logo $\ge 50\%$) eram classificados como "contexto ubíquo do recurso" (`u.extra_ctx`) e eliminados de `topic_overlap`.

### 1.2 Consequência Medida nos Dados Reais (`terraform/azure`)
* Em `security_center.tf` (`azurerm_security_center_subscription_pricing.pricing`), cada uma das 4 ferramentas reporta exatamente 1 achado sobre o tier gratuito (`CKV_AZURE_19`, `AVD-AZU-0045`, `kics:819d50fd...`, `AC_AZURE_0385`).
* Na execução de 3 ferramentas (`etapa4-real-1`), `CKV_AZURE_19 + kics:819d50fd + AVD-AZU-0045` formavam um grupo `MATCHED` triplo (`['checkov', 'kics', 'tfsec']`).
* Na execução de 4 ferramentas antes da correção (`reports/20261028T205940Z-27ef2f`), `len(us) == 4` ativou `extra_ctx`, removeu `['prici', 'secur', 'stand', 'tier']` e **expulsou `tfsec:AVD-AZU-0045` do grupo confirmado**, reduzindo `shared_findings_by_tool_pair` entre `checkov` e `tfsec` de `11` para `10` e entre `kics` e `tfsec` de `6` para `5`.
* O mesmo efeito zerava `topic_overlap` em `sql.tf` para `azurerm_postgresql_configuration.thrtottling_config` e `azurerm_postgresql_configuration.example`.

### 1.3 Estratégia de Correção
Em `src/tfsa/correlation/engine.py`, o filtro `context_df` para um recurso `(file, resource)` agora exige:
1. `len(us) >= cfg.context_df_min_units`, **e**
2. `max(Counter(u.tool for u in us).values()) >= 2` (ao menos uma ferramenta possui $\ge 2$ unidades distintas naquele recurso).

Quando cada ferramenta reporta no máximo 1 unidade no recurso (`max == 1`), não há múltiplos problemas da mesma ferramenta no recurso para desambiguar, e a repetição de tokens entre `us` reflete concordância entre ferramentas distintas.

---

## 2. Anomalia 2 — Semântica de Título (`rule_name` vs `description`) e Linha de Abertura de Bloco no Terrascan

### 2.1 Causa Raiz e Arquivos Envolvidos
* **Arquivo:** `src/tfsa/correlation/rules.py` (`make_unit`, `line_relation`, `_is_block_header`, `evaluate_pair`).
* **Condição disparadora (2a — Título e camelCase):** Nos relatórios reais do Terrascan, `rule_name` (mapeado para `Finding.title`) é um identificador interno camelCase de uma única palavra (ex.: `"networkPolicyEnabled"`, `"postgreSqlLogsEnabled"`, `"reme_connectionThrottling"`), enquanto `description` contém a frase descritiva idêntica ao `title` do Checkov e do tfsec (ex.: `"Ensure AKS cluster has Network Policy configured."`, `"Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server"`). Como `title_key(f.title, cfg)` exige $\ge 3$ palavras e `tokens()` não separava camelCase, `title_key` era sempre `None` para o Terrascan (`rule_title_match` nunca ocorria).
* **Condição disparadora (2b — Linha de cabeçalho do bloco `resource`):** O Terrascan reporta em `line` sempre a **linha de abertura do bloco `resource`** com `end_line = None`. Ao atribuir `end = start`, o motor calculava `_span(u) = 1 <= 5` (`narrow = True`):
  * Quando outra ferramenta apontava a linha interna do atributo no mesmo recurso (ex.: `sql.tf` L102 ou L109 dentro de blocos abertos em L98 ou L105, ou L85 dentro do bloco aberto em L73), `line_relation` retornava `"disjoint"`, gerando **falso conflito posicional** e bloqueando critérios fortes.
  * Quando o KICS também reportava a linha 1 do bloco `resource` por ausência de bloco (`aks.tf` L1), `line_relation(1..1, 1..1)` ativava `location_and_topic` (`STRONG`) apenas entre KICS e Terrascan, **dividindo o mesmo problema (`AKS Network Policy`) em dois grupos `MATCHED` disjuntos** (`['checkov', 'tfsec']` e `['kics', 'terrascan']`).

### 2.2 Estratégia de Correção
Em `src/tfsa/correlation/rules.py`:
1. **Quebra de camelCase e `title_key` no Terrascan:** Em `make_unit()`, identificadores camelCase do Terrascan são separados (`_camel_split`) antes da tokenização e, quando `title_key(f.title, cfg)` é `None` para `Tool.TERRASCAN`, utiliza-se `title_key(f.description, cfg)`.
2. **Semântica posicional de abertura de bloco (`_is_block_header`):** Quando uma unidade do Terrascan tem `end_line is None`, sua linha representa o início do bloco do recurso (escopo de bloco, não intervalo estreito de atributo). Assim:
   * `narrow` é `False` quando qualquer um dos lados é apenas linha de abertura de bloco (`not _is_block_header(a) and not _is_block_header(b)`).
   * No mesmo recurso (`a.resource == b.resource`), se `ts.start <= other.start`, `line_relation` retorna `"contains"` (sem falso conflito `"disjoint"`).

---

## 3. Impacto nos Resultados Reais (`terraform/azure`, 368 achados)

| Métrica / Contagem | 3 ferramentas (`etapa4-real-1`) | 4 ferramentas (antes da correção) | 4 ferramentas (após a correção) |
|---|---|---|---|
| **Total de achados brutos** | 354 | 368 | 368 |
| **Grupos `MATCHED`** | 29 | 33 (com falsas divisões e perda de 1 trio) | **30** |
| **Grupos `MATCHED` de 4 ferramentas (`C+K+Ts+T`)** | n/a | 0 | **3** (`sql.tf`: `log_checkpoints`, `connection_throttling`, `ssl_enforcement`) |
| **Grupos `MATCHED` `checkov × tfsec`** | 11 | 10 (regressão em `security_center.tf`) | **11** (estabilidade monotônica preservada) |
| **Grupos `MATCHED` `kics × tfsec`** | 6 | 5 (regressão em `security_center.tf`) | **6** (estabilidade monotônica preservada) |
| **Grupos `MATCHED` `checkov × kics`** | 24 | 24 | **24** (estabilidade monotônica preservada) |
| **Grupos `MATCHED` com Terrascan** | n/a | 4 (`kics+terrascan` apenas) | **5** (`3` em 4 ferramentas + `1` `C+Ts+T` em `aks.tf` + `1` `C+Ts` em `sql.tf`) |
| **Grupos `POSSIBLE_MATCH` / `DISTINCT`** | 43 / 195 | 46 / 195 | **47 / 194** |

> **Compatibilidade:** A execução com as 3 ferramentas (`checkov`, `tfsec`, `kics`) permanece **100% idêntica** (`29 MATCHED`, `43 POSSIBLE_MATCH`, `195 DISTINCT`).

---

## 4. Testes de Regressão Implementados

Em `tests/unit/test_correlation.py`:
* `test_regression_anomaly1_fourth_tool_does_not_destroy_three_tool_matched_group`: comprova que adicionar o 4º achado concordante em `security_center.tf` (`pricing`) preserva o grupo `MATCHED` `['checkov', 'kics', 'tfsec']`.
* `test_regression_anomaly2_terrascan_title_and_block_header_line_prevent_split_and_false_conflict`: comprova que `aks.tf` (`Network Policy`) não é dividido em dois grupos `MATCHED` e que `sql.tf` (`log_checkpoints`) une as 4 ferramentas em um único grupo `MATCHED`.
* `test_real_four_tools_simultaneous_stability_and_monotonicity`: valida a partição dos 368 achados reais e a invariância monotônica dos pares confirmados `checkov×kics`, `checkov×tfsec` e `kics×tfsec`.
* `test_each_tool_individually_and_all_combinations`: testa cada ferramenta isoladamente e todas as combinações de 2 e 3 ferramentas ($\binom{4}{2}=6$ pares e $\binom{4}{3}=4$ trios).
* `test_four_tools_divergent_severities_and_input_order_invariance`: comprova determinismo sob embaralhamento aleatório com 4 ferramentas e preservação de `severity_by_tool`.
