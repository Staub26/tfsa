# Avaliação Experimental Multi-Nuvem e Validação Empírica da Correlação (`ground truth`)

## 1. Objetivo Experimental

Este documento registra a expansão experimental do framework `tfsa` para múltiplos provedores de nuvem do repositório **TerraGoat** (`terraform/azure`, `terraform/aws` e `terraform/gcp`) e a validação empírica de **Precisão**, **Revocação** e **F1-score** do motor de correlação contra uma amostra rotulada manualmente (*ground truth*), implementada em [src/tfsa/evaluation.py](../src/tfsa/evaluation.py) e persistida em [docs/evidence/ground_truth_sample.json](evidence/ground_truth_sample.json) e [docs/evidence/ground_truth_sample.csv](evidence/ground_truth_sample.csv).

---

## 2. Ambiente, Alvos Analisados e Ferramentas Executadas

### 2.1. Repositório Alvo (TerraGoat)

Todas as análises estáticas foram executadas localmente, de forma determinística e sem qualquer provisionamento em nuvem (nenhum `terraform apply`, `destroy` ou `plan` foi executado):

- **Repositório:** Bridgecrew TerraGoat (`/home/pesquisador/terragoat`)
- **Commit Git:** `729f8da62c6a85ce4af5ad3d123de97776d954c4` (`git_dirty: false`)
- **Alvos avaliados separadamente:**
  1. `terraform/azure` (17 arquivos `.tf`) — Execução `20261028T205940Z-27ef2f` (`reports/20261028T205940Z-27ef2f/report_v2/terraform_azure/consolidated.json` (artefato local))
  2. `terraform/aws` (14 arquivos `.tf` na raiz + subdiretório `resources/`) — Execução `exp-aws` (`reports/exp-aws/report/terraform_aws/consolidated.json` (artefato local))
  3. `terraform/gcp` (7 arquivos `.tf`) — Execução `exp-gcp` (`reports/exp-gcp/report/terraform_gcp/consolidated.json` (artefato local))

### 2.2. Ferramentas Executadas e Versões

| Analisador | Papel no Framework | Versão Executada | Binário / Configuração |
| :--- | :--- | :---: | :--- |
| **Checkov** | Ferramenta de análise de segurança (`Tool.CHECKOV`) | `3.4.0` | `/home/pesquisador/tfsa/.venv/bin/checkov` |
| **tfsec** | Ferramenta de análise de segurança (`Tool.TFSEC`) | `1.28.14` | `/home/pesquisador/bin/tfsec` |
| **KICS** | Ferramenta de análise de segurança (`Tool.KICS`) | `2.1.20` | `/home/pesquisador/bin/kics` (`queries_path: /home/pesquisador/kics-src/assets/queries`) |
| **Terrascan** | Ferramenta de análise de segurança (`Tool.TERRASCAN`) | `1.19.9` | `/usr/local/bin/terrascan` |
| **Terraform Validate** | Validador sintático/semântico separado (`ConfigDiagnostic`) | `1.17.0` | `/usr/bin/terraform` (`init -backend=false` + `validate -json`) |

---

## 3. Resultados da Execução por Alvo (`azure`, `aws`, `gcp`)

### 3.1. Status de Execução, Tempo e Contagens Brutas por Ferramenta

| Alvo | Ferramenta | Status | Achados de Segurança (`Finding`) | Diagnósticos (`ConfigDiagnostic`) | Tempo (s) | Observações de Qualidade / Execução |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`terraform/azure`** | Checkov | `OK_WITH_FINDINGS` | 175 | 0 | 7,276 | Severidade ausente no JSON nativo (`UNKNOWN=175`) |
| **`terraform/azure`** | tfsec | `OK_WITH_FINDINGS` | 86 | 0 | 1,009 | `CRITICAL=8, HIGH=6, MEDIUM=53, LOW=19` |
| **`terraform/azure`** | KICS | `OK_WITH_FINDINGS` | 93 | 0 | 9,336 | `HIGH=20, MEDIUM=50, LOW=10, INFO=13` |
| **`terraform/azure`** | Terrascan | `OK_WITH_FINDINGS` | 14 | 0 | 1,660 | `HIGH=5, MEDIUM=8, LOW=1` |
| **`terraform/azure`** | Terraform Validate | `OK_WITH_FINDINGS` | 0 | 35 | 7,136 | 34 erros e 1 aviso de deprecação no provider `azurerm` |
| **`terraform/aws`** | Checkov | `OK_WITH_FINDINGS` | 221 | 0 | 6,618 | Severidade ausente no JSON nativo (`UNKNOWN=221`) |
| **`terraform/aws`** | tfsec | `OK_WITH_FINDINGS` | 119 | 0 | 0,936 | `CRITICAL=9, HIGH=72, MEDIUM=21, LOW=17` |
| **`terraform/aws`** | KICS | `OK_WITH_FINDINGS` | 155 | 0 | 9,705 | `CRITICAL=1, HIGH=43, MEDIUM=34, LOW=39, INFO=38` |
| **`terraform/aws`** | Terrascan | `OK_WITH_FINDINGS` | 42 | 0 | 2,347 | `HIGH=23, MEDIUM=15, LOW=4` (código 5: violações + aviso de diretório) |
| **`terraform/aws`** | Terraform Validate | `EXEC_ERROR` | — | — | 0,185 | `init -backend=false` falhou (sintaxe legada HCL 0.11 `type = "string"`) |
| **`terraform/gcp`** | Checkov | `OK_WITH_FINDINGS` | 56 | 0 | 4,271 | Severidade ausente no JSON nativo (`UNKNOWN=56`) |
| **`terraform/gcp`** | tfsec | `OK_WITH_FINDINGS` | 41 | 0 | 1,035 | `CRITICAL=2, HIGH=12, MEDIUM=15, LOW=12` |
| **`terraform/gcp`** | KICS | `OK_WITH_FINDINGS` | 34 | 0 | 7,337 | `CRITICAL=2, HIGH=5, MEDIUM=20, LOW=3, INFO=4` |
| **`terraform/gcp`** | Terrascan | `OK_WITH_FINDINGS` | 11 | 0 | 1,259 | `HIGH=7, MEDIUM=4` |
| **`terraform/gcp`** | Terraform Validate | `OK_WITH_FINDINGS` | 0 | 1 | 5,521 | 1 diagnóstico estrutural |

### 3.2. Consolidação, Agrupamentos e Métricas Comparativas por Alvo

| Métrica / Indicador | `terraform/azure` | `terraform/aws` | `terraform/gcp` | Total Combinado |
| :--- | :---: | :---: | :---: | :---: |
| **Total de achados brutos de segurança ($N$)** | **368** | **537** | **142** | **1.047** |
| **Unidades consolidadas (`possible_not_merged`)** | **328** | **513** | **123** | **964** |
| **Unidades consolidadas (`possible_merged`)** | **271** | **433** | **104** | **808** |
| **Taxa de redução (`possible_not_merged`)** | 10,87% (40/368) | 4,47% (24/537) | 13,38% (19/142) | 7,93% (83/1047) |
| **Taxa de redução (`possible_merged`)** | 26,36% (97/368) | 19,37% (104/537) | 26,76% (38/142) | 22,83% (239/1047) |
| **Grupos `MATCHED` (confirmados)** | **30** | **17** | **13** | **60** |
| **Grupos `POSSIBLE_MATCH` (possíveis)** | **47** | **55** | **17** | **119** |
| **Grupos `DISTINCT` (exclusivos/isolados)** | **194** | **361** | **74** | **629** |
| **Vínculos candidatos totais (`PairLink`)** | 239 (125 não resolvidos) | 241 (111 não resolvidos) | 144 (102 não resolvidos) | 624 (338 não resolvidos) |
| **Divergência global de severidade (`MATCHED`)** | 46,15% (6/13) | 0,00% (0/4) | 77,78% (7/9) | 50,00% (13/26) |
| **Divergência de categoria `kics × terrascan`** | **33,33% (1/3)** | `undefined` (0 `MATCHED` c/ ambos) | **33,33% (1/3)** | **33,33% (2/6)** |
| **Verificações automáticas de integridade** | `passed` / `passed_with_unchecked` | `passed` (10/10) | `passed` (10/10) | **0 falhas** |

### 3.3. Distribuição dos Grupos Multi-Ferramenta (`MATCHED` e `POSSIBLE_MATCH`)

- **`terraform/azure` (`MATCHED = 30`, `POSSIBLE_MATCH = 47`):**
  - `MATCHED`: `checkov+kics` (18), `checkov+tfsec` (4), `checkov+kics+tfsec` (3), `checkov+kics+terrascan+tfsec` (3), `checkov+terrascan+tfsec` (1), `checkov+terrascan` (1).
  - `POSSIBLE_MATCH`: `checkov+tfsec` (16), `checkov+kics` (13), `checkov+kics+tfsec` (9), `kics+tfsec` (5), `kics+terrascan` (2), `checkov+kics+terrascan` (1), `checkov+terrascan` (1).
- **`terraform/aws` (`MATCHED = 17`, `POSSIBLE_MATCH = 55`):**
  - `MATCHED`: `checkov+kics` (7), `checkov+kics+tfsec` (4), `checkov+terrascan` (4), `tfsec` duplicatas exatas intra-ferramenta (2).
  - `POSSIBLE_MATCH`: `checkov+kics` (16), `checkov+tfsec` (14), `checkov+kics+terrascan+tfsec` (10 — incluindo os 8 clusters Aurora em `rds.tf` onde `storage_encrypted` foi omitido e `aws_db_instance.default` IAM Auth em `db-app.tf`), `kics+tfsec` (5), `checkov+kics+tfsec` (4), `checkov+terrascan` (4), `kics+terrascan` (1), `kics+terrascan+tfsec` (1).
- **`terraform/gcp` (`MATCHED = 13`, `POSSIBLE_MATCH = 17`):**
  - `MATCHED`: `checkov+kics` (5), `kics+tfsec` (2), `checkov+kics+terrascan` (2), `checkov+kics+terrascan+tfsec` (1 — `gcs.tf` `allow_public_read`), `checkov+terrascan+tfsec` (1 — `gcs.tf` `uniform_bucket_level_access`), `checkov+kics+tfsec` (1 — `gke.tf` Stackdriver Logging), `checkov+terrascan` (1 — `instances.tf` CSEK).
  - `POSSIBLE_MATCH`: `checkov+tfsec` (8), `kics+tfsec` (4), `checkov+kics+terrascan` (1), `checkov+kics+tfsec` (1), `kics+terrascan` (1), `checkov+kics` (1), `checkov+terrascan` (1).

---

## 4. Construção da Amostra Rotulada Manualmente (`ground truth`)

### 4.1. Critérios Objetivos de Rotulagem Manual

Para evitar circularidade metodológica, a amostra de gabarito **não utilizou a saída do correlacionador como verdade absoluta**. Cada par de achados de ferramentas diferentes foi inspecionado contra o código-fonte `.tf` do TerraGoat, verificando:

1. **Mesmo arquivo e mesmo endereço de recurso Terraform (`tipo.nome`)**: condição necessária para equivalência.
2. **Atributo ou sub-bloco de configuração afetado**: verificação direta no HCL se as duas regras avaliam a mesma propriedade (ex.: `ssl_enforcement_enabled`, `storage_encrypted`, `enable_legacy_abac`, `uniform_bucket_level_access`, `backup_retention_period`).
3. **Condição semântica de segurança e condição de remediação**: dois achados recebem `SAME_ISSUE` (`expected_group = "MERGED"`) somente quando apontam a mesma falha de configuração e são corrigidos pela mesma alteração no código Terraform.
4. **Independência de controles (`DIFFERENT_ISSUE`, `expected_group = "SEPARATE"`)**: quando dois achados ocorrem no mesmo bloco `resource`, mas avaliam propriedades ortogonais (ex.: criptografia em repouso vs. exposição de rede pública; monitoramento OMS vs. RBAC; rotação/imutabilidade de tags vs. criptografia KMS).
5. **Sobreposição parcial ou regra disjuntiva/agregada (`UNCERTAIN`, `expected_group = "UNCERTAIN"`)**: quando uma ferramenta define uma regra guarda-chuva ou disjuntiva (ex.: exigir CSEK **ou** CMEK; exigir qualquer log em `log_publishing_options`; exigir todas as categorias de log simultaneamente; ou bloquear `0.0.0.0/0` em todas as portas vs. especificamente na porta 22/SSH) e outra ferramenta avalia apenas um subcaso específico. Nesses casos, a decisão é registrada como `UNCERTAIN` e excluída dos denominadores de `TP`, `FP`, `FN` e `TN` para não distorcer artificialmente a precisão ou a revocação.

### 4.2. Composição da Amostra (`docs/evidence/ground_truth_sample.json` e `.csv`)

A amostra contém **60 pares de achados reais** distribuídos nos 3 alvos e cobrindo todas as 4 ferramentas e todos os 6 pares de ferramentas:

| Dimensão | Distribuição na Amostra (`n_total = 60`) |
| :--- | :--- |
| **Por Rótulo Manual (`decision`)** | `SAME_ISSUE`: **45** \| `DIFFERENT_ISSUE`: **11** \| `UNCERTAIN`: **4** (`n_evaluated = 56`) |
| **Por Alvo (`target`)** | `terraform/azure`: **22** (21 avaliados, 1 `UNCERTAIN`) \| `terraform/aws`: **20** (19 avaliados, 1 `UNCERTAIN`) \| `terraform/gcp`: **18** (16 avaliados, 2 `UNCERTAIN`) |
| **Por Ferramenta (`tools`)** | `checkov`: **35** \| `terrascan`: **33** \| `tfsec`: **29** \| `kics`: **23** |
| **Por Par de Ferramentas (`tool_pair`)** | `checkov × terrascan`: **16** \| `checkov × tfsec`: **16** \| `kics × terrascan`: **12** \| `kics × tfsec`: **8** \| `terrascan × tfsec`: **5** \| `checkov × kics`: **3** |
| **Por Categoria Canônica** | `encryption_and_data_protection`: **18** \| `observability_and_logging`: **15** \| `access_control_and_iam`: **11** \| `network_and_infrastructure_security`: **9** \| `backup_and_resilience`: **3** \| `configuration_and_best_practices`: **3** \| `secrets_management`: **1** |

---

## 5. Resultados Empíricos de Precisão, Revocação e F1-Score

O módulo [src/tfsa/evaluation.py](../src/tfsa/evaluation.py) avalia os dois regimes operacionais do framework:
- **Modo Estrito (`strict` / `possible_not_merged`)**: considera correlacionados apenas achados agrupados no mesmo `ConsolidatedFinding` com estado `MATCHED`.
- **Modo Relaxado (`relaxed` / `possible_merged`)**: considera correlacionados achados agrupados no mesmo `ConsolidatedFinding` com estado `MATCHED` ou `POSSIBLE_MATCH`.

### 5.1. Impacto das Correções da Frente 1 (Antes vs. Depois)

A tabela abaixo compara o desempenho do motor de correlação sobre os mesmos 60 casos reais **antes** e **depois** das correções estruturais da Frente 1 ([docs/CORRECOES_CORRELACAO.md](CORRECOES_CORRELACAO.md)):

| Regime de Correlação | Estado do Motor | `TP` | `FP` | `FN` | `TN` | `UNCERTAIN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Estrito (`MATCHED`)** | Antes da Frente 1 | 15 | 0 | 30 | 11 | 4 | 1,0000 (100,0%) | 0,3333 (33,3%) | 0,5000 (50,0%) |
| **Estrito (`MATCHED`)** | **Após Frente 1 (Atual)** | **30** | **0** | **15** | **11** | **4** | **1,0000 (100,0%)** | **0,6667 (66,7%)** | **0,8000 (80,0%)** |
| **Relaxado (`MATCHED + POSSIBLE_MATCH`)** | Antes da Frente 1 | 21 | 1 | 24 | 10 | 4 | 0,9545 (95,5%) | 0,4667 (46,7%) | 0,6269 (62,7%) |
| **Relaxado (`MATCHED + POSSIBLE_MATCH`)** | **Após Frente 1 (Atual)** | **41** | **2** | **4** | **9** | **4** | **0,9535 (95,3%)** | **0,9111 (91,1%)** | **0,9318 (93,2%)** |

- No **Modo Estrito (`MATCHED`)**, as correções da Frente 1 **dobraram a revocação** (de **33,3% para 66,7%**, `+33,34 pp`) e elevaram o **F1-score de 0,5000 para 0,8000 (`+30,00 pp`)**, mantendo **100,0% de precisão (`FP = 0`)**.
- No **Modo Relaxado (`MATCHED + POSSIBLE_MATCH`)**, a revocação subiu de **46,7% para 91,1% (`+44,44 pp`)** e o **F1-score atingiu 0,9318 (93,2%)**, com precisão de **95,35% (`41 / 43`)**.

### 5.2. Avaliação Estratificada por Alvo (`azure`, `aws`, `gcp`)

| Alvo | Modo | `n_total` | `n_eval` | `UNC` | `TP` | `FP` | `FN` | `TN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`terraform/azure`** | `strict` (`MATCHED`) | 22 | 21 | 1 | 11 | 0 | 5 | 5 | **1,0000** | **0,6875** | **0,8148** |
| **`terraform/azure`** | `relaxed` (`+POSSIBLE`) | 22 | 21 | 1 | 14 | 1 | 2 | 4 | **0,9333** | **0,8750** | **0,9032** |
| **`terraform/aws`** | `strict` (`MATCHED`) | 20 | 19 | 1 | 9 | 0 | 6 | 4 | **1,0000** | **0,6000** | **0,7500** |
| **`terraform/aws`** | `relaxed` (`+POSSIBLE`) | 20 | 19 | 1 | 15 | 0 | 0 | 4 | **1,0000** | **1,0000** | **1,0000** |
| **`terraform/gcp`** | `strict` (`MATCHED`) | 18 | 16 | 2 | 10 | 0 | 4 | 2 | **1,0000** | **0,7143** | **0,8333** |
| **`terraform/gcp`** | `relaxed` (`+POSSIBLE`) | 18 | 16 | 2 | 12 | 1 | 2 | 1 | **0,9231** | **0,8571** | **0,8889** |

### 5.3. Avaliação Estratificada por Par de Ferramentas

| Par de Ferramentas | Modo | `n_total` | `n_eval` | `UNC` | `TP` | `FP` | `FN` | `TN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`checkov × kics`** | `strict` | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 1,0000 | 1,0000 | 1,0000 |
| **`checkov × kics`** | `relaxed` | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 1,0000 | 1,0000 | 1,0000 |
| **`checkov × terrascan`** | `strict` | 16 | 16 | 0 | 9 | 0 | 4 | 3 | 1,0000 | 0,6923 | 0,8182 |
| **`checkov × terrascan`** | `relaxed` | 16 | 16 | 0 | 11 | 1 | 2 | 2 | 0,9167 | 0,8462 | 0,8800 |
| **`checkov × tfsec`** | `strict` | 16 | 14 | 2 | 5 | 0 | 3 | 6 | 1,0000 | 0,6250 | 0,7692 |
| **`checkov × tfsec`** | `relaxed` | 16 | 14 | 2 | 7 | 1 | 1 | 5 | 0,8750 | 0,8750 | 0,8750 |
| **`kics × terrascan`** | `strict` | 12 | 12 | 0 | 6 | 0 | 5 | 1 | 1,0000 | 0,5455 | 0,7059 |
| **`kics × terrascan`** | `relaxed` | 12 | 12 | 0 | 11 | 0 | 0 | 1 | 1,0000 | 1,0000 | 1,0000 |
| **`kics × tfsec`** | `strict` | 8 | 6 | 2 | 3 | 0 | 2 | 1 | 1,0000 | 0,6000 | 0,7500 |
| **`kics × tfsec`** | `relaxed` | 8 | 6 | 2 | 4 | 0 | 1 | 1 | 1,0000 | 0,8000 | 0,8889 |
| **`terrascan × tfsec`** | `strict` | 5 | 5 | 0 | 4 | 0 | 1 | 0 | 1,0000 | 0,8000 | 0,8889 |
| **`terrascan × tfsec`** | `relaxed` | 5 | 5 | 0 | 5 | 0 | 0 | 0 | 1,0000 | 1,0000 | 1,0000 |

### 5.4. Avaliação Estratificada por Ferramenta

| Ferramenta | Modo | `n_total` | `n_eval` | `UNC` | `TP` | `FP` | `FN` | `TN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`checkov`** | `strict` / `relaxed` | 35 | 33 | 2 | 17 / 21 | 0 / 2 | 7 / 3 | 9 / 7 | 1,0000 / 0,9130 | 0,7083 / 0,8750 | 0,8293 / 0,8936 |
| **`kics`** | `strict` / `relaxed` | 23 | 21 | 2 | 12 / 18 | 0 / 0 | 7 / 1 | 2 / 2 | 1,0000 / 1,0000 | 0,6316 / 0,9474 | 0,7742 / 0,9730 |
| **`terrascan`** | `strict` / `relaxed` | 33 | 33 | 0 | 19 / 27 | 0 / 1 | 10 / 2 | 4 / 3 | 1,0000 / 0,9643 | 0,6552 / 0,9310 | 0,7917 / 0,9474 |
| **`tfsec`** | `strict` / `relaxed` | 29 | 25 | 4 | 12 / 16 | 0 / 1 | 6 / 2 | 7 / 6 | 1,0000 / 0,9412 | 0,6667 / 0,8889 | 0,8000 / 0,9143 |

### 5.5. Avaliação Estratificada por Categoria Canônica

| Categoria Canônica | Modo | `n_total` | `n_eval` | `UNC` | `TP` | `FP` | `FN` | `TN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`access_control_and_iam`** | `strict` / `relaxed` | 11 | 11 | 0 | 6 / 8 | 0 / 0 | 4 / 2 | 1 / 1 | 1,0000 / 1,0000 | 0,6000 / 0,8000 | 0,7500 / 0,8889 |
| **`backup_and_resilience`** | `strict` / `relaxed` | 3 | 3 | 0 | 2 / 2 | 0 / 0 | 0 / 0 | 1 / 1 | 1,0000 / 1,0000 | 1,0000 / 1,0000 | 1,0000 / 1,0000 |
| **`configuration_and_best_practices`** | `strict` / `relaxed` | 3 | 3 | 0 | 0 / 1 | 0 / 0 | 2 / 1 | 1 / 1 | **N/A** / 1,0000 | 0,0000 / 0,5000 | **N/A** / 0,6667 |
| **`encryption_and_data_protection`** | `strict` / `relaxed` | 18 | 17 | 1 | 8 / 14 | 0 / 1 | 6 / 0 | 3 / 2 | 1,0000 / 0,9333 | 0,5714 / 1,0000 | 0,7273 / 0,9655 |
| **`network_and_infrastructure_security`** | `strict` / `relaxed` | 9 | 8 | 1 | 3 / 4 | 0 / 1 | 2 / 1 | 3 / 2 | 1,0000 / 0,8000 | 0,6000 / 0,8000 | 0,7500 / 0,8000 |
| **`observability_and_logging`** | `strict` / `relaxed` | 15 | 13 | 2 | 10 / 11 | 0 / 0 | 1 / 0 | 2 / 2 | 1,0000 / 1,0000 | 0,9091 / 1,0000 | 0,9524 / 1,0000 |
| **`secrets_management`** | `strict` / `relaxed` | 1 | 1 | 0 | 1 / 1 | 0 / 0 | 0 / 0 | 0 / 0 | 1,0000 / 1,0000 | 1,0000 / 1,0000 | 1,0000 / 1,0000 |

*(Nota: Em `configuration_and_best_practices` no modo `strict`, como `TP + FP = 0`, a precisão e o F1-score são reportados como `None` / `"N/A"`, nunca como `0.0`.)*

### 5.6. Avaliação Estratificada por Nível de Severidade

| Nível de Severidade (presente em ao menos 1 achado do par) | Modo | `n_total` | `n_eval` | `UNC` | `TP` | `FP` | `FN` | `TN` | Precisão | Revocação | F1-Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`CRITICAL`** | `strict` / `relaxed` | 7 | 6 | 1 | 2 / 2 | 0 / 1 | 1 / 1 | 3 / 2 | 1,0000 / 0,6667 | 0,6667 / 0,6667 | 0,8000 / 0,6667 |
| **`HIGH`** | `strict` / `relaxed` | 25 | 25 | 0 | 12 / 19 | 0 / 1 | 9 / 2 | 4 / 3 | 1,0000 / 0,9500 | 0,5714 / 0,9048 | 0,7273 / 0,9268 |
| **`MEDIUM`** | `strict` / `relaxed` | 32 | 28 | 4 | 18 / 23 | 0 / 0 | 6 / 1 | 4 / 4 | 1,0000 / 1,0000 | 0,7500 / 0,9583 | 0,8571 / 0,9787 |
| **`LOW`** | `strict` / `relaxed` | 9 | 8 | 1 | 5 / 7 | 0 / 0 | 2 / 0 | 1 / 1 | 1,0000 / 1,0000 | 0,7143 / 1,0000 | 0,8333 / 1,0000 |
| **`UNKNOWN` (Checkov JSON nativo)** | `strict` / `relaxed` | 35 | 33 | 2 | 17 / 21 | 0 / 2 | 7 / 3 | 9 / 7 | 1,0000 / 0,9130 | 0,7083 / 0,8750 | 0,8293 / 0,8936 |

---

## 6. Principais Padrões de Erro de Correlação Observados

A inspeção detalhada dos falsos negativos (`FN`) e falsos positivos (`FP`) revelou quatro padrões estruturais bem definidos:

1. **Omissão de atributo (`MissingAttribute`) apontando para o bloco inteiro (`FN` no modo `strict`, recuperado como `TP` no modo `relaxed`):**
   - *Exemplos:* `GT-012` (`key_vault.tf` auditoria), `GT-013` (`networking.tf` subnet NSG), `GT-014` (`sql.tf` TLS version), `GT-032` e `GT-033` (`rds.tf` `storage_encrypted` omitido nos clusters Aurora), `GT-034` e `GT-035` (`es.tf` `encrypt_at_rest`), `GT-036` (`db-app.tf` IAM Auth), `GT-053` (`big_data.tf` Cloud SQL SSL), `GT-054` (`gke.tf` COS node image).
   - *Causa:* Quando o erro consiste na ausência de um atributo opcional no HCL, ferramentas como Checkov, tfsec e Terrascan reportam o intervalo completo do bloco `resource` (`> 5` linhas) e nem sempre preenchem metadados de chave de atributo nas duas pontas. Por projeto conservador, o framework classifica esses casos como `POSSIBLE_MATCH` (`topic_same_resource`), evitando falsos positivos em `MATCHED`.

2. **Divergência terminológica por siglas/abreviações em cliques de 3 ou 4 ferramentas (`FN` em ambos os modos — 4 casos):**
   - *Exemplos:*
     - `GT-015` (`aks.tf`): Checkov (`CKV_AZURE_8`) e KICS usam `"Kubernetes Dashboard"` e formam grupo `MATCHED` por `attribute_match` (`kube_dashboard`), enquanto Terrascan (`AC_AZURE_0161`) escreve `"Ensure Kube Dashboard is disabled"` (`"kube"` $\neq$ `"kuber"`) e não extrai o caminho de atributo.
     - `GT-016` (`key_vault.tf`): Checkov (`CKV_AZURE_109`, `"Ensure that key vault allows firewall rules settings"`) forma grupo `MATCHED` com KICS por `attribute_match` (`network_acls`), enquanto tfsec (`AVD-AZU-0013`, `"Key vault should have the network acl block specified"`) não expõe atributo estruturado e é bloqueado por `cross_group`.
     - `GT-055` (`gke.tf`): No problema de Legacy ABAC (`enable_legacy_abac = true`, linha 12), Checkov (`CKV_GCP_7`), KICS (`5baa92d2`) e Terrascan (`AC_GCP_0028`) formam um grupo `MATCHED` de 3 ferramentas (`confidence = 0,90` e `0,85`). Quando o vínculo confirmado `kics#5baa92d2 ~ tfsec#AVD-GCP-0062` (`location_and_topic`, `confidence = 0,80`) tenta adicionar o tfsec ao grupo, o `_Merger` exige que todos os pares do clique tenham evidência em `known`. Como Terrascan (`"Ensure Legacy Authorization is set to disabled..."`) e tfsec (`"Cluster has legacy ABAC enabled."`) usam `"Authorization"` vs. `"ABAC"` e compartilham apenas 1 radical não ubíquo (`"legac"`), a fusão é bloqueada por `inconsistent_group`.
     - `GT-056` (`big_data.tf`): Checkov (`CKV_GCP_15`) e KICS (`e576ce44`) formam `MATCHED` por `attribute_match` (`access`) no dataset BigQuery público, enquanto Terrascan (`AC_GCP_0230`) possui `rule_name` camelCase (`bqDatasetPubliclyAccessible`) sem correspondência exata de título e sem atributo estruturado, ficando retido em `cross_group`.

3. **Emparelhamento residual por vocabulário do recurso em `POSSIBLE_MATCH` (`FP` apenas no modo `relaxed` — 2 casos):**
   - *Exemplos:*
     - `GT-017` (`key_vault.tf`): Como `CKV_AZURE_109` (`network_acls`) já se uniu ao KICS em `MATCHED`, o achado `tfsec#AVD-AZU-0013` (`network_acls`) ficou livre na Fase 2 e formou `POSSIBLE_MATCH` (`topic_same_resource`) com `checkov#CKV_AZURE_189` (`public_network_access_enabled`) por compartilharem os radicais `"vault"`, `"netwo"` e `"acces"`.
     - `GT-057` (`big_data.tf`): Como `CKV_GCP_15` (exposição pública do BigQuery) já se uniu ao KICS em `MATCHED`, o achado `terrascan#AC_GCP_0230` (exposição pública do BigQuery) ficou livre na Fase 2 e formou `POSSIBLE_MATCH` (`topic_same_resource`) com `checkov#CKV_GCP_81` (criptografia CSEK do BigQuery) por compartilharem `"datas"` e `"query"` em um recurso com apenas 3 unidades (`< context_df_min_units = 4`).
   - *Observação crítica:* Ambos os falsos positivos ocorrem **exclusivamente em `POSSIBLE_MATCH` (modo `relaxed`)**. No modo `strict` (`MATCHED`), ambos são corretamente mantidos separados (`FP = 0`). Isso valida empiricamente a decisão arquitetural do framework de separar `MATCHED` (100% de precisão na amostra) de `POSSIBLE_MATCH` (95,35% de precisão e 91,11% de revocação).

---

## 7. Limitações e Ameaças à Validade

1. **Validade Externa (Escopo do Benchmark):** Os experimentos foram conduzidos sobre os três módulos principais (`azure`, `aws`, `gcp`) do repositório intencionalmente vulnerável **TerraGoat**. Embora cubram 38 arquivos `.tf` e 1.047 achados reais de quatro ferramentas, módulos corporativos com uso intensivo de módulos remotos (`module "..."`), expressões dinâmicas (`for_each`, `dynamic`) e variáveis complexas podem apresentar taxas diferentes de extração de atributos e resolução de recursos.
2. **Validade Interna (Tamanho da Amostra Rotulada):** A amostra de *ground truth* possui 60 pares auditados manualmente (56 determinísticos e 4 `UNCERTAIN`), estratificados intencionalmente para incluir casos fáceis, limítrofes e negativos nas 4 ferramentas e 3 nuvens. Por se tratar de uma amostra estratificada (e não do produto cartesiano exaustivo de todos os pares possíveis nos 1.047 achados), os valores de precisão e revocação refletem o desempenho sobre pares candidatos no mesmo recurso.
3. **Ausência de Severidade e Categoria Nativas em Parte das Ferramentas:** No formato JSON nativo, o Checkov não informa severidade nem categoria semântica (sem chave de API da Prisma Cloud), e o tfsec não informa categoria. Conforme documentado em [docs/SARIF_SUPPORT.md](SARIF_SUPPORT.md) e [docs/CATEGORY_EQUIVALENCES.md](CATEGORY_EQUIVALENCES.md), o framework preserva `UNKNOWN` / `undefined` com motivo explícito, sem imputar valores artificiais.
4. **Incompatibilidade Sintática Legada no Alvo `terraform/aws` para o `terraform validate`:** O diretório `terraform/aws` do TerraGoat utiliza declarações legadas do Terraform 0.11 (`type = "string"` entre aspas), fazendo com que o `terraform init -backend=false` do Terraform `1.17.0` retorne `EXEC_ERROR`. O orquestrador isolou essa falha sem afetar a execução das quatro ferramentas de segurança (`checkov`, `tfsec`, `kics`, `terrascan`).
