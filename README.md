# `tfsa` — Padronização e Agregação de Resultados de Análise de Segurança para Terraform

Protótipo acadêmico de Trabalho de Conclusão (TC) desenvolvido para executar, coletar, normalizar, correlacionar, medir e apresentar de maneira unificada resultados de analisadores estáticos sobre código Terraform (HCL), preservando rastreabilidade aos relatórios originais e sem provisionar recursos em nuvem.

## Ferramentas e Formatos Suportados

* **Checkov** (segurança e segredos; saída JSON nativa e SARIF 2.1.0)
* **tfsec** (segurança Terraform; saída JSON nativa e SARIF 2.1.0; *ferramenta em modo de manutenção*)
* **KICS** (segurança e segredos; saída JSON nativa e SARIF 2.1.0; requer `assets/queries`)
* **Terrascan** (segurança e compliance; saída JSON nativa e SARIF 2.1.0; *integração legada — projeto arquivado*)
* **Terraform Validate** (`terraform init -backend=false` + `terraform validate -json` em cópia isolada; gera `ConfigDiagnostic` separado dos achados de segurança)

## Instalação e ambiente

Requer Python `>=3.12`. Em ambiente virtual:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Binários externos (`checkov`, `tfsec`, `kics`, `terrascan`, `terraform`) são opcionais individualmente: a indisponibilidade de uma ferramenta é registrada como `UNAVAILABLE` sem bloquear as demais. Para o KICS, configure `analyzers.kics.options.queries_path` (em `config/default.yaml`) ou a variável `KICS_QUERIES_PATH`.

## Uso da CLI

```bash
# Verificar ferramentas detectadas e versões
tfsa list-tools

# Executar análise estática e gerar relatório consolidado (JSON, HTML, CSV)
tfsa scan --repo /caminho/terragoat --target terraform/azure
# O perfil experimental procura os analisadores no PATH.
export KICS_QUERIES_PATH=/caminho/kics/assets/queries
tfsa scan --config config/experimental.yaml --repo /caminho/terragoat --target terraform/aws --run-id exp-aws
tfsa scan --config config/experimental.yaml --repo /caminho/terragoat --target terraform/gcp --run-id exp-gcp

# Executar apenas validação de configuração (sem aplicar ou planejar infraestrutura)
tfsa validate --repo /caminho/terragoat --target terraform/azure

# Regenerar relatórios offline a partir de uma execução preservada
tfsa report <run_id_ou_diretorio>
```

> **Segurança:** O executor (`src/tfsa/adapters/runner.py`) usa `shell=False`, remove credenciais de nuvem (`AWS_*`, `ARM_*`, `AZURE_*`, `GOOGLE_*`, `TF_VAR_*`, `TF_TOKEN_*`, `BC_*`, `PRISMA_*`) do ambiente dos processos filhos e recusa subcomandos do Terraform que alteram ou consultam infraestrutura (`apply`, `destroy`, `plan`, `import`, `refresh`, `state`, etc.).

## Estrutura do projeto

* `config/default.yaml` — Configuração padrão validada por Pydantic (`src/tfsa/config.py`), incluindo parâmetros de correlação e `metrics.category_equivalences`.
* `src/tfsa/adapters/` — Adaptadores por ferramenta e executor seguro.
* `src/tfsa/normalization/` — Conversão para o modelo canônico (`Finding`, `ConfigDiagnostic`) a partir de JSON nativo e SARIF 2.1.0 (`sarif.py`), com JSON Pointer (RFC 6901).
* `src/tfsa/correlation/` — Motor determinístico e explicável de correlação e deduplicação (`MATCHED`, `POSSIBLE_MATCH`, `DISTINCT`) estável com 4 ferramentas simultâneas.
* `src/tfsa/metrics/` — 24 métricas formais com estados explícitos (`computed`, `undefined`, `not_applicable`) e cálculo de divergência de severidade e categoria entre ferramentas.
* `src/tfsa/evaluation.py` — Avaliação empírica de `TP`, `FP`, `FN`, `TN`, Precisão, Revocação e F1-score contra amostra rotulada manualmente (`docs/evidence/ground_truth_sample.json` e `.csv`).
* `src/tfsa/integrity/` — 10 verificações de integridade, fidelidade à origem e reprodutibilidade.
* `src/tfsa/reporting/` — Geradores de `consolidated.json`, `report.html` (autocontido) e `findings.csv`.
* `docs/` — Documentação técnica e experimental:
  * Especificação do framework: `execution.md`, `data-model.md`, `correlation.md`, `metrics.md`, `report.md`, `severity-mapping.md` e `docs/schema/`.
  * Auditoria e evolução experimental: `AUDITORIA_TECNICA_E_ACADEMICA.md`, `HISTORICO_DE_MELHORIAS.md`, `CORRECOES_CORRELACAO.md`, `SARIF_SUPPORT.md`, `CATEGORY_EQUIVALENCES.md` e `AVALIACAO_EXPERIMENTAL.md`.
* `tests/` — Testes unitários, de integração, SARIF, avaliação empírica, fixtures reais/sintéticas e e2e (`TERRAGOAT_PATH`).

## Testes

```bash
.venv/bin/pytest -v
```
