# Execução das ferramentas (Etapa 3)

Escopo: análise **estática** e local do diretório `terraform/azure` do TerraGoat. "Azure" identifica o provedor
descrito nos `.tf`; nada é implantado, nenhuma credencial de nuvem é usada, nenhum backend remoto é acessado.

## Segurança da execução
* `subprocess.run(lista, shell=False)`; stdin fechado; timeout configurável; leitura de saída limitada (`max_output_bytes`).
* O runner **recusa** `apply`, `destroy`, `plan`, `import`, `refresh`, `state`, `taint`… em qualquer posição dos argumentos de `terraform`/`tofu` (`UnsafeCommandError`), inclusive via `extra_args`.
* Variáveis `AWS_*`, `AZURE_*`, `ARM_*`, `GOOGLE_*`, `GCP_*`, `CLOUDSDK_*`, `TF_VAR_*`, `TF_TOKEN_*`, `BC_*`, `PRISMA_*`, `GITHUB_TOKEN`, `GH_TOKEN` são removidas do ambiente dos filhos (evita, p.ex., upload de resultados do Checkov). `TF_IN_AUTOMATION=1`, `TF_INPUT=0`, `CHECKPOINT_DISABLE=1`, `NO_COLOR=1` são forçadas.
* Terraform Validate roda numa **cópia isolada** do alvo (sem `.git`, `.terraform`, `*.tfstate*`), com `terraform init -backend=false -input=false`; a cópia é removida ao final (`keep_workdir: true` a preserva).

## Estados
| Estado | Significado |
|---|---|
| `UNAVAILABLE` | Executável ausente ou pré-requisito faltando (KICS sem `queries_path`). Nada foi executado. |
| `EXEC_ERROR` | Falha ao iniciar, morto por sinal, código de erro sem relatório utilizável, `terraform init` falhou, **ou análise inconclusiva** (ver abaixo). |
| `TIMEOUT` | Excedeu `timeout_seconds` (ou `init_timeout_seconds`). Relatório parcial é preservado em `logs/`, mas não é interpretado. |
| `INVALID_REPORT` | O processo indica execução concluída, mas o relatório falta, está vazio/truncado/inválido, tem estrutura inesperada, ou nenhum registro pôde ser normalizado. |
| `OK_WITH_FINDINGS` / `OK_NO_FINDINGS` | Relatório válido interpretado, com/sem registros. Para Terraform Validate, "registros" são diagnósticos. |

## Regra de decisão (o código de saída nunca decide sozinho)
1. Sem executável/pré-requisito → `UNAVAILABLE`.
2. Falha ao iniciar ou morte por sinal → `EXEC_ERROR`; timeout → `TIMEOUT`.
3. **Relatório válido prevalece sobre o código**: sem registros e análise inconclusiva → `EXEC_ERROR`; sem registros normalizáveis → `INVALID_REPORT`; senão `OK_*`. Código incoerente com o relatório gera **aviso** em `warnings`.
4. Sem relatório utilizável: se o código está entre os que indicam "execução concluída" → `INVALID_REPORT`; caso contrário → `EXEC_ERROR`.

"Inconclusivo" = não houve registros **e** a ferramenta sinalizou que não avaliou nada: Checkov com `parsing_errors > 0` e `passed = 0`; KICS com `files_parsed = 0`; Terrascan com código 4 (erros sem violações); Terraform Validate com `valid=false` sem diagnósticos.

## Convenções de saída por ferramenta
| Ferramenta (versão) | Concluída | Há resultados | Erro | Fonte |
|---|---|---|---|---|
| Checkov 3.3.29 | 0, 1 | 1 | 2 (crash) | `--help`; sondagem: dir. inexistente ⇒ **0 sem relatório** (⇒ `INVALID_REPORT`); HCL inválido ⇒ 0 com `parsing_errors` |
| tfsec 1.28.14 | 0 | 1 | 1 (ambíguo) | Sondagem: dir. inexistente e HCL inválido ⇒ 1 **sem relatório** (⇒ `EXEC_ERROR`) |
| KICS 2.1.20 | 0, 20, 30, 40, 50 | 20–50 | 126 | Docs oficiais; sondagem: caminho/queries inexistentes ⇒ 126. **60 (CRITICAL) não verificado**: só gera aviso |
| Terrascan 1.19.9 | 0, 3, 4, 5 | 3, 5 | 1 | Docs oficiais (4 = erros sem violações ⇒ inconclusivo; 5 = erros com violações ⇒ achados + aviso) |
| Terraform Validate | 0 | 1 | 1 (ambíguo) | Docs HashiCorp descrevem o JSON, não enumeram códigos; stdout não-JSON deve ser erro genérico |

## Layout de uma execução
```
reports/<run_id>/
  manifest.json                        # versão do framework, ambiente, config, commit/hash dos .tf, registros por ferramenta
  <alvo>/<ferramenta>/
    raw/…                              # relatórios ORIGINAIS (hash SHA-256 no manifesto)
    logs/<passo>.stdout.txt|stderr.txt # saída bruta de cada processo
    normalized.json                    # achados/diagnósticos canônicos + ignorados + avisos
    record.json                        # estado, versão, comandos, códigos de saída, tempos, avisos
```
`manifest.json` desta etapa (`manifest_version: 0.1-etapa3`) é a base do manifesto completo da Etapa 4.

## Evidências reais e limitações do ambiente
Execução real inicial em `docs/evidence/etapa3-real-run/` e `docs/evidence/etapa4-real-report/` (TerraGoat `729f8da`, `terraform/azure`, 17 `.tf`, ambiente isolado):
Checkov 175, tfsec 86, KICS 93 achados; Terrascan `TIMEOUT` (sem DNS para `registry.terraform.io`); Terraform `UNAVAILABLE`.

Execução real completa posterior com as 5 ferramentas em `reports/20261028T205940Z-27ef2f/` (com `terraform` 1.17.0 instalado e acesso ao registry):
Checkov 3.4.0 (175 achados), tfsec 1.28.14 (86 achados), KICS 2.1.20 (93 achados), Terrascan 1.19.9 (14 achados, exit code 3, 1.66s) e Terraform Validate 1.17.0 (35 diagnósticos: 34 erros de schema/provider legado e 1 aviso, 0 achados de segurança).

* **Terraform Validate em modo offline**: exige `terraform init -backend=false` prévio (que baixa providers quando não há cache/mirror local); sem o binário fica `UNAVAILABLE`, e sem acesso ao registry falha no `init` com `EXEC_ERROR` (ou `TIMEOUT`).
* **Terrascan em modo offline**: tenta resolver providers em `registry.terraform.io` e fica em retry sem rede (log em `terrascan_scan.stderr.txt`, levando a `TIMEOUT`). `--non-recursive` e `--iac-version` não evitam. Com rede disponível, conclui normalmente (`OK_WITH_FINDINGS`).
* **KICS** exige as queries (`assets/queries` do repositório, tag compatível); o tarball de release não as contém.
* **Reprodutibilidade**: a identidade dos achados (regra, arquivo, linhas, recurso, `similarity_id` do KICS) foi idêntica entre execuções; os **bytes** dos relatórios não: o Checkov reordena listas em `evaluated_keys`, o KICS muda timestamps, ordem de `paths` e o texto de `actual_value` (ex.: `mssql1` vs `mssql7` para o mesmo achado). A correlação não deve depender do texto/ordem das evidências.
* Timeout mata só o processo filho direto; netos podem sobreviver. O arquivo temporário de saída não tem limite em disco (só a leitura é limitada).
* O Checkov registra evidência de código; achados de `secrets` podem conter valores sensíveis no relatório bruto (no TerraGoat são fictícios). `reports/` está no `.gitignore`.

## Validar localmente o que faltou
```bash
# Terraform Validate real (requer terraform no PATH e acesso ao registry)
tfsa validate --repo /caminho/terragoat --run-id local-validate --strict
# Terrascan real (requer acesso a registry.terraform.io)
tfsa scan --repo /caminho/terragoat -t terrascan --run-id local-terrascan
```
Se o `init` falhar por rede, o estado será `EXEC_ERROR` com a causa em `status_reason` e em `logs/init.stderr.txt`.
