# Fixtures

| Arquivo | Origem | Observações |
|---|---|---|
| `checkov/azure_real.json` | **Real**: Checkov 3.3.29 | `checkov -d <terraform/azure> -o json --output-file-path <dir> --quiet`. Lista de 2 blocos (`secrets`, `terraform`). |
| `tfsec/azure_real.json` | **Real**: tfsec v1.28.14 | `tfsec <terraform/azure> --format json --out r.json --no-color` |
| `kics/azure_real.json` | **Real**: KICS 2.1.20 | `kics scan -p <terraform/azure> -q <assets/queries v2.1.20> -o <dir> --report-formats json,sarif --no-progress`, executado a partir de `/home/runner/tools` (`file_name` é relativo a esse diretório). |
| `terrascan/synthetic.json` | **SINTÉTICO** | Usado nos testes de robustez e dublês onde não havia execução com rede. |
| `terrascan/azure_real.json` | **Real**: Terrascan 1.19.9 | `terrascan scan -i terraform -d <terraform/azure> -o json` (14 violações em `reports/20261028T205940Z-27ef2f/`). |
| `terraform_validate/synthetic_*.json` | **SINTÉTICO** | Casos sintéticos mínimos (válido/inválido) para testes de adaptador e robustez. |
| `terraform_validate/azure_real.json` | **Real**: Terraform v1.17.0 | `terraform validate -json -no-color` após `init -backend=false` (35 diagnósticos: 34 erros e 1 aviso, em `reports/20261028T205940Z-27ef2f/`). |

Os relatórios reais vêm do commit `729f8da62c6a85ce4af5ad3d123de97776d954c4` do TerraGoat,
clonado em `/home/runner/terragoat`; por isso contêm esses caminhos absolutos.
Na distribuição pública, os caminhos de conta foram anonimizados; os hashes da Etapa 4 correspondem aos arquivos distribuídos. Os originais permanecem no acervo local do trabalho. Substituir as fixtures sintéticas por saídas reais assim que
as ferramentas puderem ser executadas (ver docs de limitações).

## Adições da Etapa 3

`evaluation/{azure,aws,gcp}.json` contém projeções dos achados dos relatórios `20261028T205940Z-27ef2f`, `exp-aws` e `exp-gcp`, respectivamente. Incluem todos os achados dos três alvos, pois a correlação usa o contexto do conjunto inteiro. Preservam os identificadores, os campos usados na correlação e os ponteiros de origem, sem incluir os relatórios completos. O teste de avaliação aplica o gabarito original de 60 casos.

| Arquivo | Origem | Observações |
|---|---|---|
| `checkov/badhcl_real.json` | **Real**: Checkov 3.3.29 | Saída para um `main.tf` mínimo com HCL inválido (`resource "aws_s3_bucket" "b" {` sem fechamento): `parsing_errors: 1`, nada avaliado. Usado para provar o estado "inconclusivo". |

Os dublês de execução (`tests/helpers.py`, `tests/fake_tools.py`) servem estes arquivos; **não** são execuções reais das ferramentas.
Execuções reais: apenas `tests/e2e/` (exige `TERRAGOAT_PATH`) e `docs/evidence/etapa3-real-run/`.

## Etapa 4: execução REAL completa

| Diretório | Origem | Observações |
|---|---|---|
| `real_run/etapa4-real-1/` | **Real**: `tfsa scan` com Checkov 3.3.29, tfsec 1.28.14, KICS 2.1.20 e Terrascan 1.19.9 (TIMEOUT real); Terraform ausente (UNAVAILABLE) | TerraGoat `729f8da`, `terraform/azure`. Diretório de execução INTEGRAL (manifesto, `raw/`, `logs/`, `record.json`, `normalized.json`), sem o subdiretório `report/` (regenerável com `tfsa report`). O manifesto contém caminhos absolutos do ambiente de origem; por isso, fora dele, a verificação `terraform_files_unchanged` fica `not_checked`. |
