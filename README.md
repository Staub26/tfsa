# `tfsa` — Padronização e Agregação de Resultados de Análise de Segurança para Terraform

Protótipo acadêmico de Trabalho de Conclusão (TC) desenvolvido para executar, coletar, normalizar, correlacionar, medir e apresentar de maneira unificada resultados de analisadores estáticos sobre código Terraform (HCL), preservando rastreabilidade aos relatórios originais e sem provisionar recursos em nuvem.

## Ferramentas e Formatos Suportados

* **Checkov** (segurança e segredos; saída JSON nativa e SARIF 2.1.0)
* **tfsec** (segurança Terraform; saída JSON nativa e SARIF 2.1.0; *ferramenta em modo de manutenção*)
* **KICS** (segurança e segredos; saída JSON nativa e SARIF 2.1.0; requer `assets/queries`)
* **Terrascan** (segurança e compliance; saída JSON nativa e SARIF 2.1.0; *integração legada — projeto arquivado*)
* **Terraform Validate** (`terraform init -backend=false` + `terraform validate -json` em cópia isolada; gera `ConfigDiagnostic` separado dos achados de segurança)

## 1. Instalar o TFSA

O roteiro usa **Bash no Ubuntu 24.04**, inclusive no WSL2. No Windows, abra o terminal do Ubuntu para executar os blocos. O TFSA requer **Python 3.12 ou superior**. Os downloads abaixo são para **Linux x86-64** (`uname -m` deve mostrar `x86_64`); em ARM64, escolha os artefatos Linux ARM64 nas páginas de release indicadas.

```bash
sudo apt update
sudo apt install -y git curl ca-certificates tar unzip python3 python3-venv
git clone https://github.com/Staub26/tfsa.git
cd tfsa
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
tfsa version
```

Para **experimentar sem instalar nenhum analisador**, regenere um relatório a partir da execução preservada no repositório:

```bash
tfsa report tests/fixtures/real_run/etapa4-real-1 --output out/demo
```

Abra `out/demo/terraform_azure/report.html` no navegador. Para **analisar código novo**, instale pelo menos um dos analisadores a seguir. Para executar o experimento completo, instale os cinco. Não é preciso ter conta nem credenciais de AWS, Azure ou GCP.

## 2. Instalar os analisadores

Execute este bloco uma vez no terminal atual, a partir da raiz do TFSA. Ele mantém as ferramentas no seu diretório de usuário e os arquivos baixados separados do repositório.

```bash
export TFSA_TOOLS="$HOME/.local/share/tfsa"
export PATH="$TFSA_TOOLS/bin:$PATH"
export KICS_QUERIES_PATH="$TFSA_TOOLS/kics-2.1.20/assets/queries"
mkdir -p "$TFSA_TOOLS/bin" "$TFSA_TOOLS/downloads"
```

Em um novo terminal, repita os três `export` (ou coloque-os em `~/.bashrc`) e execute `source .venv/bin/activate` na raiz do TFSA. As versões abaixo são as da [avaliação experimental](docs/AVALIACAO_EXPERIMENTAL.md); as evidências históricas da Etapa 4 usaram Checkov 3.3.29.

### Checkov 3.4.0

Instale o [pacote oficial do Checkov](https://pypi.org/project/checkov/3.4.0/) em um ambiente separado para que suas dependências não alterem as do TFSA:

```bash
python3 -m venv "$TFSA_TOOLS/checkov-venv"
"$TFSA_TOOLS/checkov-venv/bin/python" -m pip install 'checkov==3.4.0'
ln -sfn "$TFSA_TOOLS/checkov-venv/bin/checkov" "$TFSA_TOOLS/bin/checkov"
checkov --version
```

### tfsec 1.28.14

Use o binário da [release do tfsec](https://github.com/aquasecurity/tfsec/releases/tag/v1.28.14). O adaptador chama `tfsec`; instalar somente o Trivy não fornece esse comando.

```bash
(
  set -e
  cd "$TFSA_TOOLS/downloads"
  base=https://github.com/aquasecurity/tfsec/releases/download/v1.28.14
  curl -fL "$base/tfsec-linux-amd64" -o tfsec-linux-amd64
  curl -fsSL "$base/tfsec_checksums.txt" -o tfsec.sha256
  grep '  tfsec-linux-amd64$' tfsec.sha256 | sha256sum -c -
  install -m 755 tfsec-linux-amd64 "$TFSA_TOOLS/bin/tfsec"
)
tfsec --version
```

### KICS 2.1.20: binário e consultas

O TFSA precisa de **dois componentes da mesma versão**: o [executável do KICS](https://github.com/Checkmarx/kics/releases/tag/v2.1.20) e a pasta `assets/queries`. O clone abaixo traz também as bibliotecas que acompanham as consultas. Faça o clone apenas na primeira instalação.

```bash
(
  set -e
  cd "$TFSA_TOOLS/downloads"
  base=https://github.com/Checkmarx/kics/releases/download/v2.1.20
  archive=kics_2.1.20_linux_amd64.tar.gz
  curl -fL "$base/$archive" -o "$archive"
  curl -fsSL "$base/checksums.txt" -o kics.sha256
  grep "  $archive$" kics.sha256 | sha256sum -c -
  tar -xzf "$archive" kics
  install -m 755 kics "$TFSA_TOOLS/bin/kics"
)
git clone --depth 1 --branch v2.1.20 https://github.com/Checkmarx/kics.git "$TFSA_TOOLS/kics-2.1.20"
test -d "$KICS_QUERIES_PATH/terraform" && kics version
```

### Terrascan 1.19.9

O projeto está arquivado. Para reproduzir a integração legada, use a [release do Terrascan](https://github.com/tenable/terrascan/releases/tag/v1.19.9). O comando `init` prepara as políticas locais e precisa de acesso à rede na primeira instalação.

```bash
(
  set -e
  cd "$TFSA_TOOLS/downloads"
  base=https://github.com/tenable/terrascan/releases/download/v1.19.9
  archive=terrascan_1.19.9_Linux_x86_64.tar.gz
  curl -fL "$base/$archive" -o "$archive"
  curl -fsSL "$base/checksums.txt" -o terrascan.sha256
  grep "  $archive$" terrascan.sha256 | sha256sum -c -
  tar -xzf "$archive" terrascan
  install -m 755 terrascan "$TFSA_TOOLS/bin/terrascan"
)
terrascan version
terrascan init
```

### Terraform CLI 1.17.0

`terraform validate` é um subcomando do [Terraform CLI](https://releases.hashicorp.com/terraform/1.17.0/); não há um pacote `terraform_validate` separado.

```bash
(
  set -e
  cd "$TFSA_TOOLS/downloads"
  base=https://releases.hashicorp.com/terraform/1.17.0
  archive=terraform_1.17.0_linux_amd64.zip
  curl -fL "$base/$archive" -o "$archive"
  curl -fsSL "$base/terraform_1.17.0_SHA256SUMS" -o terraform.sha256
  grep "  $archive$" terraform.sha256 | sha256sum -c -
  unzip -o "$archive" terraform
  install -m 755 terraform "$TFSA_TOOLS/bin/terraform"
)
terraform version
```

## 3. Configurar e verificar

Na raiz do repositório, execute:

```bash
tfsa list-tools --config config/default.yaml
```

Para uma instalação completa, a coluna `disponível` deve mostrar `True` nas cinco linhas. Se aparecer `False`, consulte `detalhe`: para um binário, verifique com `command -v checkov` (ou o nome correspondente); para o KICS, confira também `ls "$KICS_QUERIES_PATH"`.

O [perfil padrão](config/default.yaml) analisa `terraform/azure`. O [perfil experimental](config/experimental.yaml) configura Azure, AWS e GCP. Em ambos, `--repo` indica o clone a analisar e `--target` é relativo a esse clone. Para um projeto cujos `.tf` estão na raiz, use `--target .`. Para uma instalação fora do `PATH`, informe o caminho absoluto em `analyzers.<ferramenta>.executable` no YAML. `analyzers.kics.options.queries_path`, quando preenchido, tem precedência sobre `KICS_QUERIES_PATH`.

## 4. Executar uma análise e ler os resultados

O exemplo usa o [TerraGoat](https://github.com/bridgecrewio/terragoat), projeto Terraform com falhas intencionais usado no TCC. A partir da raiz do TFSA, clone-o em um diretório vizinho e selecione o commit de referência:

```bash
git clone https://github.com/bridgecrewio/terragoat.git ../terragoat
git -C ../terragoat checkout --detach 729f8da62c6a85ce4af5ad3d123de97776d954c4

# Primeira análise: basta ter instalado o Checkov.
tfsa scan --repo ../terragoat --target terraform/azure --tool checkov --run-id exemplo-checkov
```

Com o Checkov 3.4.0 e o commit indicado, a execução de referência retorna `OK_WITH_FINDINGS`, 175 achados e integridade `passed`. Abra `reports/exemplo-checkov/report/terraform_azure/report.html`. Na mesma pasta, `consolidated.json` preserva os resultados estruturados e `findings.csv` permite explorá-los em uma planilha. A ausência de um analisador é registrada como `UNAVAILABLE` e não bloqueia os demais.

Outras formas de execução:

```bash
# Todas as ferramentas habilitadas, nos três alvos do perfil experimental
tfsa scan --config config/experimental.yaml --repo ../terragoat --run-id experimento

# Apenas Terraform Validate, em cópia isolada do alvo
tfsa validate --repo ../terragoat --target terraform/azure

# Regenerar o HTML da primeira análise sem executar os analisadores
tfsa report exemplo-checkov --formats html
```

Use um `--run-id` novo ao repetir um scan, ou omita-o para gerar um identificador automaticamente. A validação não provisiona infraestrutura, mas `terraform init -backend=false` pode precisar de rede para baixar módulos e providers. Em caso de `TIMEOUT` ou `EXEC_ERROR`, consulte o motivo na CLI e os logs em `reports/<run_id>/<alvo>/<ferramenta>/logs/`. Veja [estados e layout da execução](docs/execution.md).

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
