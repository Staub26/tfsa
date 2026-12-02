# Relatório consolidado (JSON, HTML, CSV)

Gerado **offline** a partir de uma execução (`tfsa report <run>` ou automaticamente ao fim de `tfsa scan`); não executa nenhuma ferramenta.
Saída em `<execução>/report/<alvo>/`: `consolidated.json`, `report.html`, `findings.csv`.

## Origem dos dados
O relatório é montado **re-normalizando os relatórios originais preservados** (`raw/`), e não confiando em `normalized.json`; este é comparado
(verificação `normalization_reproducible`). Cada achado mantém `source_ref` (arquivo original + JSON Pointer).

## `consolidated.json` (esquema: `docs/schema/consolidated_report.schema.json`, versão `1.0`)
| Campo | Conteúdo |
|---|---|
| `run` | `run_id`, versões, início/fim, `manifest_sha256`, ambiente, ferramentas selecionadas |
| `target` | rótulo, caminho, commit/estado git, **arquivos `.tf` analisados com SHA-256** |
| `tools[]` | registro por ferramenta: estado, motivo, versão, executável, passos (comando, código de saída, duração), **relatórios originais com SHA-256**, avisos |
| `findings[]` | todos os achados normalizados (modelo canônico), com evidência e rastreabilidade |
| `groups[]` | grupos consolidados (`MATCHED`/`POSSIBLE_MATCH`/`DISTINCT`), critério, confiança, sinais, justificativa, severidade por ferramenta |
| `links[]` | vínculos entre achados (usados em grupos ou **não resolvidos**) |
| `diagnostics[]` | diagnósticos do Terraform Validate (separados dos achados de segurança) |
| `metrics[]` | cada métrica com definição (fórmula, numerador, denominador, inclusão, exclusão, indefinição, limitações) e valores com estado `computed`/`undefined`/`not_applicable` |
| `integrity` | verificações de integridade e nota de autenticidade |
| `methodology` | critérios, parâmetros, mapeamento de severidade, política de categorias, estatísticas da correlação, limitações |

Ordenação estável e relógio injetável: com o mesmo `generated_at`, JSON, HTML e CSV são **idênticos byte a byte** entre gerações.

## `report.html`
Autocontido (CSS/JS inline, sem recursos externos; texto vindo das ferramentas é escapado). Seções: resumo; estado das ferramentas (inclui falhas/indisponíveis);
métricas com fórmula e limitações (valores não calculáveis aparecem como **indefinida**/**não aplicável** com o motivo, nunca como zero); distribuição de severidades;
divergências de severidade; achados consolidados (filtros por texto, estado, ferramenta e severidade; justificativa, sinais, evidências, recomendações e origem por achado);
achados sem evidência de contraparte; possíveis duplicatas e vínculos não resolvidos; diagnósticos do Terraform Validate; integridade; metodologia e limitações.
Cada valor traz atributos `data-*`; os testes comparam HTML e JSON (métricas, grupos, ferramentas, integridade, contagens e limitações).

## Integridade
| Verificação | O que confere |
|---|---|
| `raw_report_hashes` | existência, tamanho e **SHA-256** dos relatórios originais contra o manifesto |
| `terraform_files_unchanged` | os `.tf` analisados continuam idênticos aos hashes do manifesto (`not_checked` se o diretório não existe no ambiente) |
| `counts_manifest_vs_source` | contagens do manifesto == relatório bruto re-normalizado; achados + ignorados == registros de origem |
| `tool_declared_totals` | total lido == total que a própria ferramenta declara (Checkov `summary`, KICS `total_counter`, tfsec, Terrascan `scan_summary`) |
| `source_traceability` | cada registro normalizado confere, campo a campo, com o registro original apontado por JSON Pointer |
| `normalization_reproducible` | `normalized.json` do scan == re-normalização determinística do bruto |
| `partition` | todo achado em exatamente um grupo (nenhum descartado/duplicado) |
| `group_consistency` | ferramentas, severidades por ferramenta e referências de grupos e vínculos |
| `diagnostics_separated` | Terraform Validate não gera achados de segurança |
| `metric_partitions` | Σ classes == N_t e Σ severidades == N_t |

`overall`: `failed` se qualquer verificação falhar (banner no HTML); `passed_with_unchecked` se nenhuma falhar mas alguma não puder ser feita; `passed` caso contrário.

**Hash ≠ autenticidade.** SHA-256 verifica a *integridade do conteúdo* (o arquivo é idêntico ao hash registrado). Não prova origem: quem altera o arquivo **e** o manifesto
passa na verificação de hash (há teste demonstrando isso; nesse cenário `normalization_reproducible` ainda denuncia, mas não é garantia). Autenticidade exigiria assinatura digital
ou guarda externa do hash do manifesto, **não implementada**. O relatório registra o `manifest_sha256` para guarda externa.
