# Correlação e deduplicação

Implementação: `src/tfsa/correlation/` (`rules.py`, `engine.py`, `attributes.py`, `text.py`, `relations.py`).
A correlação é **determinística**, **explicável** (cada decisão guarda os sinais avaliados) e **não destrutiva**: nenhum achado
bruto é descartado; todo `finding_id` aparece em exatamente um grupo (verificado em `integrity/`).

## Princípios metodológicos
1. Só se comparam achados de **ferramentas diferentes** no **mesmo arquivo**. Achados de uma mesma ferramenta são tratados como
   distintos, salvo duplicatas exatas (mesma regra, local, recurso, título, descrição, severidade, categoria e fingerprint).
2. **Mesma severidade ou mesmo arquivo nunca agrupam.** Identificadores de regra **diferentes** são sinal *inconclusivo* (não prova de
   problemas distintos) e textos **semelhantes** nunca são prova isolada: texto sozinho gera no máximo `POSSIBLE_MATCH`.
3. Dado ausente é registrado como **indisponível** (`outcome = null`), nunca como "falso". Sem arquivo → não comparável; sem recurso →
   nunca `MATCHED`.
4. Para **confirmar** (`MATCHED`) a evidência deve ser **forte, única no topo e recíproca**. Ambiguidade rebaixa para vínculo não resolvido.
5. `POSSIBLE_MATCH` só nasce de **melhor vínculo mútuo e único** (nunca de fecho transitivo, que encadeava problemas independentes: um
   protótipo inicial gerou um cluster de 15 achados do AKS e foi descartado). Os demais indícios ficam em `links` sem agrupar.
6. A **confiança** é uma ordinal heurística por critério, **não uma probabilidade calibrada**.

## Estados
| Estado | Significado |
|---|---|
| `MATCHED` | ≥ 2 ferramentas, ≤ 1 unidade por ferramenta, vínculo confirmado e grupo internamente consistente; ou duplicatas exatas de uma só ferramenta (`scope = intra_tool_duplicate`). |
| `POSSIBLE_MATCH` | Par (ou trio consistente) com indícios, formado por melhor vínculo mútuo e único; **não** confirmado. |
| `DISTINCT` | Unidade isolada. Pode ter vínculos **não resolvidos** (ambíguos, não mútuos ou que tocam grupos confirmados), listados em `links` com `group_id = null` e nota do motivo. |

## Sinais avaliados por par
`same_file`, `same_resource`, `identifier_overlap` (regra/alias/outros ids/fingerprint), `shared_attribute`, `rule_title`, `location`,
`topic_overlap`, `cwe_overlap`.

* **Recurso** (`Finding.resource`): endereço Terraform `tipo.rótulo`. Checkov e tfsec informam o rótulo. No KICS o campo `resource_name`
  é o valor do atributo `name` (com interpolação) e **não** o rótulo; o endereço é derivado do `search_key` (`tipo[rótulo].attr`,
  idem entre aspas, ou `resource.tipo.rótulo`), apenas se o tipo for coerente com `resource_type`. O `resource_name` fica em `evidence`.
* **Atributo**: KICS (sufixo do `search_key`) e Checkov (`evaluated_keys`, sem índices e sem o pseudo-atributo `resource_type`).
  tfsec e Terrascan não informam atributo. Atributos **diferentes** nas duas fontes contam como conflito.
* **Localização**: `equal`/`contains`/`overlap`/`disjoint`. É "estreita" quando o maior intervalo tem ≤ `narrow_span_max_lines` linhas.
  Linhas disjuntas são conflito. O Checkov reporta o bloco inteiro do recurso, portanto sua localização raramente é específica.
* **Tema**: radicais (prefixo de `stem_prefix_len` caracteres) dos tokens informativos de título, descrição, aliases de regra e nome do
  atributo, **menos** palavras funcionais, `generic_tokens`, tokens do tipo/rótulo do recurso e tokens **ubíquos naquele recurso**
  (presentes em ≥ `context_df_ratio` dos achados do recurso, quando ele tem ≥ `context_df_min_units` achados). Há evidência temática com ≥ `topic_min_shared_tokens`
  radicais em comum.

## Critérios (fonte única: `CRITERIA` em `rules.py`)
| Critério | Força | Nível | Confiança | Condição |
|---|---|---|---|---|
| `identifier_match` | forte | 4 | 0.95 | Mesmo identificador de regra/alias/fingerprint, mesmo arquivo, recurso compatível, linhas não disjuntas |
| `attribute_match` | forte | 3 | 0.90 | Mesmo arquivo e recurso, mesmo caminho de atributo nas duas fontes, linhas não disjuntas |
| `rule_title_match` | forte | 3 | 0.85 | Mesmo arquivo e recurso e **mesmo título de regra normalizado** (≥ `min_title_words` palavras), sem conflitos |
| `location_and_topic` | forte | 2 | 0.80 | Mesmo arquivo e recurso, intervalos **estreitos** sobrepostos e evidência temática, sem conflitos |
| `topic_same_resource` | fraca | 1 | 0.50 | Mesmo recurso e evidência temática, sem confirmação por atributo/localização estreita |
| `narrow_location_only` | fraca | 1 | 0.40 | Mesmo recurso e intervalos estreitos sobrepostos, sem tema |
| `unresolved_resource_location_and_topic` | fraca | 1 | 0.40 | Recurso indisponível em um lado; localização estreita e tema |
| `topic_with_conflict` | fraca | 0 | 0.30 | Mesmo recurso e tema, mas linhas disjuntas ou atributos diferentes |

Vínculos fortes **não confirmados** (ambíguos/não melhores) viram `POSSIBLE_MATCH` com confiança ≤ 0.5 e critério sufixado
(`attribute_match:ambiguous_candidates`, `:not_best_candidate`, `:inconsistent_group`).

## Algoritmo
1. Colapsar duplicatas exatas de cada ferramenta em *unidades*; calcular perfil (atributos, tokens, ids) e tokens ubíquos por recurso.
2. Avaliar todos os pares de ferramentas diferentes no mesmo arquivo → `STRONG`, `WEAK` ou sem evidência (motivo contabilizado).
3. **Confirmar**: aresta forte é confirmada se for a **única** de maior nível de cada lado (reciprocidade). Empate no topo = ambíguo.
4. **Agrupar** arestas confirmadas por força decrescente, com ≤ 1 unidade por ferramenta e exigindo evidência entre **todos** os pares dos membros
   (senão a fusão é bloqueada: `blocked_inconsistent`).
5. **POSSIBLE**: entre unidades livres, melhor vínculo mútuo e único (mesma verificação de consistência).
6. Demais unidades → `DISTINCT`; vínculos restantes são listados (`links`) como não resolvidos.

## Parâmetros (`correlation:` em `config/default.yaml`)
`topic_min_shared_tokens=2`, `stem_prefix_len=5`, `min_token_length=3`, `narrow_span_max_lines=5`, `context_df_min_units=4`,
`context_df_ratio=0.5`, `min_title_words=3`, `generic_tokens`, `extra_stopwords`. São **escolhas metodológicas**, registradas em cada relatório.

## Resultado medido nos relatórios reais (TerraGoat `729f8da`, `terraform/azure`)
354 achados brutos (Checkov 175, tfsec 86, KICS 93) → 267 grupos: **29 `MATCHED`** (18 Checkov+KICS, 6 nas três, 5 Checkov+tfsec),
**43 `POSSIBLE_MATCH`** (34 pares e 9 trios), **195 `DISTINCT`** (62 deles com vínculos não resolvidos). 104 vínculos não resolvidos no total.
Nenhum grupo contém dois achados da mesma ferramenta; nenhuma duplicata exata existe nestes relatórios (os dois achados `AVD-AZU-0033` do tfsec
têm a mesma regra e local, mas descrições diferentes, e permanecem separados).

### O que foi (e não foi) validado
* **Não há gabarito**: precisão e revocação **não foram medidas**.
* Leitura informal feita durante o desenvolvimento (pelo assistente, **não** por especialista de domínio): os 29 grupos `MATCHED` e uma amostra de
  8 `POSSIBLE_MATCH` descrevem o mesmo problema de segurança; os `POSSIBLE` são, em sua maioria, pares plausíveis que a regra conservadora **deliberadamente
  não confirma** por haver só evidência textual (ex.: versão mínima de TLS no Checkov `CKV_AZURE_44` e no tfsec `AVD-AZU-0011`).
  Esperam-se, portanto, **falsos negativos** em `MATCHED` e poucos falsos positivos. Esta leitura não substitui uma auditoria do autor.
* Recomenda-se auditar manualmente uma amostra de `findings.csv` (colunas `group_state`, `group_criterion`) para calibrar os limiares.

## Limitações
Heurística de radical por prefixo (ex.: `log` ≠ `logging`); só inglês; regras de uma mesma ferramenta que descrevem o mesmo problema não são
fundidas; achados sem arquivo ou sem recurso têm correlação limitada. As correções de estabilidade para 4 ferramentas (filtro `context_df` exigindo
multiplicidade intra-ferramenta e tratamento de título/linha de bloco do Terrascan) estão documentadas em `docs/CORRECOES_CORRELACAO.md`.
