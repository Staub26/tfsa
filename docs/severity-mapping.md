# Mapeamento de severidade

Escala canônica: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`.
Implementação: `src/tfsa/model/severity.py` (`SEVERITY_MAP`). A severidade **original** é sempre
preservada em `Finding.severity_original`.

| Ferramenta | Valores originais mapeados | Observações |
|---|---|---|
| tfsec | CRITICAL, HIGH, MEDIUM, LOW | Valores observados no relatório real: CRITICAL, HIGH, MEDIUM, LOW. |
| KICS | CRITICAL, HIGH, MEDIUM, LOW, INFO, **TRACE → INFO** | TRACE→INFO é **decisão metodológica do projeto** (registrada em `severity_note`). Não observado no relatório real (contador 0). |
| Checkov | CRITICAL, HIGH, MEDIUM, LOW, INFO | **No relatório real todas as severidades são `null`** (execução sem chave de API) → `UNKNOWN`. |
| Terrascan | HIGH, MEDIUM, LOW | Validado com execução real (14 achados: 5 HIGH, 8 MEDIUM, 1 LOW). |

## Regras

1. Ausente (`null`, vazio) → `UNKNOWN`, `severity_original = null`, `severity_note` explica.
2. Valor fora da tabela → `UNKNOWN`, `severity_original` preservado. **Nunca** vira LOW/INFO.
3. Comparação sem distinção de maiúsculas/minúsculas; espaços nas pontas são removidos.
4. Igualdade de nome entre ferramentas não implica impacto equivalente: a escala é uma
   convenção de comparação, não uma medida de risco.
5. Invariante validada no modelo: `severity_original = null` ⇒ `severity = UNKNOWN`.

## Consequência para as métricas

Com o Checkov sem severidade, divergências de severidade só são calculáveis entre
ferramentas que informam severidade (tfsec, KICS e, se executado, Terrascan).
