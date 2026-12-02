# Evidências de execuções reais

**Edição pública anonimizada.** Os caminhos de conta são ilustrativos. Os relatórios brutos, registros e manifesto distribuídos para a Etapa 4 usam hashes correspondentes às cópias públicas. Os hashes de relatórios brutos não distribuídos da Etapa 3 são os históricos. Os resultados de integridade nos relatórios históricos descrevem o ambiente da execução, não uma nova execução na máquina do leitor.

| Diretório | Conteúdo |
|---|---|
| `etapa3-real-run/` | Execução real da Etapa 3 (manifesto, registros, log do Terrascan). **Anterior** à correção do endereço de recurso do KICS: o `normalized.json` do KICS dessa execução difere da re-normalização atual, e a verificação `normalization_reproducible` o **detecta** (falha apenas no KICS; as outras 9 passam). Mantida como demonstração histórica. |
| `etapa4-real-report/` | Relatório consolidado da execução real definitiva (`etapa4-real-1`): `consolidated.json`, `report.html`, `findings.csv`, `manifest.json` e o resumo impresso pela CLI. Integridade `passed`. A execução bruta completa está em `tests/fixtures/real_run/etapa4-real-1/`. |

Ambiente das evidências versionadas acima: TerraGoat `729f8da`, diretório `terraform/azure`; Checkov 3.3.29, tfsec 1.28.14, KICS 2.1.20, Terrascan 1.19.9 (TIMEOUT sem DNS para o registry, ver `docs/execution.md`); Terraform ausente (UNAVAILABLE).
Uma execução real posterior com todas as 5 ferramentas operacionais (incluindo Terrascan 1.19.9 e Terraform v1.17.0) está registrada em `reports/20261028T205940Z-27ef2f/` (e suas saídas brutas de Terrascan e Terraform Validate foram incorporadas em `tests/fixtures/`).
Os relatórios contêm caminhos absolutos do ambiente de origem e evidências de código do TerraGoat (intencionalmente vulnerável, segredos fictícios).
