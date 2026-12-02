# Equivalência de Categorias e Divergência Taxonômica (`tfsa`)

Implementação: `src/tfsa/config.py` (`DEFAULT_CATEGORY_EQUIVALENCES`, `MetricsConfig.resolve_category`, `normalize_category_key`), `config/default.yaml` e `src/tfsa/metrics/compute.py` (`category_divergence_by_tool_pair`).

---

## 1. Extração das Categorias Originais por Ferramenta

Cada analisador estático adota um vocabulário taxonômico próprio (ou omite a categoria):

* **KICS (`queries[].category`):** Sempre informa categoria. Nos relatórios reais sobre o TerraGoat foram observadas 11 categorias: `Access Control`, `Availability`, `Backup`, `Best Practices`, `Encryption`, `Insecure Configurations`, `Insecure Defaults`, `Networking and Firewall`, `Observability`, `Resource Management`, `Secret Management` (além de `Passwords and Secrets` na documentação oficial).
* **Terrascan (`results.violations[].category`):** Sempre informa categoria. Nos relatórios reais sobre o TerraGoat foram observadas: `Identity and Access Management`, `Infrastructure Security`, `Logging and Monitoring`, `Resilience`, `Security Best Practices`, `Data Protection`, `Compliance Validation`, `Configuration and Vulnerability Management`.
* **Checkov (`failed_checks[].bc_category`):** Na execução local sem chave de API da Prisma Cloud, `bc_category` vem sempre `null` (`category_coverage = 0.0`). Quando executado com integração de plataforma ou SARIF customizado, utiliza rótulos como `IAM`, `ENCRYPTION`, `LOGGING`, `NETWORKING`, `BACKUP_AND_RECOVERY`, `GENERAL_SECURITY`, `CONVENTION`, `SECRETS`.
* **tfsec:** Não possui campo de categoria taxonômica no relatório JSON (`category = null`, `category_coverage = 0.0`); informa apenas o serviço de nuvem (`rule_service`, preservado em `evidence`).

---

## 2. Vocabulário Canônico e Tabela de Equivalências (`metrics.category_equivalences`)

Para evitar comparações nominais ingênuas (strings diferentes com mesmo significado, como `"Observability"` no KICS e `"Logging and Monitoring"` no Terrascan) e simultaneamente preservar **divergências semânticas reais**, o `tfsa` define **7 categorias canônicas** em `config/default.yaml`:

| Categoria Canônica | KICS (`category`) | Terrascan (`category`) | Checkov (`bc_category`) |
|---|---|---|---|
| `observability_and_logging` | `Observability` | `Logging and Monitoring` | `LOGGING` |
| `access_control_and_iam` | `Access Control` | `Identity and Access Management` | `IAM` |
| `encryption_and_data_protection` | `Encryption` | `Data Protection` | `ENCRYPTION` |
| `network_and_infrastructure_security` | `Networking and Firewall` | `Infrastructure Security` | `NETWORKING` |
| `backup_and_resilience` | `Backup`, `Availability` | `Resilience` | `BACKUP_AND_RECOVERY` |
| `configuration_and_best_practices` | `Best Practices`, `Insecure Configurations`, `Insecure Defaults`, `Resource Management` | `Security Best Practices`, `Compliance Validation`, `Configuration and Vulnerability Management` | `GENERAL_SECURITY`, `CONVENTION` |
| `secrets_management` | `Secret Management`, `Passwords and Secrets` | *(não possui categoria dedicada)* | `SECRETS` |

### Normalização de Chaves (`normalize_category_key`)
A resolução via `MetricsConfig.resolve_category(tool, raw_category)` aplica:
1. Remoção de espaços nas extremidades e conversão para minúsculas (`case-insensitive`).
2. Colapso de múltiplos espaços e separadores (`_`, `-`, `/`, `&`) em um único espaço.
3. Categorias ausentes (`null`/vazias) ou desconhecidas (sem correspondência na tabela da ferramenta) retornam `None` — **nunca são forçadas a uma categoria artificial nem contadas como divergência**.

---

## 3. Fórmula Matemática de `category_divergence_by_tool_pair`

Para cada par de ferramentas de segurança executadas com sucesso $(a, b)$:

1. **Conjunto de grupos confirmados do par:**
   $$G_{a,b} = \{g \in \text{MATCHED}_{\text{cross\_tool}} : a \in \text{tools}(g) \land b \in \text{tools}(g)\}$$
2. **Conjunto de grupos com categoria mapeável nas duas fontes (elegíveis):**
   $$C_{a,b} = \{g \in G_{a,b} : \phi_a(\text{cat}_a(g)) \neq \text{null} \land \phi_b(\text{cat}_b(g)) \neq \text{null}\}$$
   onde $\phi_t(c) = \text{resolve\_category}(t, c)$ é o rótulo canônico configurado para a ferramenta $t$.
3. **Cálculo da divergência:**
   $$\text{Divergência}_{a,b} = \frac{|\{g \in C_{a,b} : \phi_a(\text{cat}_a(g)) \neq \phi_b(\text{cat}_b(g))\}|}{|C_{a,b}|}$$

* **Numerador:** quantidade de grupos confirmados em $C_{a,b}$ nos quais as categorias canônicas de $a$ e $b$ divergem.
* **Denominador:** $|C_{a,b}|$ (grupos confirmados com categoria canônica válida em ambas as ferramentas).
* **Condições de indefinição (`status = "undefined"`, `value = null`):**
  * Menos de 2 ferramentas `OK_*`;
  * $|G_{a,b}| = 0$ (nenhum grupo `MATCHED` contém $a$ e $b$);
  * Alguma das ferramentas não informou categoria em nenhum grupo de $G_{a,b}$ (ex.: Checkov sem chave de API ou tfsec);
  * $|C_{a,b}| = 0$ (as categorias presentes não possuem equivalência configurada).

---

## 4. Resultado Medido nos Dados Reais (`terraform/azure`)

Nos 3 grupos `MATCHED` em `terraform/azure` que contêm simultaneamente **KICS** e **Terrascan** (`sql.tf`):

1. `AC_AZURE_0414` (`Logging and Monitoring` $\to$ `observability_and_logging`) $\times$ `kics:2b3c671f` (`Observability` $\to$ `observability_and_logging`) $\Rightarrow$ **Concordância**.
2. `AC_AZURE_0409` (`Logging and Monitoring` $\to$ `observability_and_logging`) $\times$ `kics:3790d386` (`Observability` $\to$ `observability_and_logging`) $\Rightarrow$ **Concordância**.
3. `AC_AZURE_0408` (`Infrastructure Security` $\to$ `network_and_infrastructure_security`) $\times$ `kics:0437633b` (`Encryption` $\to$ `encryption_and_data_protection`, para `Enforce SSL connection`) $\Rightarrow$ **Divergência semântica real** (o KICS classifica a exigência de SSL/TLS no banco sob *Encryption*, enquanto o Terrascan a classifica sob *Infrastructure Security*).

Resultado calculado:
$$\text{category\_divergence\_by\_tool\_pair}(\text{kics}, \text{terrascan}) = \frac{1}{3} \approx 0.333 \ (33.3\%)$$
