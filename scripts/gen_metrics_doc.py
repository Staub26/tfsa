"""Gera docs/metrics.md a partir de tfsa.metrics.definitions (fonte única; um teste garante que o arquivo está atualizado)."""
from pathlib import Path

from tfsa.metrics.definitions import DEFINITIONS

HEADER = """# Métricas

> Arquivo **gerado** por `scripts/gen_metrics_doc.py` a partir de `src/tfsa/metrics/definitions.py`; não edite à mão.
> Os mesmos textos aparecem em `consolidated.json` (campo `metrics[].definition`) e em `report.html`.

## Princípios

* **Nenhuma métrica usa 0 para representar dado ausente.** Cada valor tem um estado:
  `computed` (calculado; zero é permitido quando é uma contagem/razão real), `undefined` (os dados disponíveis não permitem
  calcular: denominador zero, severidade/categoria ausente, ferramentas insuficientes) ou `not_applicable` (a ferramenta ou etapa
  não foi executada com sucesso). Valores não calculados têm `value = null` e um `reason`; o esquema do modelo recusa o contrário.
* **Elegibilidade dinâmica.** Divergência de severidade e de categoria só são calculadas por **par de ferramentas** quando as duas
  fontes fornecem valores válidos e comparáveis nos grupos confirmados. Hoje isso ocorre entre tfsec e KICS; se o Checkov passar a
  informar severidade (p.ex. com chave de API) ou o Terrascan for executado, os respectivos pares passam a ser elegíveis sem mudar o código.
* **Só ferramentas de segurança com estado `OK_*` entram nos cálculos comparativos.** Terraform Validate (diagnósticos de
  configuração) nunca entra em métricas de segurança.
* **Notação.** N_t = achados brutos da ferramenta t; U_t = unidades de t (N_t menos duplicatas exatas colapsadas); m_{a,b} = grupos
  MATCHED de escopo `cross_tool` que contêm a e b; E_{a,b} = grupos elegíveis para comparação de severidade.
* **Não há pontuação de segurança agregada.** Contagens de achados não são contagens de vulnerabilidades reais.
* **Sem gabarito.** Não existe ground truth: as métricas comparativas dependem das regras de correlação (`docs/correlation.md`).

## Definições
"""


def render() -> str:
    out = [HEADER]
    for mid, (name, d) in DEFINITIONS.items():
        out.append(f"### `{mid}` — {name}\n")
        for label, val in (("Fórmula", d.formula), ("Numerador", d.numerator), ("Denominador", d.denominator), ("Unidade", d.unit), ("Inclusão", d.inclusion),
                           ("Exclusão", d.exclusion), ("Indefinida quando", d.undefined_when), ("Limitações", d.limitations)):
            out.append(f"* **{label}:** {val}")
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "docs" / "metrics.md"
    path.write_text(render(), encoding="utf-8")
    print("escrito", path)
