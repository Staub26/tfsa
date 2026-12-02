"""Testes unitários e de integração do módulo de avaliação empírica (tfsa.evaluation)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from tfsa.correlation import correlate
from tfsa.evaluation import (
    FindingSelector,
    GroundTruthCase,
    GroundTruthDecision,
    compute_confusion_metrics,
    evaluate_ground_truth,
    load_ground_truth_json,
    save_ground_truth_csv,
    save_ground_truth_json,
)
from tfsa.model.finding import Finding


def test_confusion_metrics_formulas_and_uncertain_exclusion() -> None:
    labels = ["TP", "TP", "TP", "FP", "FN", "FN", "TN", "TN", "UNCERTAIN", "UNCERTAIN"]
    m = compute_confusion_metrics(labels)
    assert m.n_total == 10
    assert m.n_uncertain == 2
    assert m.n_evaluated == 8
    assert m.tp == 3
    assert m.fp == 1
    assert m.fn == 2
    assert m.tn == 2
    assert m.precision == pytest.approx(3 / 4)
    assert m.recall == pytest.approx(3 / 5)
    assert m.f1 == pytest.approx(2 * (3 / 4) * (3 / 5) / ((3 / 4) + (3 / 5)))
    assert m.precision_display == "0.7500"
    assert m.recall_display == "0.6000"


def test_confusion_metrics_zero_denominators_are_none_not_zero() -> None:
    # Sem predições positivas (TP=0, FP=0) -> precision é None ("N/A"), f1 é None ("N/A")
    m_no_pred_pos = compute_confusion_metrics(["FN", "TN", "UNCERTAIN"])
    assert m_no_pred_pos.tp == 0
    assert m_no_pred_pos.fp == 0
    assert m_no_pred_pos.fn == 1
    assert m_no_pred_pos.tn == 1
    assert m_no_pred_pos.precision is None
    assert m_no_pred_pos.precision_display == "N/A"
    assert m_no_pred_pos.recall == 0.0
    assert m_no_pred_pos.f1 is None
    assert m_no_pred_pos.f1_display == "N/A"

    # Sem positivos reais (TP=0, FN=0) -> recall é None ("N/A"), f1 é None ("N/A")
    m_no_actual_pos = compute_confusion_metrics(["FP", "TN"])
    assert m_no_actual_pos.precision == 0.0
    assert m_no_actual_pos.recall is None
    assert m_no_actual_pos.recall_display == "N/A"
    assert m_no_actual_pos.f1 is None
    assert m_no_actual_pos.f1_display == "N/A"

    # Apenas UNCERTAIN -> precision, recall e f1 são todos None ("N/A")
    m_only_uncertain = compute_confusion_metrics(["UNCERTAIN", "UNCERTAIN"])
    assert m_only_uncertain.n_total == 2
    assert m_only_uncertain.n_evaluated == 0
    assert m_only_uncertain.n_uncertain == 2
    assert m_only_uncertain.precision is None
    assert m_only_uncertain.recall is None
    assert m_only_uncertain.f1 is None
    assert m_only_uncertain.to_dict()["precision_display"] == "N/A"
    assert m_only_uncertain.to_dict()["recall_display"] == "N/A"
    assert m_only_uncertain.to_dict()["f1_display"] == "N/A"


def test_ground_truth_json_and_csv_roundtrip(tmp_path: Path) -> None:
    case = GroundTruthCase(
        case_id="GT-TEST-01",
        target="terraform/azure",
        finding_a=FindingSelector(
            tool="checkov",
            rule_id="CKV_AZURE_30",
            file_path="sql.tf",
            start_line=105,
            resource="azurerm_postgresql_configuration.example",
            finding_id="checkov-c8607aac78a1",
            title="Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server",
        ),
        finding_b=FindingSelector(
            tool="terrascan",
            rule_id="AC_AZURE_0409",
            file_path="sql.tf",
            start_line=105,
            resource="azurerm_postgresql_configuration.example",
            finding_id="terrascan-dfbb7df615ac",
            title="postgreSqlLogsEnabled",
            description="Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server",
        ),
        decision=GroundTruthDecision.SAME_ISSUE,
        expected_group="MERGED",
        canonical_category="observability_and_logging",
        justification="Mesmo recurso e mesmo parâmetro log_checkpoints.",
    )
    json_path = save_ground_truth_json([case], tmp_path / "gt.json")
    csv_path = save_ground_truth_csv([case], tmp_path / "gt.csv")

    loaded = load_ground_truth_json(json_path)
    assert len(loaded) == 1
    c = loaded[0]
    assert c.case_id == "GT-TEST-01"
    assert c.tools == ["checkov", "terrascan"]
    assert c.rule_ids == {"checkov": "CKV_AZURE_30", "terrascan": "AC_AZURE_0409"}
    assert c.finding_ids == ["checkov-c8607aac78a1", "terrascan-dfbb7df615ac"]
    assert c.file_path == "sql.tf"
    assert c.resources == ["azurerm_postgresql_configuration.example"]
    assert "checkov" in c.descriptions_and_evidence
    assert "terrascan" in c.descriptions_and_evidence

    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["case_id"] == "GT-TEST-01"
    assert rows[0]["decision"] == "SAME_ISSUE"
    assert rows[0]["expected_group"] == "MERGED"


def test_real_ground_truth_sample_integrity_and_evaluation() -> None:
    gt_json = Path("docs/evidence/ground_truth_sample.json")
    gt_csv = Path("docs/evidence/ground_truth_sample.csv")
    assert gt_json.is_file()
    assert gt_csv.is_file()

    cases = load_ground_truth_json(gt_json)
    assert len(cases) == 60

    # Verificar presença de todos os campos obrigatórios na serialização JSON
    raw_payload = json.loads(gt_json.read_text(encoding="utf-8"))
    required_keys = {
        "case_id",
        "target",
        "tools",
        "rule_ids",
        "finding_ids",
        "file_path",
        "resources",
        "descriptions_and_evidence",
        "decision",
        "justification",
        "expected_group",
    }
    for item in raw_payload["cases"]:
        assert required_keys.issubset(item.keys())

    # Verificar cobertura dos 3 alvos, 4 ferramentas e 6 pares de ferramentas
    assert {c.target for c in cases} == {"terraform/azure", "terraform/aws", "terraform/gcp"}
    assert {t for c in cases for t in c.tools} == {"checkov", "kics", "terrascan", "tfsec"}
    assert {c.tool_pair_key for c in cases} == {
        "checkov__kics",
        "checkov__terrascan",
        "checkov__tfsec",
        "kics__terrascan",
        "kics__tfsec",
        "terrascan__tfsec",
    }

    # Carregar achados reais dos 3 alvos e executar avaliação
    target_data = {}
    for provider in ("azure", "aws", "gcp"):
        path = Path("tests/fixtures/evaluation") / f"{provider}.json"
        records = json.loads(path.read_text(encoding="utf-8"))
        findings = [Finding.model_validate(record) for record in records]
        target_data[f"terraform/{provider}"] = (findings, correlate(findings))

    strict_rep = evaluate_ground_truth(cases, target_data, mode="strict")
    assert strict_rep.overall.n_total == 60
    assert strict_rep.overall.n_uncertain == 4
    assert strict_rep.overall.n_evaluated == 56
    assert strict_rep.overall.tp == 30
    assert strict_rep.overall.fp == 0
    assert strict_rep.overall.fn == 15
    assert strict_rep.overall.tn == 11
    assert strict_rep.overall.precision == pytest.approx(1.0)
    assert strict_rep.overall.recall == pytest.approx(30 / 45)
    assert strict_rep.overall.f1 == pytest.approx(0.8)
    # Categoria sem predições positivas em modo estrito retorna None ("N/A"), nunca 0.0
    assert strict_rep.by_category["configuration_and_best_practices"].precision is None
    assert strict_rep.by_category["configuration_and_best_practices"].precision_display == "N/A"

    relaxed_rep = evaluate_ground_truth(cases, target_data, mode="relaxed")
    assert relaxed_rep.overall.n_total == 60
    assert relaxed_rep.overall.n_uncertain == 4
    assert relaxed_rep.overall.n_evaluated == 56
    assert relaxed_rep.overall.tp == 41
    assert relaxed_rep.overall.fp == 2
    assert relaxed_rep.overall.fn == 4
    assert relaxed_rep.overall.tn == 9
    assert relaxed_rep.overall.precision == pytest.approx(41 / 43)
    assert relaxed_rep.overall.recall == pytest.approx(41 / 45)
    assert relaxed_rep.overall.f1 == pytest.approx(2 * (41 / 43) * (41 / 45) / ((41 / 43) + (41 / 45)))
