"""Correlação: correspondência exata/aproximada, informação ausente, falsos agrupamentos, duplicatas e ambiguidade.
Casos SINTÉTICOS (factories) + caracterização medida sobre os relatórios REAIS do TerraGoat/azure."""
import random
from collections import Counter

import pytest

from conftest import KICS_BASE_DIR, TARGET_ROOT, load_fixture
from factories import ckv, kics, mkf, tfsec
from tfsa.config import CorrelationConfig
from tfsa.correlation import CRITERIA, correlate
from tfsa.correlation.rules import NO_EVIDENCE
from tfsa.model.consolidated import CorrelationState as S
from tfsa.model.severity import Tool
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.common import NormalizationContext


def states(res):
    return Counter(g.state for g in res.groups)


def only(res, state):
    gs = [g for g in res.groups if g.state is state]
    assert len(gs) == 1, [g.criterion for g in res.groups]
    return gs[0]


def sig(g, name):
    return next(s for s in g.signals if s.name.endswith(name))


# ---------- correspondência exata (MATCHED) ----------
def test_attribute_match_with_different_rule_ids_is_matched_and_traceable():
    c = ckv("CKV_AZURE_59", ["public_network_access_enabled"], title="Ensure storage disallows public access")
    k = kics("a5613650-uuid", "public_network_access_enabled", start=12, title="Network Access Is Too Permissive")
    res = correlate([c, k])
    g = only(res, S.MATCHED)
    assert g.criterion == "attribute_match" and g.confidence == 0.9 and set(g.member_ids) == {c.finding_id, k.finding_id}
    assert sig(g, "identifier_overlap").outcome is None  # IDs diferentes: inconclusivo, não 'diferente'
    assert sig(g, "shared_attribute").outcome is True and "public_network_access_enabled" in sig(g, "shared_attribute").detail
    assert {l.state for l in res.links} == {S.MATCHED} and res.links[0].group_id == g.consolidated_id
    assert states(res)[S.DISTINCT] == 0


def test_identifier_match():
    a = ckv("RULE-1", title="x")
    b = tfsec("rule-1", title="y")  # comparação sem distinção de caixa
    g = only(correlate([a, b]), S.MATCHED)
    assert g.criterion == "identifier_match" and g.confidence == 0.95


def test_identifier_match_via_alias_and_fingerprint():
    a = tfsec("AVD-1", aliases=["azure-storage-tls"])
    b = ckv("azure-storage-tls")
    assert only(correlate([a, b]), S.MATCHED).criterion == "identifier_match"
    a2, b2 = kics("q1", fp="fp-1"), tfsec("t1", other_ids=["fp-1"])
    assert only(correlate([a2, b2]), S.MATCHED).criterion == "identifier_match"


def test_rule_title_match_needs_identical_normalized_title():
    c = ckv("C1", title="Ensure that AKS enables private clusters")
    t = tfsec("T1", title="ensure that aks enables  PRIVATE clusters!")
    g = only(correlate([c, t]), S.MATCHED)
    assert g.criterion == "rule_title_match" and g.confidence == 0.85


def test_short_titles_are_not_evidence():
    assert states(correlate([ckv("C1", title="Logging"), tfsec("T1", title="Logging")]))[S.MATCHED] == 0


def test_location_and_topic_requires_narrow_overlap():
    t = tfsec("T1", start=12, end=13, title="Storage account uses an insecure TLS version")
    k = kics("K1", start=12, title="TLS version is too old")
    g = only(correlate([t, k]), S.MATCHED)
    assert g.criterion == "location_and_topic" and g.confidence == 0.8
    assert "estreito" in sig(g, "location").detail and "tls" in sig(g, "topic_overlap").detail


# ---------- correspondência aproximada (POSSIBLE_MATCH) ----------
def test_topic_only_is_possible_never_matched():
    c = ckv("C1", title="Ensure the latest version of TLS encryption is used")
    t = tfsec("T1", title="Storage account uses an insecure TLS version")
    res = correlate([c, t])
    g = only(res, S.POSSIBLE_MATCH)
    assert g.criterion == "topic_same_resource" and g.confidence == 0.5 and states(res)[S.MATCHED] == 0
    assert "locais amplos" not in g.justification and "não confirmado" in g.justification


def test_narrow_location_without_topic_is_possible():
    a = tfsec("T1", start=5, end=6, title="Alpha bravo charlie")
    b = kics("K1", start=5, title="Delta echo foxtrot")
    assert only(correlate([a, b]), S.POSSIBLE_MATCH).criterion == "narrow_location_only"


def test_topic_threshold_is_configurable():
    c = ckv("C1", title="Ensure the latest version of TLS encryption is used")
    t = tfsec("T1", title="Storage account uses an insecure TLS version")
    assert states(correlate([c, t], CorrelationConfig(topic_min_shared_tokens=3)))[S.POSSIBLE_MATCH] == 0


def test_conflicting_location_downgrades_to_possible():
    c = ckv("C1", ["min_tls_version"], start=1, end=3, title="Ensure TLS version is latest")
    k = kics("K1", "min_tls_version", start=50, title="TLS version outdated")  # atributo igual, mas linhas disjuntas
    res = correlate([c, k])
    g = only(res, S.POSSIBLE_MATCH)
    assert g.criterion == "topic_with_conflict" and g.confidence == 0.3 and sig(g, "location").outcome is False


def test_attribute_conflict_blocks_location_and_topic():
    c = ckv("C1", ["alpha_attr"], start=5, end=6, title="TLS version policy")
    k = kics("K1", "beta_attr", start=5, title="TLS version policy broken")
    res = correlate([c, k])
    assert states(res)[S.MATCHED] == 0
    g = only(res, S.POSSIBLE_MATCH)
    assert g.criterion == "topic_with_conflict" and sig(g, "shared_attribute").outcome is False


# ---------- falsos agrupamentos ----------
def test_same_file_and_same_severity_alone_never_group():
    res = correlate([ckv("C1", title="Alpha bravo", sev="HIGH"), tfsec("T1", title="Charlie delta", sev="HIGH"), kics("K1", title="Echo foxtrot", sev="HIGH")])
    assert states(res) == Counter({S.DISTINCT: 3}) and res.links == []


def test_different_resource_is_never_grouped_even_with_identical_title():
    a = ckv("C1", res="azurerm_x.one", title="Ensure that logging is enabled")
    b = tfsec("T1", res="azurerm_x.two", title="Ensure that logging is enabled")
    res = correlate([a, b])
    assert states(res) == Counter({S.DISTINCT: 2}) and res.stats["pairs_without_evidence_by_reason"] == {"resource_mismatch": 1}


def test_different_files_are_never_compared():
    res = correlate([ckv("C1", file="a.tf", title="Ensure that logging is enabled"), tfsec("T1", file="b.tf", title="Ensure that logging is enabled")])
    assert states(res) == Counter({S.DISTINCT: 2}) and res.stats["pairs_evaluated"] == 0


def test_same_tool_findings_are_never_merged_by_similarity():
    a = tfsec("T1", title="Ensure that logging is enabled", desc="one")
    b = tfsec("T2", title="Ensure that logging is enabled", desc="two")
    assert states(correlate([a, b])) == Counter({S.DISTINCT: 2})


def test_different_rule_ids_do_not_prove_distinct_nor_same():
    a, b = ckv("CKV_1", title="Alpha bravo"), kics("uuid", title="Charlie delta")
    res = correlate([a, b])
    assert states(res)[S.DISTINCT] == 2  # sem evidência: separados (e não "provados diferentes")
    assert all("sem evidência" in g.justification for g in res.groups)


# ---------- informação ausente ----------
def test_missing_file_is_not_comparable():
    a = mkf("checkov", "C1", file=None, title="Ensure logging is enabled everywhere")
    b = tfsec("T1", file=None, title="Ensure logging is enabled everywhere")
    res = correlate([a, b])
    assert states(res) == Counter({S.DISTINCT: 2}) and res.stats["findings_without_file"] == 2
    assert all("arquivo indisponível" in g.justification for g in res.groups)


def test_missing_resource_can_only_be_possible():
    a = tfsec("T1", res=None, start=5, end=6, title="TLS version policy broken")
    b = kics("K1", start=5, title="TLS version policy outdated")
    b = mkf("kics", "K1", res=None, start=5, title="TLS version policy outdated")
    res = correlate([a, b])
    g = only(res, S.POSSIBLE_MATCH)
    assert g.criterion == "unresolved_resource_location_and_topic" and states(res)[S.MATCHED] == 0 and sig(g, "same_resource").outcome is None


def test_missing_lines_do_not_block_attribute_match():
    c = ckv("C1", ["a_attr"], title="x y z")
    k = mkf("kics", "K1", start=None, evidence={"search_key": "azurerm_storage_account[a].a_attr"})
    g = only(correlate([c, k]), S.MATCHED)
    assert sig(g, "location").outcome is None and "indisponíveis" in sig(g, "location").detail


def test_missing_attribute_and_cwe_are_recorded_as_unavailable_not_false():
    c = ckv("C1", title="Alpha bravo charlie")
    t = tfsec("T1", title="Alpha bravo charlie delta")
    res = correlate([c, t])
    pair = res.links[0]
    assert next(s for s in pair.signals if s.name == "shared_attribute").outcome is None
    assert next(s for s in pair.signals if s.name == "cwe_overlap").outcome is None


# ---------- ambiguidade ----------
def test_ambiguous_top_tier_candidates_are_not_confirmed():
    c1 = ckv("CKV_A", ["allow_nested_items_to_be_public"], title="alpha one")
    c2 = ckv("CKV2_B", ["allow_nested_items_to_be_public"], title="beta two")
    k = kics("K1", "allow_nested_items_to_be_public", start=12, title="gamma three")
    res = correlate([c1, c2, k])
    assert states(res)[S.MATCHED] == 0 and states(res)[S.DISTINCT] == 3
    amb = [l for l in res.links]
    assert len(amb) == 2 and all(l.group_id is None and l.note.startswith("ambiguous_candidates") for l in amb)
    assert all(l.criterion == "attribute_match:ambiguous_candidates" and l.confidence <= 0.5 for l in amb)
    assert all(g.criterion == "unresolved_links" and "ambíguo" in g.justification for g in res.groups)
    assert res.stats["strong_links_demoted_ambiguous_or_not_best"] == 2


def test_unique_top_tier_wins_and_weaker_link_stays_unresolved():
    c1 = ckv("CKV_A", ["attr_x"], title="alpha one")
    c2 = ckv("CKV_B", ["attr_y"], title="alpha one beta two gamma")  # tema compartilhado com o KICS, atributo diferente
    k = kics("K1", "attr_x", start=12, title="alpha one beta two gamma")
    res = correlate([c1, c2, k])
    g = only(res, S.MATCHED)
    assert set(g.member_ids) == {c1.finding_id, k.finding_id}
    cross = [l for l in res.links if l.group_id is None]
    assert len(cross) == 1 and cross[0].note.startswith("cross_group")


def test_inconsistent_transitive_group_is_blocked():
    a = ckv("X1", title="aa bb")
    b = tfsec("X1", aliases=["Y1"], title="cc dd")
    c = kics("Y1", title="ee ff")
    res = correlate([a, b, c])
    assert max(len(g.member_ids) for g in res.groups) == 2 and states(res)[S.MATCHED] == 1
    assert res.stats["blocked_inconsistent"] == 1
    assert any(l.note and l.note.startswith("inconsistent_group") for l in res.links)


def test_possible_groups_use_mutual_best_not_transitive_closure():
    # 1 tfsec com tema compartilhado com 3 checks do Checkov: sem melhor vínculo mútuo único, nada é agrupado
    t = tfsec("T1", title="TLS version insecure policy")
    cs = [ckv(f"C{i}", title=f"TLS version policy variant{i}") for i in range(3)]
    res = correlate([t, *cs], CorrelationConfig(context_df_min_units=99))  # filtro de tokens ubíquos desligado neste teste
    assert states(res) == Counter({S.DISTINCT: 4}) and sum(1 for l in res.links if l.group_id is None) == 3
    assert max(len(g.member_ids) for g in res.groups) == 1  # nenhum cluster encadeado


# ---------- duplicatas ----------
def test_exact_intra_tool_duplicates_collapse_preserving_all_records():
    d1, d2 = tfsec("T1", title="Same", desc="same"), tfsec("T1", title="Same", desc="same")
    assert d1.finding_id != d2.finding_id
    res = correlate([d1, d2])
    g = only(res, S.MATCHED)
    assert g.scope == "intra_tool_duplicate" and g.criterion == "intra_tool_exact_duplicate" and g.tools == [Tool.TFSEC]
    assert set(g.member_ids) == {d1.finding_id, d2.finding_id} and len(g.intra_tool_duplicates) == 1 and g.confidence == 1.0


def test_duplicates_are_carried_into_cross_tool_group_with_one_unit_per_tool():
    d1, d2 = tfsec("T1", title="Ensure that logging is enabled", desc="s"), tfsec("T1", title="Ensure that logging is enabled", desc="s")
    c = ckv("C1", title="Ensure that logging is enabled")
    res = correlate([d1, d2, c])
    g = only(res, S.MATCHED)
    assert len(g.member_ids) == 3 and set(g.tools) == {Tool.TFSEC, Tool.CHECKOV} and len(g.intra_tool_duplicates) == 1 and g.scope == "cross_tool"
    assert res.stats["units"] == 2 and res.stats["findings"] == 3


def test_same_rule_same_location_different_description_is_not_a_duplicate():
    a = tfsec("AVD-33", start=1, end=10, desc="retention days too low")
    b = tfsec("AVD-33", start=1, end=10, desc="categories missing")
    res = correlate([a, b])
    assert states(res) == Counter({S.DISTINCT: 2}) and not any(g.scope == "intra_tool_duplicate" for g in res.groups)


# ---------- propriedades gerais ----------
def test_ubiquitous_tokens_in_a_resource_do_not_count_as_topic_evidence():
    common = [ckv(f"C{i}", title=f"zzcluster special{i}") for i in range(4)]
    a = tfsec("T1", title="zzcluster alpha")
    b = ckv("C9", title="zzcluster alpha")  # compartilham 'zzclu' (ubíquo, ignorado) e 'alpha' => só 1 token informativo
    res = correlate([*common, a, b])
    assert not any(l for l in res.links if {l.a_id, l.b_id} == {a.finding_id, b.finding_id})


def test_ubiquitous_token_filter_explains_the_same_case_by_default():
    t = tfsec("T1", title="TLS version insecure policy")
    cs = [ckv(f"C{i}", title=f"TLS version policy variant{i}") for i in range(3)]
    res = correlate([t, *cs])  # 4 achados no recurso: 'tls/version/policy' são contexto => sem evidência
    assert states(res) == Counter({S.DISTINCT: 4}) and res.links == []


def test_determinism_and_input_order_independence():
    fs = [ckv("C1", ["a"], title="x y z"), kics("K1", "a", start=12), tfsec("T1", title="x y z w"), ckv("C2", title="p q r"), kics("K2", title="p q r s", start=15)]
    base = correlate(fs)
    sig_of = lambda r: sorted((g.state.value, g.criterion, tuple(g.member_ids)) for g in r.groups)  # noqa: E731
    for seed in range(5):
        sh = fs[:]
        random.Random(seed).shuffle(sh)
        assert sig_of(correlate(sh)) == sig_of(base)


@pytest.mark.parametrize("seed", range(8))
def test_partition_invariant_on_random_synthetic_findings(seed):
    rnd = random.Random(seed)
    words = "alpha bravo charlie delta echo foxtrot tls version public access logging retention".split()
    fs = []
    for i in range(70):
        tool = rnd.choice(["checkov", "tfsec", "kics"])
        res_ = rnd.choice([None, "azurerm_x.a", "azurerm_x.b"])
        kw = dict(file=rnd.choice(["a.tf", "b.tf", None]), res=res_, start=rnd.choice([None, 1, 5, 9, 20]), title=" ".join(rnd.sample(words, 3)), sev=rnd.choice(["HIGH", "LOW", None]))
        if kw["start"] is None:
            kw["end"] = None
        fs.append(mkf(tool, f"R{rnd.randint(1, 12)}", **kw) if not (tool == "checkov") else mkf(tool, f"R{rnd.randint(1, 12)}", **kw))
    res = correlate(fs)
    members = [m for g in res.groups for m in g.member_ids]
    assert sorted(members) == sorted(f.finding_id for f in fs)
    for g in res.groups:  # invariantes do modelo já validadas na construção; reforço
        assert g.state is not S.MATCHED or g.scope == "intra_tool_duplicate" or len(g.tools) >= 2


def test_criteria_documented_for_every_rule():
    assert set(CRITERIA) == {"identifier_match", "attribute_match", "rule_title_match", "location_and_topic", "topic_same_resource", "narrow_location_only", "unresolved_resource_location_and_topic", "topic_with_conflict"}
    assert all(c.description and 0 < c.confidence < 1 for c in CRITERIA.values()) and NO_EVIDENCE == "no_supporting_evidence"


# ---------- caracterização: relatórios REAIS (TerraGoat/azure, commit 729f8da) ----------
@pytest.fixture(scope="module")
def real():
    c, k = NormalizationContext(TARGET_ROOT), NormalizationContext(TARGET_ROOT, base_dir=KICS_BASE_DIR)
    fs = []
    for t, rel, ctx in ((Tool.CHECKOV, "checkov/azure_real.json", c), (Tool.TFSEC, "tfsec/azure_real.json", c), (Tool.KICS, "kics/azure_real.json", k)):
        fs += NORMALIZERS[t](load_fixture(rel), ctx).findings
    return fs, correlate(fs)


def find(fs, res, rule, file=None):
    ids = {f.finding_id for f in fs if f.rule_id == rule and (file is None or f.file_path == file)}
    return [g for g in res.groups if ids & set(g.member_ids)]


def test_real_partition_and_measured_counts(real):
    fs, res = real
    assert len(fs) == 354 and sorted(m for g in res.groups for m in g.member_ids) == sorted(f.finding_id for f in fs)
    assert states(res) == Counter({S.DISTINCT: 195, S.POSSIBLE_MATCH: 43, S.MATCHED: 29})  # medido com as regras/limiares padrão
    matched_tools = Counter("+".join(sorted(t.value for t in g.tools)) for g in res.groups if g.state is S.MATCHED)
    assert matched_tools == Counter({"checkov+kics": 18, "checkov+kics+tfsec": 6, "checkov+tfsec": 5})
    assert not any(max(Counter(f.tool for f in fs if f.finding_id in set(g.member_ids)).values()) > 1 for g in res.groups)
    assert sum(1 for l in res.links if l.group_id is None) == 104


def test_real_known_pairs(real):
    fs, res = real
    g = find(fs, res, "CKV_AZURE_59", "storage.tf")[0]  # public_network_access_enabled nas duas fontes
    assert g.state is S.MATCHED and g.criterion == "attribute_match" and set(t.value for t in g.tools) == {"checkov", "kics"}
    g = find(fs, res, "CKV_AZURE_44", "storage.tf")[0]  # versão mínima de TLS: tfsec não informa atributo => só texto
    assert g.state is S.POSSIBLE_MATCH and g.criterion == "topic_same_resource" and {t.value for t in g.tools} == {"checkov", "tfsec"}
    assert all(g.state is S.DISTINCT for g in find(fs, res, "AVD-AZU-0033", "logging.tf"))  # mesma regra/local, descrições diferentes


def test_real_correlation_does_not_alter_findings(real):
    fs, res = real
    fby = {f.finding_id: f for f in fs}
    before = {k: v.model_dump_json() for k, v in fby.items()}
    correlate(fs)
    assert {k: v.model_dump_json() for k, v in fby.items()} == before


def test_criteria_table_is_the_single_source_of_truth_for_strength_and_confidence():
    from tfsa.correlation.rules import evaluate_pair, make_unit
    cfg = CorrelationConfig()
    cases = [
        (ckv("R1", title="x y z"), tfsec("r1", title="p q r")),
        (ckv("C1", ["a"], title="x y z"), kics("K1", "a", start=12)),
        (ckv("C1", title="Ensure that AKS enables private clusters"), tfsec("T1", title="Ensure that AKS enables private clusters")),
        (tfsec("T1", start=12, end=13, title="TLS version insecure"), kics("K1", start=12, title="TLS version old")),
        (ckv("C1", title="Ensure the latest version of TLS encryption is used"), tfsec("T1", title="Storage account uses an insecure TLS version")),
        (tfsec("T1", start=5, end=6, title="Alpha bravo"), kics("K1", start=5, title="Delta echo")),
    ]
    seen = set()
    for a, b in cases:
        ev = evaluate_pair(make_unit(0, [a], cfg), make_unit(1, [b], cfg), cfg)
        c = CRITERIA[ev.criterion]
        assert (ev.strength, ev.tier, ev.confidence) == (c.strength, c.tier, c.confidence)
        seen.add(ev.criterion)
    assert seen == {"identifier_match", "attribute_match", "rule_title_match", "location_and_topic", "topic_same_resource", "narrow_location_only"}


# ---------- regressão das 2 anomalias e estabilidade com 4 ferramentas (Frente 1) ----------
@pytest.fixture(scope="module")
def real_by_tool():
    c, k = NormalizationContext(TARGET_ROOT), NormalizationContext(TARGET_ROOT, base_dir=KICS_BASE_DIR)
    return {
        Tool.CHECKOV: NORMALIZERS[Tool.CHECKOV](load_fixture("checkov/azure_real.json"), c).findings,
        Tool.TFSEC: NORMALIZERS[Tool.TFSEC](load_fixture("tfsec/azure_real.json"), c).findings,
        Tool.KICS: NORMALIZERS[Tool.KICS](load_fixture("kics/azure_real.json"), k).findings,
        Tool.TERRASCAN: NORMALIZERS[Tool.TERRASCAN](load_fixture("terrascan/azure_real.json"), c).findings,
    }


def test_regression_anomaly1_fourth_tool_does_not_destroy_three_tool_matched_group():
    """Anomalia 1: quando 4 ferramentas reportam 1 achado cada no mesmo recurso, context_df não pode apagar o tema."""
    c = ckv("CKV_AZURE_19", ["tier"], file="security_center.tf", res="azurerm_security_center_subscription_pricing.pricing", start=1, end=3, title="Ensure that standard pricing tier is selected")
    k = kics("819d50fd", "tier", label="pricing", rtype="azurerm_security_center_subscription_pricing", file="security_center.tf", res="azurerm_security_center_subscription_pricing.pricing", start=2, title="Security Center Pricing Tier Is Not Standard")
    t = tfsec("AVD-AZU-0045", file="security_center.tf", res="azurerm_security_center_subscription_pricing.pricing", start=2, end=2, title="Enable the standard security center subscription tier")
    ts = mkf("terrascan", "AC_AZURE_0385", file="security_center.tf", res="azurerm_security_center_subscription_pricing.pricing", start=1, title="reme_securityCenterPricingTier", desc="Ensure that standard pricing tiers are selected", sev="MEDIUM").model_copy(update={"end_line": None})
    res3 = correlate([c, k, t])
    res4 = correlate([c, k, t, ts])
    m3 = only(res3, S.MATCHED)
    m4 = only(res4, S.MATCHED)
    assert set(m3.tools) == {Tool.CHECKOV, Tool.KICS, Tool.TFSEC}
    assert set(m4.tools) == {Tool.CHECKOV, Tool.KICS, Tool.TFSEC} and set(m4.member_ids) == set(m3.member_ids)


def test_regression_anomaly2_terrascan_title_and_block_header_line_prevent_split_and_false_conflict():
    """Anomalia 2: Terrascan com rule_name camelCase, enunciado em description e linha de abertura do bloco."""
    # Caso A (aks.tf Network Policy): não pode dividir em dois grupos MATCHED separados (checkov+tfsec e kics+terrascan)
    c = ckv("CKV_AZURE_7", file="aks.tf", res="azurerm_kubernetes_cluster.k8s_cluster", start=1, end=35, title="Ensure AKS cluster has Network Policy configured")
    t = tfsec("AVD-AZU-0043", file="aks.tf", res="azurerm_kubernetes_cluster.k8s_cluster", start=1, end=35, title="Ensure AKS cluster has Network Policy configured")
    k = kics("f5342045", label="k8s_cluster", rtype="azurerm_kubernetes_cluster", file="aks.tf", res="azurerm_kubernetes_cluster.k8s_cluster", start=1, title="AKS Network Policy Misconfigured")
    ts = mkf("terrascan", "AC_AZURE_0158", file="aks.tf", res="azurerm_kubernetes_cluster.k8s_cluster", start=1, title="networkPolicyEnabled", desc="Ensure AKS cluster has Network Policy configured.", sev="MEDIUM").model_copy(update={"end_line": None})
    res_aks = correlate([c, t, k, ts])
    matched_aks = [g for g in res_aks.groups if g.state is S.MATCHED]
    assert len(matched_aks) == 1 and set(matched_aks[0].tools) == {Tool.CHECKOV, Tool.TFSEC, Tool.TERRASCAN}

    # Caso B (sql.tf log_checkpoints): linha 105 do bloco no Terrascan não conflita com linha 109 do atributo em KICS/tfsec
    c2 = ckv("CKV_AZURE_30", ["value"], file="sql.tf", res="azurerm_postgresql_configuration.example", start=105, end=110, title="Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server")
    k2 = kics("3790d386", "value", label="example", rtype="azurerm_postgresql_configuration", file="sql.tf", res="azurerm_postgresql_configuration.example", start=109, title="PostgreSQL Log Checkpoints Disabled")
    t2 = tfsec("AVD-AZU-0024", file="sql.tf", res="azurerm_postgresql_configuration.example", start=109, end=109, title="Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server")
    ts2 = mkf("terrascan", "AC_AZURE_0409", file="sql.tf", res="azurerm_postgresql_configuration.example", start=105, title="postgreSqlLogsEnabled", desc="Ensure server parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server", sev="MEDIUM").model_copy(update={"end_line": None})
    g4 = only(correlate([c2, k2, t2, ts2]), S.MATCHED)
    assert set(g4.tools) == {Tool.CHECKOV, Tool.KICS, Tool.TFSEC, Tool.TERRASCAN} and len(g4.member_ids) == 4


def test_real_four_tools_simultaneous_stability_and_monotonicity(real_by_tool):
    fs3 = real_by_tool[Tool.CHECKOV] + real_by_tool[Tool.TFSEC] + real_by_tool[Tool.KICS]
    fs4 = fs3 + real_by_tool[Tool.TERRASCAN]
    res3 = correlate(fs3)
    res4 = correlate(fs4)
    assert len(fs4) == 368 and sorted(m for g in res4.groups for m in g.member_ids) == sorted(f.finding_id for f in fs4)
    assert states(res4) == Counter({S.DISTINCT: 194, S.POSSIBLE_MATCH: 47, S.MATCHED: 30})
    matched_tools = Counter("+".join(sorted(t.value for t in g.tools)) for g in res4.groups if g.state is S.MATCHED)
    assert matched_tools == Counter({
        "checkov+kics": 18,
        "checkov+tfsec": 4,
        "checkov+kics+tfsec": 3,
        "checkov+kics+terrascan+tfsec": 3,
        "checkov+terrascan": 1,
        "checkov+terrascan+tfsec": 1,
    })
    # Pares confirmados entre Checkov, tfsec e KICS não sofrem regressão quando Terrascan entra
    for a, b in ((Tool.CHECKOV, Tool.KICS), (Tool.CHECKOV, Tool.TFSEC), (Tool.KICS, Tool.TFSEC)):
        m3_ab = sum(1 for g in res3.groups if g.state is S.MATCHED and a in g.tools and b in g.tools)
        m4_ab = sum(1 for g in res4.groups if g.state is S.MATCHED and a in g.tools and b in g.tools)
        assert m4_ab == m3_ab


def test_each_tool_individually_and_all_combinations(real_by_tool):
    from itertools import combinations

    # 1 ferramenta isolada: todos DISTINCT (exceto eventuais duplicatas exatas intra-ferramenta, 0 nos relatórios reais)
    for t, fs in real_by_tool.items():
        res = correlate(fs)
        assert states(res) == Counter({S.DISTINCT: len(fs)}) and res.links == []
        assert all(g.tools == [t] for g in res.groups)

    # Todas as combinações de 2 e 3 ferramentas: partição exata e no máximo 1 unidade por ferramenta em cada grupo
    for r in (2, 3):
        for subset in combinations(list(Tool), r):
            fs = [f for t in subset for f in real_by_tool[t]]
            res = correlate(fs)
            assert sorted(m for g in res.groups for m in g.member_ids) == sorted(f.finding_id for f in fs)
            assert all(len(g.tools) == len(set(g.tools)) and set(g.tools) <= set(subset) for g in res.groups)


def test_four_tools_divergent_severities_and_input_order_invariance(real_by_tool):
    fs4 = [f for fs in real_by_tool.values() for f in fs]
    base = correlate(fs4)
    sig_of = lambda r: sorted((g.state.value, g.criterion, tuple(g.member_ids)) for g in r.groups)  # noqa: E731
    for seed in (11, 22, 33):
        shuffled = fs4[:]
        random.Random(seed).shuffle(shuffled)
        assert sig_of(correlate(shuffled)) == sig_of(base)
    four_way = [g for g in base.groups if g.state is S.MATCHED and len(g.tools) == 4]
    assert len(four_way) == 3
    for g in four_way:
        assert set(g.severity_by_tool) == {Tool.CHECKOV, Tool.TFSEC, Tool.KICS, Tool.TERRASCAN}
