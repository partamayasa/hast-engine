# tests/test_regression_golden.py
"""
Regresi emas: pipeline (parser backend -> skoring batch -> repositori
-> korelasi) harus mereproduksi skor baseline tesis secara persis.

Berkas baseline: tests/golden/baseline_predictions.json, dihasilkan oleh logika baseline yang dibekukan di
tools/golden_baseline/app.py. Setiap perbedaan di sini berarti ada angka tesis yang berubah.

Laporan emas adalah laporan sesi tesis HAST-1795423044 (pemindaian aplikasi uji, salinan tersamarkan dari
sample_reports/: domain diganti app.example.com). Penyamaran tidak mengubah skor: pada 3 Desember 2026 laporan mentah
dan tersamarkan menghasilkan 57 skor SAST dan 40 skor DAST yang identik. Laporan mentah tidak boleh masuk repositori.
"""
import json
import os

import pytest

from backend.config import load_hybrid_escalation_rate, load_unprocessing_domains
from backend.core.settings import ROOT_DIR
from backend.db.session import session_scope
from backend.repositories import history as history_repo
from backend.services import scoring
from backend.services.parsers.reports import decode_report, parse_sonarqube, parse_zap

GOLDEN = os.path.join(ROOT_DIR, "tests", "golden", "baseline_predictions.json")
# Laporan yang menghasilkan baseline disimpan terpisah, sehingga sample_reports boleh diganti tanpa mengubah baseline.
GOLDEN_REPORTS = ROOT_DIR / "tests" / "golden" / "sample_reports"

pytestmark = [pytest.mark.requires_model, pytest.mark.slow]


@pytest.fixture(scope="module")
def golden():
    if not os.path.exists(GOLDEN):
        pytest.skip("Baseline emas belum dibuat (jalankan tools/golden_baseline/app.py).")
    with open(GOLDEN, encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="module")
def models():
    from backend import model_loader
    model_loader.init_models()


def _read(path):
    with open(path, "rb") as f:
        return decode_report(f.read())


# Aturan aksesibilitas Web:S6819 (CODE_SMELL, metadata resmi SonarQube tanpa CWE) dulu dipetakan keliru ke CWE-693.
# Sejak Fase 30 temuannya tidak lolos parser, dan pembangkit baseline memakai peta CWE yang sama sehingga baseline juga
# tidak memuatnya. Laporan sesi tesis memuat 37 temuan aturan ini (Subbab 4.2); tes memastikan semuanya tetap tersaring.
EXCLUDED_RULES = {"Web:S6819"}
SESSION_SAST, SESSION_DAST, SESSION_PAIRS, SESSION_COVERAGE = 57, 40, 15, 5   # angka sesi tesis (Subbab 4.2)


def _excluded_sonar_issues() -> tuple[set, set]:
    """Mengembalikan (kunci isu, komponen) temuan SonarQube sampel yang aturannya dikecualikan."""
    with open(GOLDEN_REPORTS / "sonarqube_report.json", encoding="utf-8-sig") as f:
        data = json.load(f)
    issues = [i for i in data.get("issues", []) if i.get("rule") in EXCLUDED_RULES]
    return {i.get("key") for i in issues}, {i.get("component") for i in issues}


def _slim(rows):
    return [{k: r[k] for k in ("key_id", "cwe_id", "component", "predicted_cvss4_score", "predicted_severity")}
            for r in rows]


@pytest.fixture(scope="module")
def scored(models):
    sast = scoring.score_records("SAST", parse_sonarqube(_read(GOLDEN_REPORTS / "sonarqube_report.json")))
    dast = scoring.score_records("DAST", parse_zap(_read(GOLDEN_REPORTS / "owasp_zap_report.json"),
                                                  load_unprocessing_domains()))
    return sast, dast


def test_golden_config_unchanged(golden):
    """Escalation rate dan domain pengecualian yang dipakai baseline masih berlaku."""
    assert load_hybrid_escalation_rate() == golden["escalation_rate"]
    assert load_unprocessing_domains() == golden["excluded_domains"]


def test_golden_sast_scores_identical(golden, scored):
    excluded_keys, _ = _excluded_sonar_issues()
    assert len(excluded_keys) == 37
    assert not excluded_keys & {r["key_id"] for r in golden["sast"]}
    assert not excluded_keys & {r["key_id"] for r in scored[0]}
    assert len(golden["sast"]) == SESSION_SAST
    assert _slim(scored[0]) == golden["sast"]


def test_golden_dast_scores_identical(golden, scored):
    assert len(golden["dast"]) == SESSION_DAST
    assert _slim(scored[1]) == golden["dast"]


def test_golden_hybrid_pairs_identical(golden, scored, db_url):
    """Simpan kedua batch, korelasikan dari basis data (seperti UI), lalu bandingkan setiap pasangan."""
    sast, dast = scored
    with session_scope(db_url) as s:
        history_repo.save_findings(s, "SAST-GOLD", history_repo.SAST_SCANNER, sast)
        history_repo.save_findings(s, "DAST-GOLD", history_repo.DAST_SCANNER, dast)
    with session_scope(db_url) as s:
        sast_rows, dast_rows = history_repo.list_batch(s, "SAST-GOLD"), history_repo.list_batch(s, "DAST-GOLD")
    pairs = scoring.preview_pairs(sast_rows, dast_rows)
    records = scoring.score_pairs(pairs)
    # Pasangan pelengkap (Subbab 3.4.1) bukan bagian logika baseline; jumlahnya dikunci ke angka sesi tesis.
    assert len(scoring.coverage_pairs(sast_rows, dast_rows, pairs)) == SESSION_COVERAGE

    def key(r):
        return (r["cwe_id"], r["sast_component"] if "sast_component" in r else r["component_sast"],
                r["dast_component"] if "dast_component" in r else r["component_dast"])

    actual = {key(r): r for r in records}
    expected = {key(r): r for r in golden["hybrid_pairs"]}
    assert len(expected) == SESSION_PAIRS
    assert not any(k[0] == "CWE-693" for k in expected)
    assert set(actual) == set(expected)
    for k, exp in expected.items():
        got = actual[k]
        assert got["sast_score"] == exp["sast_score"], k
        assert got["dast_score"] == exp["dast_score"], k
        assert got["base_score"] == exp["base_score"], k
        assert got["predicted_cvss4_score"] == exp["hybrid_score"], k
        assert got["predicted_severity"] == exp["severity"], k
        assert got["is_true_positive"] == exp["is_verified_true_positive"], k
        assert got["shap_base_value"] == exp["shap_base_value"], k
        assert got["shap_predicted_score"] == exp["shap_predicted_score"], k
