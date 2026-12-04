"""
Uji multi-kasus berulang: setiap kasus (sepasang laporan SonarQube dan OWASP ZAP) diproses N kali melalui alur API
yang sama dengan sesi tesis: unggah -> penilaian model -> korelasi CWE -> pengelompokan isu -> pengurutan DSS ->
sensitivitas bobot.

Setiap ulangan berjalan pada proses Python baru (model dimuat ulang, tanpa cache dari ulangan sebelumnya) dengan
basis data SQLite kosong sementara dan salinan sementara konfigurasi DSS, sehingga basis data riset dan
backend/config tidak pernah diubah. Mesin bersifat deterministik; ulangan berfungsi sebagai uji reproduksibilitas
(hasil harus identik), bukan replikasi statistik.

Struktur masukan (bawaan sample_reports/, diabaikan git):
    sample_reports/<Kasus>/sonarqube_report.json
    sample_reports/<Kasus>/owasp_zap_report.json

Pemakaian:
    uv run python tools/multi_case_test/app.py                                  # semua kasus, 5 ulangan
    uv run python tools/multi_case_test/app.py --cases K-01 K-02 --repeats 3
    uv run python tools/multi_case_test/app.py --reports-dir path/ke/laporan --out-dir tools/data/uji_x
    uv run python tools/multi_case_test/app.py --same-process      # lebih cepat; ulangan berbagi cache proses

Keluaran (bawaan tools/data/YYYY-MM-DD-multi_case_test/HHMMSS/): result_<kasus>.json per kasus, session_<kasus>.json (data pengurutan
untuk buku kerja Excel), db/<kasus>.db (basis data ulangan pertama, untuk tools/hybrid_verification), summary.json,
summary.csv, dan summary.md. Ringkasan memuat analisis Bab IV per kasus: konsolidasi, irisan CWE, Perlu diperiksa,
ρ/τ/top-k terhadap skor tunggal dan skor dasar, sensitivitas escalation rate, serta perbandingan SAW, WP, dan TOPSIS
vektor.
"""
import argparse
import collections
import csv
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "tools"))  # output_paths.py
from output_paths import output_dir  # noqa: E402

SONAR_FILE, ZAP_FILE = "sonarqube_report.json", "owasp_zap_report.json"
# Sensitivitas escalation rate dan perbandingan metode, sama dengan Tabel 4.6 naskah.
ER_RATES = [0.0, 0.05, 0.15, 0.20]
METHOD_VARIANTS = (("SAW", {"method": "SAW"}), ("WP", {"method": "WP"}),
                   ("TOPSIS-vektor", {"method": "TOPSIS", "normalization": "vector"}))
TEST_USER, TEST_PASSWORD = "analis-uji", "rahasia-uji-123"


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def resolve_config(path: str | None) -> Path:
    """Konfigurasi DSS sumber: argumen, lalu backend/config/dss_config.json, lalu templat."""
    from backend.core.settings import get_settings

    s = get_settings()
    for p in ([Path(path)] if path else []) + [s.dss_config_path, s.dss_config_sample_path]:
        if p.exists():
            return p
    raise SystemExit("Konfigurasi DSS tidak ditemukan.")


# Kolom yang memuat URL, berkas, atau teks laporan (bisa berisi nama host asli) tidak disimpan pada data sesi.
_SESSION_DROP = ("endpoints", "files", "mitigation_text", "sast_messages", "sast_component", "dast_component")


def session_record(run: dict, sens: dict) -> dict:
    """Respons /dss/rank dan /dss/sensitivity tanpa lokasi mentah, untuk perhitungan ulang di buku kerja."""
    def strip(obj):
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items() if k not in _SESSION_DROP}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    out = strip({k: v for k, v in run.items() if k != "items"})
    out["items"] = []
    for it in run["items"]:
        rec = strip(it)
        rec["location_count"] = len(it.get("files") or []) + len(it.get("endpoints") or [])
        out["items"].append(rec)
    out["sensitivity"] = strip(sens)
    return out


def run_once(case_dir: Path, keep_db: Path | None = None) -> dict:
    """Satu ulangan alur penuh pada basis data kosong sementara; keep_db menyalin basis data hasilnya."""
    from fastapi.testclient import TestClient

    from backend.db.bootstrap import init_database
    from backend.db.session import dispose_engine, session_scope, sqlite_url_for
    from backend.dss.evaluation import rank_correlation
    from backend.main import create_app
    from backend.repositories import users as users_repo

    tmp = tempfile.mkdtemp(prefix="hast_multicase_")
    url = sqlite_url_for(os.path.join(tmp, "uji.db"))
    try:
        init_database(url, force=True)
        with session_scope(url) as s:
            users_repo.create_user(s, TEST_USER, TEST_PASSWORD, role="analyst")
        t0 = time.perf_counter()
        with TestClient(create_app(database_url=url, load_models=True)) as c:
            tok = c.post("/api/v1/auth/login", data={"username": TEST_USER, "password": TEST_PASSWORD}).json()
            hd = {"Authorization": f"Bearer {tok['access_token']}"}
            ids, counts, recs = {}, {}, {}
            for scanner, endpoint, name in (("SAST", "sonarqube", SONAR_FILE), ("DAST", "zap", ZAP_FILE)):
                raw = (case_dir / name).read_bytes()
                ing = c.post(f"/api/v1/ingest/{endpoint}", files={"file": (name, raw, "application/json")}, headers=hd)
                if ing.status_code != 200:
                    raise RuntimeError(f"{case_dir.name}/{name}: HTTP {ing.status_code} {ing.text[:200]}")
                batch = c.post("/api/v1/batches", json={"scanner": scanner, "records": ing.json()["records"]},
                               headers=hd).json()
                ids[scanner] = batch["batch_id"]
                counts[scanner] = len(batch["records"])
                counts[f"{scanner}_scored"] = sum(r["predicted_cvss4_score"] > 0 for r in batch["records"])
                recs[scanner] = batch["records"]
            corr = c.post("/api/v1/correlation/run", headers=hd,
                          json={"sast_batch_id": ids["SAST"], "dast_batch_id": ids["DAST"]}).json()
            run = c.post("/api/v1/dss/rank", json={"batch_id": corr["batch_id"], "persist": False}).json()
            sens = c.post("/api/v1/dss/sensitivity", json={"batch_id": corr["batch_id"]}).json()
            er = c.post("/api/v1/dss/sensitivity/escalation-rate",
                        json={"batch_id": corr["batch_id"], "rates": ER_RATES}).json()
            methods = {label: c.post("/api/v1/dss/rank", json={"batch_id": corr["batch_id"], "persist": False, **body}).json()
                       for label, body in METHOD_VARIANTS}
            rows = c.get(f"/api/v1/batches/{corr['batch_id']}").json()["rows"]
        seconds = time.perf_counter() - t0
    finally:
        dispose_engine(url)
        if keep_db is not None and os.path.exists(os.path.join(tmp, "uji.db")):
            keep_db.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(os.path.join(tmp, "uji.db"), keep_db)
        shutil.rmtree(tmp, ignore_errors=True)

    items = run["items"]
    dss_order = [i["issue_code"] for i in items]
    single_order = [i["issue_code"] for i in sorted(items, key=lambda i: (-i["hybrid_score"], i["issue_code"]))]

    def base_score(i):
        b = ((i.get("score_explanation") or {}).get("chain") or {}).get("base_score")
        return i["hybrid_score"] if b is None else b

    base_order = [i["issue_code"] for i in sorted(items, key=lambda i: (-base_score(i), i["issue_code"]))]
    vs_single = rank_correlation(dss_order, single_order)
    vs_base = rank_correlation(dss_order, base_order)
    variants = sens.get("variants", [])
    shap_cols = sorted(k for k in (rows[0] if rows else {}) if "shap" in k.lower())
    shap = sorted([str(r.get("component")), str(r.get("issue_description"))] + [str(r.get(k)) for k in shap_cols]
                  for r in rows)
    compact = [{"code": i["issue_code"], "priority": i["priority"], "score": i["hybrid_score"],
                "preference": i["preference"], "source": i["source"], "rule": i["recommendation"]["rule_id"],
                "needs_review": bool(i.get("needs_review"))} for i in items]
    return {
        "seconds": round(seconds, 1),
        "batch_id": corr["batch_id"],
        "findings": counts,
        "pairs": len(corr["records"]),
        "singles": corr["unpaired_count"],
        "pair_cwe": dict(collections.Counter(r.get("cwe_id") for r in corr["records"])),
        "issues": len(items),
        "by_source": dict(collections.Counter(i["source"] for i in items)),
        "by_priority": dict(collections.Counter(i["priority"] for i in items)),
        "by_severity": dict(collections.Counter(i.get("severity") for i in items)),
        "needs_review": sum(bool(i.get("needs_review")) for i in items),
        "rho_vs_single_score": vs_single["spearman_rho"],
        "tau_vs_single_score": vs_single["kendall_tau"],
        "rho_vs_base_score": vs_base["spearman_rho"],
        "weight_variants": len(variants),
        "weight_rho_min": min((v["spearman_rho"] for v in variants), default=None),
        "weight_top1_changed": sum(bool(v["top1_changed"]) for v in variants),
        "top3": [[i["issue_code"], i["title"], i["priority"], i["hybrid_score"]] for i in items[:3]],
        "result_hash": digest(compact),
        "shap_hash": digest(shap),
        "config_hash": run.get("config_hash"),
        "model_version": run.get("model_version"),
        "analysis": analyze(run, er, methods, recs),
        "items": compact,
        "shap_rows": shap,
        "session": session_record(run, sens),
    }


def analyze(run: dict, er: dict, methods: dict, recs: dict) -> dict:
    """Metrik Bab IV per kasus: konsolidasi, irisan CWE, Perlu diperiksa, ρ/τ/top-k, dan sensitivitas ER serta metode."""
    from backend.dss.evaluation import rank_correlation, top_k_overlap
    from backend.dss.explain import nearest_boundary

    items = run["items"]

    def orders(its):
        final = [i["issue_code"] for i in its]
        mcdm = [i["issue_code"] for i in sorted(its, key=lambda i: i["mcdm_rank"])]
        return final, mcdm

    def base_score(i):
        b = ((i.get("score_explanation") or {}).get("chain") or {}).get("base_score")
        return i["hybrid_score"] if b is None else b

    final, mcdm = orders(items)
    single = [i["issue_code"] for i in sorted(items, key=lambda i: (-i["hybrid_score"], i["issue_code"]))]
    base = [i["issue_code"] for i in sorted(items, key=lambda i: (-base_score(i), i["issue_code"]))]

    def compare(a, b, ks=(3, 5, 10)):
        rc = rank_correlation(a, b)
        out = {"rho": rc["spearman_rho"], "tau": rc["kendall_tau"], "rho_p": rc["spearman_p"], "tau_p": rc["kendall_p"]}
        for k in ks:
            out[f"top{k}"] = top_k_overlap(a, b, k)["overlap"]
        out["top1_changed"] = a[:1] != b[:1]
        return out

    order_cmp = {"final_vs_single": compare(final, single), "mcdm_vs_single": compare(mcdm, single),
                 "final_vs_base": compare(final, base), "mcdm_vs_base": compare(mcdm, base)}
    meth = {}
    for label, r in methods.items():
        vf, vm = orders(r["items"])
        meth[label] = {"final": compare(final, vf), "mcdm": compare(mcdm, vm),
                       "top1": r["items"][0]["issue_code"] if r["items"] else None}
    er_rows = []
    for v in er.get("variants", []):
        er_rows.append({k: v.get(k) for k in v if not isinstance(v.get(k), (list, dict))})
    # Irisan CWE antarpemindai pada temuan yang dinilai (CWE sah, skor > 0).
    cwe = {}
    for sc, rows in recs.items():
        valid = [r for r in rows if str(r.get("cwe_id", "")).startswith("CWE-") and r.get("predicted_cvss4_score", 0) > 0]
        cwe[sc] = (valid, {r["cwe_id"] for r in valid})
    common = cwe["SAST"][1] & cwe["DAST"][1]
    near = [i for i in items if nearest_boundary(i["hybrid_score"])[2] <= 0.3]
    te = {i["issue_code"]: (((i.get("score_explanation") or {}).get("shap") or {}).get("text_evidence")) for i in items}
    weak = [i for i in items if te[i["issue_code"]] is not None and te[i["issue_code"]] < 0.5]
    near_ids = {i["issue_code"] for i in near}
    findings = len(recs["SAST"]) + len(recs["DAST"])
    p2 = [i for i in items if i["priority"] == "P2"]
    return {
        "findings_total": findings,
        "reduction_pct": round(100 * (findings - len(items)) / findings, 1) if findings else None,
        "cwe_sast": len(cwe["SAST"][1]), "cwe_dast": len(cwe["DAST"][1]), "cwe_common": len(common),
        "common_cwes": sorted(common),
        "findings_common_sast": sum(r["cwe_id"] in common for r in cwe["SAST"][0]),
        "findings_common_dast": sum(r["cwe_id"] in common for r in cwe["DAST"][0]),
        "needs_review": sum(bool(i.get("needs_review")) for i in items),
        "needs_review_p2": sum(bool(i.get("needs_review")) for i in p2), "p2": len(p2),
        "near_boundary": len(near), "weak_text_evidence": len(weak),
        "near_and_weak": sum(i["issue_code"] in near_ids for i in weak),
        "orders": order_cmp, "methods": meth, "er_sensitivity": er_rows,
        "top1": items[0]["issue_code"] if items else None,
    }


def run_isolated(case_dir: Path, config_path: Path, keep_db: Path | None = None) -> dict:
    """Satu ulangan pada proses Python baru; konfigurasi DSS diteruskan lewat --config."""
    fd, out = tempfile.mkstemp(suffix=".json", prefix="hast_multicase_")
    os.close(fd)
    try:
        cmd = [sys.executable, __file__, "--config", str(config_path), "--single-run", str(case_dir), out]
        if keep_db is not None:
            cmd += ["--keep-db", str(keep_db)]
        proc = subprocess.run(cmd,
                              cwd=ROOT_DIR, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"{case_dir.name}: proses ulangan gagal (kode {proc.returncode}).\n{proc.stderr[-2000:]}")
        with open(out, encoding="utf-8") as f:
            return json.load(f)
    finally:
        os.remove(out)


def summarize(name: str, runs: list[dict]) -> dict:
    """Ringkasan satu kasus: metrik dari ulangan pertama dan pemeriksaan bahwa semua ulangan identik."""
    first = runs[0]
    same = (len({r["result_hash"] for r in runs}) == 1 and len({r["shap_hash"] for r in runs}) == 1
            and all(r["items"] == first["items"] for r in runs))
    secs = [r["seconds"] for r in runs]
    return {
        "case": name, "repeats": len(runs), "identical": same,
        "seconds_mean": round(statistics.mean(secs), 1),
        "seconds_sd": round(statistics.stdev(secs), 1) if len(secs) > 1 else 0.0,
        **{k: first[k] for k in ("findings", "pairs", "singles", "pair_cwe", "issues", "by_source", "by_priority",
                                 "by_severity", "needs_review", "rho_vs_single_score", "tau_vs_single_score",
                                 "rho_vs_base_score", "weight_variants", "weight_rho_min", "weight_top1_changed",
                                 "top3", "result_hash", "config_hash", "model_version", "analysis")},
    }


def f4(x):
    return "-" if x is None else f"{x:.4f}"


def write_reports(out_dir: Path, summary: list[dict]):
    with open(out_dir / "summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    cols = ["case", "repeats", "identical", "sast", "dast", "pairs", "singles", "issues", "hybrid", "dast_only",
            "sast_only", "P1", "P2", "P3", "P4", "needs_review", "rho_single", "tau_single", "rho_base",
            "weight_rho_min", "top1_changed", "variants", "seconds_mean", "seconds_sd"]
    flat = []
    for s in summary:
        flat.append({
            "case": s["case"], "repeats": s["repeats"], "identical": s["identical"],
            "sast": s["findings"].get("SAST"), "dast": s["findings"].get("DAST"), "pairs": s["pairs"],
            "singles": s["singles"], "issues": s["issues"], "hybrid": s["by_source"].get("hybrid", 0),
            "dast_only": s["by_source"].get("dast", 0), "sast_only": s["by_source"].get("sast", 0),
            **{p: s["by_priority"].get(p, 0) for p in ("P1", "P2", "P3", "P4")},
            "needs_review": s["needs_review"], "rho_single": f4(s["rho_vs_single_score"]),
            "tau_single": f4(s["tau_vs_single_score"]), "rho_base": f4(s["rho_vs_base_score"]),
            "weight_rho_min": f4(s["weight_rho_min"]), "top1_changed": s["weight_top1_changed"],
            "variants": s["weight_variants"], "seconds_mean": s["seconds_mean"], "seconds_sd": s["seconds_sd"]})
    with open(out_dir / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(flat)
    head = ("| Kasus | Ulangan identik | SAST | DAST | Pasangan | Isu (H/D/S) | P1/P2/P3/P4 | Perlu diperiksa | "
            "ρ skor tunggal | τ skor tunggal | ρ skor dasar | ρ min bobot ±30% | Top-1 berubah | Waktu/ulangan (s) |")
    lines = [head, "|" + " --- |" * 14]
    for r in flat:
        lines.append(f"| {r['case']} | {'ya' if r['identical'] else 'TIDAK'} ({r['repeats']}×) | {r['sast']} | {r['dast']} | "
                     f"{r['pairs']} | {r['issues']} ({r['hybrid']}/{r['dast_only']}/{r['sast_only']}) | "
                     f"{r['P1']}/{r['P2']}/{r['P3']}/{r['P4']} | {r['needs_review']} | {r['rho_single']} | "
                     f"{r['tau_single']} | {r['rho_base']} | {r['weight_rho_min']} | {r['top1_changed']}/{r['variants']} | "
                     f"{r['seconds_mean']} ± {r['seconds_sd']} |")
    meta = summary[0] if summary else {}
    lines += ["", f"Model: {meta.get('model_version')} · sidik konfigurasi DSS: {meta.get('config_hash')}"]
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description="Uji multi-kasus berulang atas pasangan laporan SonarQube dan OWASP ZAP.")
    p.add_argument("--reports-dir", default=str(ROOT_DIR / "sample_reports"))
    p.add_argument("--cases", nargs="*", help="Nama subfolder kasus (bawaan: semua subfolder berisi kedua laporan).")
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--config", help="Konfigurasi DSS sumber (bawaan: backend/config/dss_config.json, lalu templat).")
    p.add_argument("--out-dir", help="Folder keluaran (bawaan: tools/data/YYYY-MM-DD-multi_case_test/HHMMSS/).")
    p.add_argument("--same-process", action="store_true", help="Semua ulangan dalam satu proses (lebih cepat).")
    p.add_argument("--single-run", nargs=2, metavar=("KASUS_DIR", "JSON"), help=argparse.SUPPRESS)
    p.add_argument("--keep-db", help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.single_run:  # dipanggil oleh proses induk: satu ulangan, hasil ditulis ke JSON
        from backend.core.settings import get_settings

        # --config di sini adalah salinan sementara milik proses induk.
        get_settings().dss_config_path = type(get_settings().dss_config_path)(a.config)
        r = run_once(Path(a.single_run[0]), Path(a.keep_db) if a.keep_db else None)
        with open(a.single_run[1], "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False, default=str)
        return
    if a.repeats < 1:
        p.error("--repeats minimal 1.")
    sys.stdout.reconfigure(encoding="utf-8")

    reports = Path(a.reports_dir)
    names = a.cases or sorted(d.name for d in reports.iterdir()
                              if d.is_dir() and (d / SONAR_FILE).exists() and (d / ZAP_FILE).exists())
    missing = [n for n in names if not ((reports / n / SONAR_FILE).exists() and (reports / n / ZAP_FILE).exists())]
    if not names or missing:
        p.error(f"Kasus tidak lengkap atau tidak ditemukan di {reports}: {missing or 'tidak ada kasus'}")
    out_dir = Path(a.out_dir) if a.out_dir else output_dir("multi_case_test") / time.strftime("%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)

    # Konfigurasi DSS dipakai dari salinan sementara agar alur korelasi/pengurutan tidak menulis ke backend/config.
    from backend.core.settings import get_settings

    settings = get_settings()
    src_cfg = resolve_config(a.config)
    cfg_dir = tempfile.mkdtemp(prefix="hast_multicase_cfg_")
    original_cfg = settings.dss_config_path
    settings.dss_config_path = type(original_cfg)(os.path.join(cfg_dir, "dss_config.json"))
    shutil.copyfile(src_cfg, settings.dss_config_path)
    print(f"Konfigurasi DSS: {src_cfg}\nKasus: {', '.join(names)} · {a.repeats} ulangan · keluaran: {out_dir}", flush=True)
    summary = []
    try:
        for name in names:
            runs = []
            for k in range(a.repeats):
                # Basis data ulangan pertama disimpan untuk lembar verifikasi korelasi dan validasi ahli.
                keep = out_dir / "db" / f"{name}.db" if k == 0 else None
                r = (run_once(reports / name, keep) if a.same_process
                     else run_isolated(reports / name, settings.dss_config_path, keep))
                runs.append(r)
                print(f"  {name} ulangan {k + 1}/{a.repeats}: {r['issues']} isu, {r['pairs']} pasangan, "
                      f"{r['seconds']} s, hash {r['result_hash']}", flush=True)
            summary.append(summarize(name, runs))
            # Data sesi ulangan pertama disimpan untuk menghitung ulang pengurutan di buku kerja Excel.
            with open(out_dir / f"session_{name}.json", "w", encoding="utf-8") as f:
                json.dump(runs[0]["session"], f, ensure_ascii=False, default=str)
            # Baris SHAP memuat komponen dan URL asli; yang disimpan hanya sidiknya (shap_hash).
            for r in runs:
                r.pop("shap_rows", None)
                r.pop("session", None)
            with open(out_dir / f"result_{name}.json", "w", encoding="utf-8") as f:
                json.dump({"case": name, "runs": runs}, f, ensure_ascii=False, default=str)
    finally:
        settings.dss_config_path = original_cfg
        shutil.rmtree(cfg_dir, ignore_errors=True)
    print("\n" + write_reports(out_dir, summary))


if __name__ == "__main__":
    main()
