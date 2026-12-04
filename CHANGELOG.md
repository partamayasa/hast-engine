<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

# Changelog

All notable changes to the **Decision Support System for Prioritising the Remediation of Web Application Vulnerabilities Based on Explainable Artificial Intelligence and CVSS v4.0** project are documented in this file.

## [1.0.0] - 2026-12-05

### Removed (Docker deployment)

- `Dockerfile`, `docker-compose.yml`, `.dockerignore`, and the `/srv/hast` systemd units in `deploy/systemd/` are removed, along with `PROXY_NETWORK` in `.env.sample`. The unused `logs/` folder is removed as well: nothing writes to it, and uvicorn and Streamlit output stays in the tmux session. `app.sh.sample` now binds uvicorn to `127.0.0.1`, so the API (including `/docs`) is no longer reachable from the LAN or through a public API domain; Streamlit reaches it through `API_BASE_URL=http://127.0.0.1:8000`, and only Streamlit on port 8501 is exposed to the reverse proxy. `tools/dss_followup_import` defaults to `http://127.0.0.1:8000` and is run on the server or through an SSH tunnel.

### Changed (snake_case folder and file names)

- **chore**: `ai-model/` is renamed to `ai_model/`, `tests/golden/sample-reports/` to `tests/golden/sample_reports/`, and the masked sample reports to `sonarqube_report.json` and `owasp_zap_report.json`, so every folder and file name in the code follows snake_case. Paths in settings, tools, tests, and documentation are updated; earlier entries in this changelog keep the old names.

### Fixed (`.env` in the backend)

- **config**: The backend now loads `.env` into the process environment in `backend/core/settings.py`. Before, pydantic-settings read only the `HAST_` variables from `.env`, so `SONAR_HOST_URL` and `SONAR_TOKEN` (read with `os.getenv`) fell back to `http://localhost:9000` and an empty token unless the shell exported them. `tools/dss_followup_import` reads `API_BASE_URL` from `.env` as well. Values already in the process environment still take precedence. `.env.sample` gains `SONAR_PROJECT_KEY` (read by the Black-Box page) and is now the reference for the order of variables in `.env`; every `*.sample.json` lists its keys in the same order as the runtime file. The only supported deployment is `app.sh` (tmux) run by a user-level systemd service; the README documents the unit file and reverse-proxy settings.

### Restored (production fixes of 3–4 December 2026)

These changes were deployed to production on 3–4 December but were missing from the repository after it was re-initialised; they are now restored from the production copy.

- **shap**: SHAP explains the same text that is scored. The ZAP `[MITIGATION]` block is stripped before explanation (`engine.calculate_dynamic_shap_batch`), and `scoring.recompute_shap_updates` plus `tools/recompute_shap` recompute older explanations without changing scores or order.
- **frontend**: The priority page gains a score-calculation simulation in the score-origin tab; the SAST and DAST tabs drop the sample-report download; the history view strips `[MITIGATION]` before showing SHAP.
- **backend**: `GET /sample-reports/{filename}` is removed. The masked sample reports now live only in `tests/golden/sample-reports/`, and `sample-reports/` is no longer tracked.
- **tools**: `multi_case_test` (five-case reproducibility, reduction, and sensitivity run) is added.
- **test**: Golden and black-box tests read `tests/golden/sample-reports/`. 233 tests in total.

### Changed (configuration templates and Streamlit telemetry)

- **config**: The `*.sample.json` templates for `app_config`, `excluded_domains`, and `system_summary` no longer carry real values. Each keeps every key with empty values and a `_petunjuk` block that explains how to fill it in. `ai_config.sample.json` keeps the research values (escalation rate 0.10, TF-IDF and model hyperparameters, including LightGBM and XGBoost), because the model artefacts and the golden regression baseline depend on them; it also has a `_petunjuk` block. None of these templates is read at runtime.
- **config**: `sonar_rules_cache.sample.json` gains a `_petunjuk` block and a new `sonar_rules_cwe.sample.json` is added. Both keep their public SonarSource/MITRE mappings because the mapper reads them as a runtime fallback.
- **frontend**: `.streamlit/config.toml` turns off Streamlit usage statistics (`browser.gatherUsageStats = false`), so browsers no longer send telemetry requests. The page icon is now 🛡️.
- **tools**: Every tool writes to `tools/data/YYYY-MM-DD-<tool>/HHMMSS_<file>` through the shared `tools/output_paths.py`, so repeated runs on one day never overwrite each other. `dss_evaluation`, `cwe_profile_sensitivity`, and `hybrid_verification summarize` now always save their JSON; `backup_db` moves from `database/backups/` to `tools/data/` with retention across the daily folders; `convert_sonar_to_cwe` no longer writes next to the input. `--out`/`-o` still overrides the location. The golden baseline generator keeps writing to `tests/golden/`. Default output names are English (`evaluation_<run>.json`, `summary_<sheet>.json`, `cwe_profile_<batch>.json`, `hybrid_verification_<batch>.xlsx`, and `multi_case_test` writes `result_<case>.json`, `session_<case>.json`, and `summary.{json,csv,md}`; `directory_tree` writes `tree_structure[_level1|_level2|_level3|_full].{txt,png}`).
- **tools**: Folder names are made consistent, each with an `app.py` entry point: `regression/generate_baseline.py` → `golden_baseline/app.py`, `seedir/` → `directory_tree/`, `visualization/` → `model_visualization/`.
- **chore**: `.gitignore` is grouped into numbered sections; `.claude/` is no longer tracked (the `hast-dss` skill is a junction to the Thesis Vault).

### Changed (DSS runtime configuration)

- **dss**: `backend/config/dss_config.json` is now required. The backend refuses to start when it is missing or invalid, and the error names the file and the `cp` command that creates it from the template. `dss_config.sample.json` is only a template for git and is no longer used as a fallback at runtime.
- **frontend**: The DSS black-box harness copies the active `dss_config.json` into its temporary folder instead of relying on the template.
- **test**: The test session uses a temporary copy of the template, so results do not depend on the local `dss_config.json` and tests never write to it. 4 new tests (no fallback, invalid configuration, refused startup, source file). 235 tests in total.
- **docs**: README (local and Docker installation) and `docs/CONFIGURATION.md` include the copy step.

### Changed (criterion codes)

- **dss**: Criterion codes are now consecutive, C1–C7. Remediation effort moves from C8 to C7; the exposure criterion that once held C7 was never used and has no code. Keys, weights, scores, and order do not change, but the configuration fingerprint (`config_hash`) does. Runs stored before this change keep the code C8.
- **tools**: `dss_followup_import` reads the column `C7 ditetapkan` and still accepts `C8 ditetapkan` on older sheets.

### Removed (SUS questionnaire)

- The SUS questionnaire is out of the thesis scope and has been removed: page `?page=sus`, `/api/v1/sus`, the recap, the `sus.read` permission, and the usability tool. Alembic `0006_drop_sus_responses` drops the empty `sus_responses` table and keeps it when it still holds rows.
- **test**: 231 tests in total.

### Fixed (black-box cases and ZAP parser)

- **test**: Eleven of the 24 early black-box cases did not call the system (for example, they compared two constants). They now send real requests through `frontend/components/blackbox_core.py`, shared by the QA page and the tests. IDs and counts do not change (52 cases, 231 tests).
- **parser**: OWASP ZAP alerts whose `cweid` is null, negative, or text were turned into invalid codes such as `CWE-None`; they now become `N/A`. Found by the rewritten TC-DAST-02. The 52 issues of the thesis session do not change.

### Changed (application name)

- The application name and subtitle follow the thesis title: "DSS Prioritas Remediasi Kerentanan", "Aplikasi Web Berbasis Explainable AI dan CVSS v4.0" (`api_title` and `api_description`).

### Removed (expert comparison tab)

- **ui**: The "Evaluasi vs Pakar" tab on the research page is removed because the study does not involve experts. The API endpoint stays.

### Changed (sample reports)

- `sample-reports/` now holds the scan of 6 November 2026 used for the thesis session (57 SonarQube and 40 OWASP ZAP findings, 52 issues), with host names, internal IP addresses, and encrypted cookie values masked. Masking does not change the scores, classes, order, or SHAP values.
- The earlier sample reports, which produced the regression baseline, moved to `tests/golden/sample-reports/`.

### Added (CWE profile sensitivity tool)

- **tools**: `tools/cwe_profile_sensitivity/app.py` rebuilds the CWE profile table with different code-selection rules (last block, first listed, all codes) and compares the resulting DSS order on a temporary copy of the database. Nothing is stored and the system's lookup table is not changed.
- **test**: 3 tests. 231 tests in total.

### Security (login required to process findings)

- **api**: `POST /api/v1/ingest/*`, `POST /api/v1/batches`, `POST /api/v1/history/shap`, and `POST /api/v1/correlation/run` now require `dss.save_run` (Analyst, Manager, Administrator): 401 without login, 403 for other roles. They used to be public, and `POST /api/v1/history/shap` let anyone overwrite stored descriptions. Read endpoints, `POST /api/v1/correlation/preview`, stateless scoring (`/predict*`), and `POST /api/v1/sus` stay public.
- **rbac**: The description of `dss.save_run` covers uploading, scoring, and correlation. Role permissions do not change.
- **ui**: SonarQube, OWASP ZAP, and Korelasi Hybrid disable the upload and run controls and explain how to get access. Guests still see SHAP in the history; it is computed without storing.
- **test**: 7 tests. 228 tests in total.

### Fixed (SHAP for every model score)

- **api**: `POST /api/v1/batches` and `POST /api/v1/correlation/run` now compute and store SHAP for every finding scored by the model. SHAP of SAST/DAST findings used to be computed only when the history page was displayed, so single-scanner issues could reach the DSS without an explanation. Findings set to 0 by the filtering rules are skipped. The session is committed before SHAP starts: a SHAP failure keeps the scores, and the database is not locked meanwhile. `execution_duration` still measures scoring only.
- **dss**: A stored SHAP base value of 0 is reported as "explanation not available" instead of an explanation with zero values.
- Scores, priority classes, and order do not change. The request takes longer (sample reports: SonarQube 1.7 s to 13.0 s, OWASP ZAP 0.6 s to 10.0 s), but the wait moves from the history page to scoring.
- **test**: 4 tests. 221 tests in total.

### Fixed (sessions without CWE overlap)

- **ui**: The Korelasi Hybrid page can now run the evaluation when the two sessions share no CWE. The run button used to appear only when pairs existed, so single-scanner findings of such sessions could not reach the DSS from the UI although the backend supported it. If the preview request fails, the button stays hidden.
- **api**: `GET /api/v1/batches?dss=true` lists every session the DSS can prioritise, including sessions that hold only single-scanner findings. Prioritas Perbaikan and Riset DSS use it; they used to list sessions with hybrid pairs only.
- **history**: Clearing the hybrid history also deletes the single-scanner findings of the same sessions, so no partial session is left in the DSS.
- **ui**: The Korelasi Hybrid introduction no longer says that a shared CWE confirms a True Positive; it describes corroboration between scanners. The "Issue terbuka" tooltip counts pairs and single-scanner findings.
- **test**: 2 tests. 217 tests in total.

### Changed (login survives page refresh, automatic logout)

- **ui**: The login token is also kept in a browser cookie (`hast_session`, `SameSite=Strict`, `Secure` over HTTPS) that expires with the token. After a page refresh the app validates the cookie against `/api/v1/auth/me` and restores the login; an expired or rejected cookie is deleted.
- **ui**: The session ends automatically when the token expires (`HAST_JWT_EXPIRE_MINUTES`, 60 minutes in production) or when the API answers 401; the Login page then says the session has ended. Logout clears the session and deletes the cookie. The Profil page shows the minutes left.
- **test**: 6 tests (`tests/test_auth_session.py`).

### Changed (tab navigation instead of sidebar)

- **ui**: Navigation moves from the sidebar to tabs at the top of the page (`st.navigation(position="top")`). Groups with several pages (Keputusan, Scan Data, Riset & QA) open as drop-down menus. The app no longer uses the sidebar.
- **ui**: Login and logout move from the sidebar to an "Akun" popover at the top right, next to the app title. Its label shows the signed-in user and role. Hints that said "panel samping" now point to the "Akun" button.

### Added (bulk import of business impact and effort)

- **tools**: `tools/dss_followup_import/app.py` applies the business impact (C6) and remediation effort (C8) that an assessor fills in on an Excel sheet, through `PUT /api/v1/decisions/{key}` with the assessor's own login, so the audit trail names the real assessor. Only the "ditetapkan" columns are read; suggestion columns are never applied. Dry run by default; `--apply` writes.
- **test**: 1 test (only assigned columns are read; values outside 1–5 are rejected).

### Fixed (rule-to-CWE mapping and complete pairing)

- **parser**: SonarQube accessibility rule `Web:S6819` ("Prefer tag over ARIA role") was mapped to CWE-693 by the built-in fallback table. Its official SonarQube metadata is `CODE_SMELL` with no CWE. The mapping let 37 of 94 findings in the test session pass the parser as security findings, form 20 of 35 hybrid pairs, and turn six DAST header issues into hybrid issues. The entry is removed, and official rule metadata stored in the rules cache now takes precedence over stored mappings (an empty CWE list means "N/A"). The fallback table had been leaking into the cache because the cache is rewritten from the whole in-memory mapping.
- **correlation**: `preview_pairs` (thesis baseline logic, locked by the golden tests) keeps one pair per (CWE, file, endpoint). Other ZAP alerts with the same CWE on the same endpoint, or other SonarQube findings with the same CWE in the same file, were never paired and, because their CWE was in the overlap, never counted as single-scanner findings either. They disappeared from the DSS (27 findings on the old test data, for example four `Sec-Fetch-*` alerts). New `coverage_pairs` adds one partner pair for each such finding; `correlation/run` uses it.
- **test**: The golden tests compare against the frozen thesis baseline minus the 37 `Web:S6819` findings, identified by rule in the sample report; every other score stays identical. 2 new tests (official metadata overrides the stored mapping; coverage pairs include findings dropped by the baseline dedup). 208 tests in total.
- **docs**: Seven fallback mappings (S4502, S4507, S6341, S6348, S4036, S6345, php:S1135) have no official metadata in the cache and remain unverified.

### Added (black-box cases for the decision layer)

- **qa**: `frontend/components/blackbox_dss.py` adds 28 black-box cases for the DSS layer (modules A and D–H of thesis §3.6.4): authentication and role rights, single-scanner findings and issue grouping, priority classes and ordering, recommendations and SLA, follow-up and audit trail, policy settings, sensitivity, and export. Each case sends HTTP requests to the FastAPI app in-process on a temporary database and a temporary DSS config file, so running them (including from the QA page on production) never changes research data or the live policy.
- **ui**: *Pengujian Black-Box* runs the 24 original cases plus the DSS cases (52 in total) and groups them by the eight modules of §3.6.4. Cases TC-HYB-02 to TC-HYB-04 now say "terdeteksi kedua pemindai" instead of "True Positive". The case count is computed instead of hard-coded.
- **test**: `tests/test_blackbox_dss.py` runs every DSS case through the same harness (30 tests) and checks that the config path is restored.

### Changed (min-max normalization for TOPSIS)

- **dss**: TOPSIS now uses min-max normalization by default (`"normalization": "minmax"` in `dss_config`), so each criterion's range of influence on the preference equals its weight. With the classic vector normalization, a criterion whose values cluster far from zero loses most of its weight: on the 43-issue test session, severity (C1, weight 0.35) moved the preference by about 0.022, less than coverage (C5, weight 0.10). SQL injection (8.21) moves from rank 5 to rank 1 within P2. Vector normalization stays available as `normalization="vector"`.
- **api**: `POST /api/v1/dss/rank` accepts `normalization` as a what-if (rejected with `persist=true` when it differs from the configuration). Runs record `normalization` and `normalization_overridden`; the configuration hash changes.
- **dss**: Weight and escalation-rate sensitivity use the configured normalization and report it. *Sensitivitas & Evaluasi DSS* adds "TOPSIS (vektor)" to the method comparison.
- **test**: 5 tests (hand-computed min-max TOPSIS, effective weight equals nominal weight, constant column and invalid value, config default and validation, rank what-if and persistence guard).

### Changed (hybrid correlation reframed as corroboration)

- **ui**: *Analisis Riset* no longer claims a false-positive reduction. The section "Landasan Ilmiah dan Mekanisme HAST dalam Mereduksi Deteksi False Positive" assumed SAST and DAST false-positive rates of 35% and 20% and concluded an "80–88%" reduction. No data supports those rates, and the correlation matches CWE IDs only, not files to endpoints. The section now describes what the correlation does and its limits. The "Reduksi False Positive" column in the escalation simulation is removed.
- **ui**: The escalation formula on *Analisis Riset* now shows the canonical `Base + (10 − Base) × ER` instead of `min(10, Base × (1 + ER))`.
- **ui**: Model metrics on *Analisis Riset* no longer fall back to the superseded figures (accuracy 0.6707, MAE 1.0678, and so on) when no evaluation is stored. Empty cells are shown instead.
- **ui**: "Verified True Positive" / "Kerentanan Terverifikasi" on *Korelasi Hybrid* becomes "Terdeteksi Kedua Pemindai" (YA/TIDAK), with a note that CWE overlap is corroboration, not location-level verification.
- **tools**: New `tools/hybrid_verification/app.py`. `generate` writes an Excel sheet (instructions, one row per hybrid pair, summary formulas) for the researcher to judge whether each SAST file and DAST endpoint share one root cause. `summarize` reports the precision of CWE-based correlation with a Wilson 95% interval, per issue, and lists rows without a reason. Original Sonar/ZAP reports are optional enrichment (line, rule, parameter, evidence).
- **test**: 1 test (sheet roundtrip: generate, fill, summarize).

### Changed (sensitivity measured on the final DSS order)

- **dss**: Weight and escalation-rate sensitivity now compare the final order that analysts see: priority class first, then the MCDM score within the class, including analyst overrides. Before, they compared the MCDM order only, so a class change could not show up. This hid the main effect of the escalation rate: at ER 0 four hybrid issues drop from HIGH to MEDIUM (P2 → P3). The MCDM-only metrics stay in each variant with an `mcdm_` prefix, and results carry `order_basis` and `baseline_mcdm_order`.
- **dss**: The priority logic in `rank_batch` moves into helpers (`_business_impact`, `_recommend_for`, `_analyst_priority`, `_classifier`), so the work list and the sensitivity analysis apply the same rules. Classes are recomputed per variant, because rules may use `max_rank` or `min_preference`.
- **ui**: The captions on *Sensitivitas & Evaluasi DSS* explain the two column sets.
- **test**: 2 tests (final order keeps a lone P1 issue on top; an ER class change shows in the final order but not in the MCDM order).

### Changed (every finding becomes a DSS alternative)

- **dss**: The DSS now ranks every finding in a hybrid session, not only correlated pairs. Before, a finding whose CWE appeared in one scanner only never reached the priority list. On the sample session that left out 43 of 94 SonarQube and 23 of 40 ZAP findings, including the session's highest score (SQL injection, 8.21 HIGH). Issues now come from three sources: hybrid (ZAP alert + CWE, unchanged key), DAST only (ZAP alert + CWE, same key formula), and SAST only (one issue per CWE, key `CWE|__sast_only__`). Each ranked item carries `source`.
- **api**: `POST /api/v1/correlation/run` also stores unpaired findings in the same `HAST-*` batch with scanner type "Temuan Pemindai Tunggal". Their score, severity, and SHAP are copied from the original finding, the other scanner's score is 0, and they are never escalated. `records` still lists hybrid pairs only; the new `unpaired_count` gives the number of stored single-scanner findings. A run with no CWE overlap now still creates a session when single findings exist.
- **dss**: C2 now varies across issues (1 for hybrid, 0 for single-scanner). Its label changes from "Terbukti di kode dan aplikasi berjalan" to "Terdeteksi kedua pemindai", because the check is CWE co-occurrence, not location-level verification. Explanations say "hanya terdeteksi di kode/aplikasi berjalan" for single-scanner issues, and the score chain reads "Hanya terdeteksi SAST/DAST" instead of averaging with 0.
- **ui**: *Prioritas Perbaikan* shows a "Terdeteksi" fact (SAST dan DAST / SAST saja / DAST saja) on each card and in the CSV export. *Korelasi Hybrid* reports how many single-scanner findings were stored. The hybrid SHAP view excludes single-scanner rows.
- **test**: 3 tests (unpaired selection and copied scores, issue sources and keys without escalation, correlation run to priority end to end).

### Changed (log-scaled coverage criterion)

- **dss**: Coverage (C5) is now `ln(1 + n)`, where n is the number of affected files plus endpoints. Before, it was n itself. This stops an issue with many locations from dominating the TOPSIS vector normalization. On session `HAST-1795409398` the ranking does not change, and the effective weight of C5 halves (0.082 → 0.041).
- **config**: The C5 label in `dss_config.sample.json` now reads "Cakupan, ln(1 + jumlah lokasi terdampak)", so the config hash changes.
- **test**: 1 test (C5 equals `ln(1 + n)` with and without the `locations` column).

### Changed (canonical escalation formula)

- **dss**: The escalation formula is now fixed as `hybrid = base + (10 − base) × ER` for True Positive pairs (open decision K1). It was already the engine formula, so stored hybrid scores and DSS results do not change.
- **ui**: The escalation simulation tables on *Analisis Riset* and the *Simulasi* page now call `backend.dss.escalation.escalate` instead of `min(10, base × (1 + ER))`. Their numbers change, and the column header reads "ER 0.10" instead of "+10%".
- **test**: `test_hast_escalation_formula` now checks the canonical formula, including that high scores stay below 10 and keep their order.

### Changed (five-level scale for business impact and remediation effort)

- **dss**: Business impact (C6) and remediation effort (C8) now share one 1–5 ordinal scale. C6 labels cover every level (*Sangat rendah* … *Sangat tinggi*); before, only 1, 3, and 5 had labels and 2 or 4 showed no label. C8 grows from 1–3 to 1–5 with time anchors (≤ 1 hour, ≤ 1 day, ≤ 1 week, ≤ 1 month, > 1 month). The five-level pattern follows NIST SP 800-30 Rev. 1, Table H-3; the anchors are a researcher policy, not a standard.
- **api**: `PUT /api/v1/decisions/{key}` accepts `remediation_effort` 1–5 (was 1–3). The repository validates both fields against `LEVEL_MIN`/`LEVEL_MAX` in `backend/dss/recommender.py`.
- **config**: The default `remediation_effort` moves from 2 to 3 so it stays at the middle of the scale. No ranking changes when every issue uses the default, because a constant criterion does not affect TOPSIS distances.
- **test**: 1 test (both fields accept 1–5, reject 0 and 6, and every level has a label).

### Added (model context on recommendations)

- **dss**: "Rekomendasi sistem" audit events now store the model explanation snapshot (`model_context`: score origin, SHAP reason, review notes, recommended priority, run ID), both when an issue is first recorded and when its recommendation changes. Previously only decision events had it.
- **db**: Alembic revision `0005_recommendation_model_context` backfills existing recommendation events from the DSS run that produced them. The revision is idempotent, and events whose run is missing are left unchanged.
- **test**: 2 tests (new events carry the context; the migration backfills and is idempotent).

### Changed (deployment behind Nginx Proxy Manager)

- **deploy**: `docker-compose.yml` targets Nginx Proxy Manager. `api` and `ui` no longer publish host ports. They join an external Docker network (`PROXY_NETWORK`, default `proxy`) shared with the NPM container, under the aliases `hast-api` and `hast-ui`.
- **docs**: The README *Deployment* section gives the NPM *Proxy Host* settings: `hast-ui:8501` with Websockets Support, custom locations `/api` and `/sample-reports` → `hast-api:8000`, and Let's Encrypt SSL. `PUBLIC_API_BASE_URL` is set to `https://<domain>`. `PROXY_NETWORK` is documented in `.env.sample` and `docs/CONFIGURATION.md`.

### Added (automatic issue recording)

- **api**: `POST /api/v1/correlation/run` now records the new hybrid session's issues and recommendations in the DSS straight away, when the caller is logged in with the `dss.save_run` permission. The actor is stored in the audit trail.
  - The response gains a `dss` object: `{recorded, issues, run_id}`, or `{recorded: false, reason}` with `not_logged_in`, `not_permitted`, `failed` or `no_pairs`.
  - Recording runs in a savepoint, so a DSS failure never discards the correlation result.
- **ui**: The Korelasi Hybrid tab reports whether issues were recorded. The Dashboard warns when hybrid results exist but no issues are recorded yet.
- **ui**: The login/logout buttons read "Login"/"Logout" (missed by the earlier term replacement).
- **test**: 3 tests with synthetic hybrid scoring (no model artefacts needed).

### Removed (Caddy)

- **deploy**: The Caddy reverse proxy was removed (`deploy/Caddyfile` and the `caddy` service with its volumes in `docker-compose.yml`).
  - `api` and `ui` now publish ports 8000 and 8501 directly.
  - `uvicorn` no longer trusts forwarded headers (`--proxy-headers --forwarded-allow-ips "*"`).
  - `HAST_DOMAIN` is no longer used.

  There is no built-in HTTPS any more; put the stack behind the server's own reverse proxy/TLS when it is exposed to the internet.
- **frontend**: An empty `PUBLIC_API_BASE_URL` now falls back to `API_BASE_URL`. Previously an empty value produced relative sample-report links that only worked behind Caddy.

### Changed (English technical terms in the UI)

- **ui/api**: Technical terms in user-facing text now use English for familiarity:
  - navigation and accounts: Dashboard, Login/Logout, Username, Password, User, Role, Settings;
  - data and files: Upload, Download, Export, File, Database, Preview, History;
  - security: Scan/Scanner, Severity, False Positive, Audit Trail;
  - DSS workflow: Issue, Due Date, Overdue, Session.

  The review flag "Perlu dicek" is renamed **"Perlu diperiksa"** (badge, metric, filter, CSV column, and the Excel column *Perlu Diperiksa*).
- **db**: Alembic revision `0004_english_payload_keys` rewrites stored JSON that still used Indonesian keys:
  - audit-trail payloads: `konteks_model` and the keys inside it, plus `dari`/`menjadi` diffs;
  - imputation codes in saved DSS runs.

  The revision is idempotent. The legacy-key translation in `repositories/dss.py` was removed, so stored data and code now use English keys only.

  Sentences stay in Indonesian. Code comments and docstrings, page URL paths (`?dasbor`, `/riwayat`, …), widget keys and the `ISU-` issue code are unchanged.
- **api**: The Excel decision export columns are renamed accordingly (`Issue`, `Overdue`, `Due Date (SLA)`, `Session Terakhir`). The research class distribution rows use the key `Severity Level`; the legacy key `Tingkat Keparahan` is still accepted on input.

### Fixed (DSS review)

- **ui**: The follow-up form on *Prioritas Perbaikan* now sends only the fields the user's role may change. Developers no longer get a 403 when updating progress, and saving a status no longer turns an unassessed business impact or effort into an explicit "Sedang". Both fields gain a "Belum dinilai" option.
- **dss**: A stored SLA due date now tightens when a re-rank escalates the recommendation. It is never loosened, and never changed when an analyst set the due date or priority, or when the issue is closed.
- **api**: `POST /api/v1/dss/rank` rejects `persist=true` combined with what-if overrides (`weights`, `escalation_rate`, or a `method` that differs from the config), so simulations cannot replace stored recommendations.
- **dss**: "Business impact not assessed" is no longer shown when the value comes from an `asset_criticality` config rule.
- **test**: 6 new tests in `tests/test_dss_api.py`.

### Added (dashboard)

- **ui**: New default page **Dasbor**:
  - KPI tiles: open, P1 open, overdue, due soon, unassigned, closed, agreement with recommendation, plus a "Perlu dicek" warning;
  - charts: open issues by priority × status, severity of the latest scan per scanner, top CWE, workload per owner, High + Critical trend across sessions;
  - an upcoming-deadline table.

  Every chart has a "Lihat data" table view.
- **api**: `GET /api/v1/dashboard` (read-only summary). Aggregation is pure logic in `backend/dss/dashboard.py`; per-batch statistics come from `history_repo.batch_stats`.
- **test**: `tests/test_dashboard.py` (4 tests).

### Changed (code language standard)

- **code**: All code comments and docstrings were rewritten in standard Indonesian. Docstrings use `Parameter:` / `Mengembalikan:` sections; tool metadata is kept as is.
- **code**: All identifiers are now in English:
  - training-script variables (`accuracy_value`, `confusion_matrix_values`, …) and `get_mode`;
  - 20 black-box test function names (TC codes preserved);
  - internal data keys (`model_context`, `score_origin`, `model_reason`, `review_notes`, `recommended_priority`, `from`/`to`).

  Audit events stored with the old keys were normalised on read until revision `0004_english_payload_keys` rewrote them (see below).
- **fix**: The regex docstring in `sonar_cwe_mapper` is now a raw string, removing a pre-existing `SyntaxWarning`.

### Added (SHAP in the DSS)

- **dss**: `backend/dss/explain.py` adds the following per issue:
  - a score chain (SAST, DAST → average → escalation → hybrid);
  - a SHAP text-factor summary (labelled as explaining the model's combined-text prediction, not the hybrid score);
  - a one-line model reason;
  - heuristic "Perlu dicek" flags (near a severity boundary, weak text evidence, or no explanation), configurable in `dss_config.review`.
- **dss**: Decision audit events store a server-side snapshot of the model context at decision time. The Excel export gains the columns *Asal Skor*, *Alasan Model (SHAP)*, and *Perlu Dicek*.
- **frontend**: *Asal skor* tab, "Perlu dicek" badge, metric and filter, and a "considerations" box before the follow-up form. Model context is shown in the decision history.
- **test**: 13 explanation tests (146 tests in total).

### Added (roles)

- **auth**: Role-based access control with five roles: Administrator, Manajer Keamanan, Analis Keamanan, Pengembang, and Auditor.
  - Roles and permissions are defined in one place (`backend/core/roles.py`) and enforced per endpoint.
  - Decision updates are checked field by field.
  - New endpoints: `GET /api/v1/roles` and `PATCH /api/v1/users/{username}`.
  - The system always keeps at least one active admin, and users cannot deactivate themselves.
  - The bootstrap account is now an Administrator.
- **frontend**: User management shows an editable role dropdown per user, a role dropdown in the create form, and a role/permission table. Controls across pages follow the logged-in user's permissions.
- **test**: 17 RBAC tests (133 tests in total).

### Changed (practical DSS)

- **dss**: The decision unit is now an **issue**: one OWASP ZAP alert type + CWE, with all affected endpoints and source files as evidence, and a stable `ISU-XXXXXX` code. Pairs are no longer the unit (35 pairs → 8 issues in the sample session).
- **dss**: P1–P4 priority tiers are now produced by rules. These rules can consider analyst-assessed business impact. MCDM only orders issues within a tier, so the list order and the recommended action can no longer contradict each other.
- **dss**: Plain-language explanations that cite only the factors that actually distinguish an issue from the others.
- **dss**: Removed the path-pattern asset criticality rules from the sample config; they demoted every finding under a `docs-assets/` folder. SLA starting values are 7/30/90 days/none, labelled as starting points.
- **dss**: The agreement metric now counts "follow recommendation" as agreement.
- **frontend**: A new landing page, *Prioritas Perbaikan*, is the work queue: issue cards with fix guidance (ZAP solution), affected locations, inline follow-up (status, owner, due date, business impact, effort, priority override), and history. *Rekomendasi Keputusan* and *Log Keputusan* are replaced by this page and by a read-only *Riwayat Keputusan*. *Bobot Kriteria* became *Pengaturan Prioritas* (rules + SLA, with weights and AHP under advanced settings). MCDM details are shown only in research mode.
- **backend**: Alembic revision `0003_issue_decisions` adds `title` and `owner` to `dss_decisions`.
- **test**: 116 tests in total, including new tests for issue grouping, priority ordering, business-impact escalation, honest explanations, priority overrides, and the agreement metric.

Overhaul into a **Decision Support System (DSS)**. Architecture and configuration: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md). A golden regression test guarantees scores identical to the thesis baseline.

### Added (DSS overhaul)

- **dss**: Pure decision layer `backend/dss/`:
  - MCDM ranking (TOPSIS, SAW, WP) over criteria built from stored hybrid pairs: hybrid score, True Positive status, CWE exploitability and impact (CVSS 4.0 metrics from the CWE lookup table), prevalence, asset criticality, and remediation effort;
  - AHP weighting with consistency ratio check and group aggregation;
  - ordered recommendation rules with policy-based SLA (null by default);
  - per-criterion explanations;
  - weight and escalation-rate sensitivity analysis;
  - evaluation metrics (Spearman, Kendall, Precision@k, agreement rate, Kendall's W).
- **dss**: Persistence of every ranking run (method, weights, weighting source, config hash, ER, model version) in `dss_runs`, analyst decisions in `dss_decisions`, and an append-only audit trail in `dss_decision_events`. Re-ranking never overwrites analyst decisions.
- **backend**: FastAPI app factory with lifespan, domain routers under `/api/v1` (ingest, batches, history, correlation, research, SUS, auth, dss, decisions), batch endpoints replacing per-finding UI requests, and Excel export of the decision log.
- **backend**: SQLAlchemy 2.0 models and Alembic migrations. Revision `0001` adopts existing baseline-schema databases idempotently without data changes; `0002` adds DSS tables and structured `scan_history` columns (`mitigation_text`, `sast_score`, `dast_score`, `is_true_positive`, `decision_key`, `model_version`, ...). SQLite runs in WAL mode.
- **backend**: Centralised settings (`pydantic-settings`, `HAST_*` variables), Argon2 password hashing, and JWT login with `analyst` / `manager` roles. The first manager account is bootstrapped from the environment.
- **frontend**: Multipage navigation, sidebar login, and the pages *Rekomendasi Keputusan*, *Log Keputusan*, *Bobot Kriteria*, *Pengguna*, and the dev page *Sensitivitas & Evaluasi DSS*.
- **ops**:
  - `pyproject.toml` + `uv.lock` (exact versions; scikit-learn 1.9.1 to keep the pickled artifacts loadable);
  - Dockerfile, docker-compose (API, UI, Caddy HTTPS), and systemd units;
  - Gitea CI (`uv lock --check` + pytest) and a manual deploy workflow;
  - SQLite online backup tool with retention;
  - `.env.sample`.
- **tools**: Golden baseline generator (`tools/regression`), offline DSS evaluation CLI (`tools/dss_evaluation`), and DSS ranking latency benchmark.
- **test**:
  - golden regression (94 SAST, 20 DAST, 35 hybrid pairs identical to the thesis baseline);
  - DSS unit tests with independently computed reference values;
  - DSS/decision/auth API tests;
  - baseline-schema database adoption test;
  - backup tool test.

  Total 109 tests. Tests that need the gitignored model artifacts are skipped automatically when the artifacts are absent.

### Changed (DSS overhaul)

- **frontend**: The UI is now a thin API client. `frontend/utils/database.py` was removed, so no SQLite access remains in `frontend/`. Report parsing, CWE resolution, batch scoring, hybrid correlation, and SHAP persistence moved to the backend. All API calls now use timeouts.
- **frontend**: Deleting history and listing SUS responses (personal data) now require login.
- **backend**: `sonar_cwe_mapper` moved to `backend/services/parsers/` (logic unchanged).
- **ai-model**: The training pipeline writes research metrics through the backend repository.
- **tests**: The API test client uses an isolated temporary database instead of `database/database.db`. Baseline test names and assertions are preserved.
- **ops**: `app.sh.sample` uses `uv` and no longer enables `--reload` unless `HAST_DEV=1`. `requirements.txt` is now exported from `uv.lock`.

### Fixed (DSS overhaul)

- The dev black-box page no longer writes and deletes test rows in the research database; DB scenarios run against a temporary database.
- Hybrid results now persist the individual SAST/DAST scores and the True Positive flag (previously lost after display).

### Added (thesis prototype baseline, 2026-11-13)

- **ai-model**: Initial release of the core AI vulnerability quantification engine powered by **Random Forest Regressor** trained on empirical NVD CVSS v4.0 vulnerability records.
- **ai-model**: Automated 4-stage data lifecycle and training pipeline orchestrator (`pipeline_engine.py`) integrating raw NVD JSON extraction (`dataset_collector.py`), CWE lookup table profiling (`cwe_profiler.py`), 100% population model training (`train_production_model.py`), and system summary manifest synchronization (`update_system_summary()`).
- **ai-model**: Automated TF-IDF text feature extraction pipeline with configurable vocabulary size (`max_features: 5000`) and 5-fold cross-validation / 80:20 train-test split evaluation metrics (MAE, RMSE, $R^2$, Accuracy, Precision, Recall, F1-Score).
- **ai-model**: Centralized SQLite database schema initialization and persistence layer for research dataset metadata, CVSS v4.0 severity distribution, and model validation evaluation metrics.
- **backend**: High-performance RESTful API service powered by **FastAPI** (`backend/api.py`) exposing endpoints for single vulnerability prediction (`POST /predict`), hybrid correlation prediction (`POST /predict/hybrid`), SHAP token attribution (`POST /predict/shap`), sample security reports (`GET /sample-reports/{filename}`), and live server summary metadata (`GET /system_summary.json`).
- **backend**: Explainable AI (XAI) engine (`backend/engine.py`) powered by SHAP (`TreeExplainer`) calculating additive feature attributions (`Base Score`, `SHAP Base Value`, `Total SHAP Positive`, `Total SHAP Negative`, and `SHAP Predicted Score`) with absent vocabulary bias mitigation.
- **backend**: Intelligent scope pre-filtering Gatekeeper (`backend/config/excluded_domains.json`) to automatically filter out third-party/out-of-scope domain noise.
- **frontend**: Decoupled, modular **Streamlit** dashboard architecture (`frontend/app.py`) organized across 6 dedicated tabs:
  - **Tab 1 (SAST)**: SonarQube JSON analysis, batch vulnerability scoring, and CWE enrichment.
  - **Tab 2 (DAST)**: OWASP ZAP JSON ingestion and network/application layer vulnerability parsing.
  - **Tab 3 (Hybrid)**: Automated CWE ID-based correlation matching, True Positive identification using Left-Base strategy, and dynamic priority escalation scoring.
  - **Tab 4 (SHAP Visual)**: Dedicated XAI transparency charts, feature importance rankings, and synchronized Beeswarm distribution plots (`px.strip`).
  - **Tab 5 (Analisis)**: Empirical research evaluation answering RQ1 (ML model performance & CVSS v4.0 alignment) and RQ2 (SHAP explainability & NLP feature importance).
  - **Tab 6 (Simulasi)**: Real-time interactive model simulation, custom CVE scenario testing, and live SHAP contribution breakdown.
- **frontend**: Historical session management with SQLite persistence, search and severity filtering, interactive deletion modals, and standardized RFC 4180 CSV report export with embedded SHAP quantification metrics.
- **frontend**: Multi-tier dynamic SonarQube rules to MITRE CWE mapping engine (`frontend/utils/sonar_cwe_mapper.py`) with hierarchical rule key lookup, tag parsing, regex heuristics, and priority weighting.
- **tools**: Automated SonarQube rules to CWE converter utility (`tools/convert_sonar_to_cwe/app.py`) for rule parsing and cache generation.
- **ci/cd**: Automated remote deployment workflow using Gitea Actions (`.gitea/workflows/deploy.yaml`) featuring Appleboy SSH execution and systemd service management.
- **test**: Comprehensive automated Pytest test suite covering 51 unit, integration, and black-box verification scenarios (`tests/`).
