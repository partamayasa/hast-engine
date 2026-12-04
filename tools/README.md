# Tools: Utilitas Operasional, Evaluasi, dan Visualisasi Riset

Direktori `tools/` memuat skrip mandiri di luar alur aplikasi utama. Skrip ini dipakai untuk operasional (cadangan basis data), evaluasi penelitian (latensi, evaluasi DSS terhadap pakar, regresi emas), pemetaan aturan SonarQube ke CWE, dan visualisasi model. Jalankan semua perintah dari akar repositori.

Semua keluaran tools disimpan di `tools/data/YYYY-MM-DD-<nama tool>/`, dengan nama berkas diawali jam `HHMMSS_` agar tidak saling menimpa. Lokasi lain dapat dipilih lewat `--out`/`-o`. Pengecualian: `golden_baseline/app.py` tetap menulis `tests/golden/baseline_predictions.json` karena berkas itu dipakai tes.

---

## 1. Struktur Direktori

```text
tools/
├── backup_db/app.py             # Cadangan daring basis data SQLite + retensi
├── benchmark_latency/
│   ├── app.py                   # Latensi /predict dan /predict/hybrid (pengukuran yang dikutip di naskah)
│   └── dss_rank.py              # Latensi ranking DSS (POST /api/v1/dss/rank, tanpa menyimpan)
├── convert_sonar_to_cwe/app.py  # Memperkaya laporan SonarQube dengan CWE ID lewat SonarQube Web API
├── cwe_profile_sensitivity/app.py # Pengaruh aturan pemilihan kode CWE (profil C3/C4) terhadap urutan DSS
├── directory_tree/app.py        # Pohon struktur direktori proyek
├── dss_evaluation/app.py        # Evaluasi offline ranking DSS terhadap ranking pakar
├── dss_followup_import/app.py   # Menerapkan C6/C8 yang ditetapkan penilai dari lembar Excel ke DSS via API
├── golden_baseline/app.py       # Membangkitkan baseline emas (salinan BEKU logika baseline tesis)
├── hybrid_verification/app.py   # Lembar verifikasi pasangan hybrid oleh peneliti + presisi korelasi CWE
├── model_visualization/         # Diagram evaluasi model Random Forest (lihat README di dalamnya)
├── multi_case_test/app.py       # Uji multi kasus K-01–K-05: reproduksibilitas, reduksi, sensitivitas
├── recompute_shap/app.py        # Hitung ulang SHAP lama dari teks tanpa blok [MITIGATION]
├── output_paths.py              # Lokasi keluaran bersama: data/YYYY-MM-DD-<nama tool>/HHMMSS_<berkas>
└── data/                        # Keluaran semua tools (diabaikan git)
```

---

## 2. Deskripsi dan Cara Menjalankan

### A. Cadangan basis data (`backup_db/app.py`)
Cadangan konsisten memakai API backup SQLite, sehingga aman dijalankan saat backend berjalan (mode WAL). Hanya memakai pustaka standar.
```bash
uv run python tools/backup_db/app.py                          # database/database.db -> tools/data/YYYY-MM-DD-backup_db/
uv run python tools/backup_db/app.py --keep 14                # simpan 14 cadangan otomatis terbaru
uv run python tools/backup_db/app.py --db path/to.db --out path/to/dir
```
Dapat dijadwalkan dengan cron atau Task Scheduler, misalnya setiap hari.

### B. Latensi inferensi (`benchmark_latency/`)
- **`app.py`** mengirim permintaan HTTP ke `/predict` dan `/predict/hybrid`, lalu mencatat waktu respons. Skrip ini mereproduksi pengukuran yang dikutip di naskah tesis, sehingga alamatnya sengaja tidak diubah (`http://localhost:8000`).
- **`dss_rank.py`** mengukur `POST /api/v1/dss/rank` tanpa menyimpan run.

Backend harus sudah berjalan di port 8000.
```bash
uv run python tools/benchmark_latency/app.py
uv run python tools/benchmark_latency/dss_rank.py --batch-id <HAST-...> --runs 20 --method TOPSIS
```
Catatan: di Windows, `localhost` dapat menambah jeda resolusi nama di setiap permintaan. Gunakan `127.0.0.1`.

### C. Pengayaan laporan SonarQube dengan CWE (`convert_sonar_to_cwe/app.py`)
Membaca laporan SonarQube JSON dan mencari CWE ID setiap aturan melalui SonarQube Web API. Hasil pencarian disimpan sebagai tembolok dinamis di `frontend/config/sonar_rules_cache.json`. Keluarannya adalah laporan baru yang sudah diperkaya (`<nama>-with-cwe.json`). Host dan token dibaca dari `.env` (`SONAR_HOST_URL`, `SONAR_TOKEN`) atau dari argumen.
```bash
uv run python tools/convert_sonar_to_cwe/app.py -i scan-cli-sonar-report.json
uv run python tools/convert_sonar_to_cwe/app.py -i input.json -o output-with-cwe.json --token <TOKEN>
```

### D. Evaluasi DSS terhadap pakar (`dss_evaluation/app.py`)
Membandingkan ranking DSS yang tersimpan (`dss_runs`) dengan satu atau lebih ranking pakar. Metrik yang dihitung: Spearman, Kendall, Precision@k, dan Kendall's W bila pakarnya lebih dari satu. Ranking pakar berupa CSV berkolom `key_id`, diurutkan dari prioritas tertinggi. Skrip ini tidak menghasilkan angka tanpa ranking pakar yang nyata.
```bash
uv run python tools/dss_evaluation/app.py --list-runs
uv run python tools/dss_evaluation/app.py --run-id <uuid> --expert pakar1.csv --expert pakar2.csv --k 10
uv run python tools/dss_evaluation/app.py --run-id <uuid> --expert pakar1.csv 
```

### E. Baseline regresi emas (`golden_baseline/app.py`)
Salinan **beku** logika baseline tesis (parsing, pemasangan hybrid, skoring) yang menghasilkan `tests/golden/baseline_predictions.json`. Jangan "memodernkan" berkas ini, karena tujuannya mencatat cara angka baseline tesis dihasilkan.
```bash
uv run python tools/golden_baseline/app.py
```

### F. Pohon struktur proyek (`directory_tree/app.py`)
Menghasilkan pohon direktori tanpa cache, virtualenv, dan berkas sementara. Hasilnya disimpan ke `tools/data/YYYY-MM-DD-directory_tree/`.
```bash
uv run python tools/directory_tree/app.py            # menu interaktif
uv run python tools/directory_tree/app.py -m 2       # mode standar naskah: root + level 1 + level 2
uv run python tools/directory_tree/app.py -d 3 -f    # kedalaman 3, folder saja
```

### G. Visualisasi model (`model_visualization/`)
Matriks konfusi 5×5, *feature importance* SHAP top-20, *beeswarm plot*, dan distribusi dataset NVD. Rinciannya ada di [model_visualization/README.md](model_visualization/README.md).
```bash
uv run python tools/model_visualization/app.py --all
```

### Verifikasi korelasi hybrid (`hybrid_verification/app.py`)
Korelasi hybrid memasangkan setiap temuan SonarQube dengan setiap alert OWASP ZAP ber-CWE sama tanpa mencocokkan berkas dengan endpoint. Alat ini membuat lembar periksa Excel agar peneliti menilai setiap pasangan (Ya, Tidak, atau Tidak pasti satu akar masalah), lalu menghitung presisi korelasi berbasis CWE beserta selang Wilson 95%. Penilaian ini adalah pemeriksaan peneliti, bukan penilaian pakar.
```bash
uv run python tools/hybrid_verification/app.py generate --batch-id HAST-1795409398
uv run python tools/hybrid_verification/app.py generate --batch-id HAST-1795409398 --sonar-report sonar.json --zap-report zap.json
uv run python tools/hybrid_verification/app.py summarize tools/data/<YYYY-MM-DD>-hybrid_verification/<HHMMSS>_hybrid_verification_HAST-1795409398.xlsx
```
Laporan asli bersifat opsional; bila diberikan, lembar diperkaya dengan nomor baris, aturan Sonar, parameter, dan bukti ZAP. Temuan pemindai tunggal tidak ikut diverifikasi karena tidak berpasangan.

### Sensitivitas profil CWE (`cwe_profile_sensitivity/app.py`)
`dataset_collector.py` menyimpan satu kode CWE per entri NVD (kode pertama pada blok kelemahan terakhir), padahal banyak entri memuat lebih dari satu kode. Alat ini membangun ulang tabel acuan profil CWE dengan tiga aturan (`last` = aturan sistem, `first` = kode yang pertama tercantum, `all` = seluruh kode), lalu membandingkan urutan DSS yang dihasilkan. Basis data sumber hanya dibaca: perhitungan berjalan pada salinan sementara, run tidak disimpan, dan tabel acuan sistem tidak diubah.
```bash
uv run python tools/cwe_profile_sensitivity/app.py --batch-id HAST-1795423044
uv run python tools/cwe_profile_sensitivity/app.py --batch-id HAST-1795423044 --db salinan.db
```
Memerlukan berkas feed NVD (`ai_model/data/nvdcve/`), `cve_cvss4_dataset.csv`, dan `cwe_cvss4_lookup_table.csv`. Aturan `last` harus menghasilkan urutan yang sama dengan sistem; bila tidak, alat menampilkan peringatan.

### Impor penetapan C6 dan C8 (`dss_followup_import/app.py`)
Menerapkan dampak bisnis (C6) dan upaya perbaikan (C7) yang ditetapkan penilai pada lembar Excel (sheet `Isu`, kolom `C6 ditetapkan`, `C7 ditetapkan` (lembar lama: `C8 ditetapkan`), `decision_key`) ke DSS melalui `PUT /api/v1/decisions/{key}`. Kolom usulan tidak pernah dibaca. Perubahan dikirim dengan akun penilai, sehingga jejak audit mencatat penilai yang sebenarnya. Tanpa `--apply`, alat hanya menampilkan perubahan (uji coba).
```bash
uv run python tools/dss_followup_import/app.py tools/data/penetapan_c6_c8_HAST-1795423044.xlsx --username <akun>
uv run python tools/dss_followup_import/app.py tools/data/penetapan_c6_c8_HAST-1795423044.xlsx --username <akun> --apply
```

### Uji multi kasus (`multi_case_test/app.py`)
Menjalankan pipeline hybrid dan DSS untuk setiap kasus (subfolder berisi `sonarqube_report.json` dan `owasp_zap_report.json`) beberapa kali, lalu meringkas reproduksibilitas, reduksi temuan menjadi isu, korelasi dengan skor tunggal, dan sensitivitas bobot. Setiap ulangan berjalan pada proses dan basis data sementara yang terpisah. Laporan pindaian asli tidak disalin ke repo; arahkan `--reports-dir` ke folder laporan.
```bash
uv run python tools/multi_case_test/app.py --reports-dir <folder-laporan>                 # semua kasus, 5 ulangan
uv run python tools/multi_case_test/app.py --reports-dir <folder-laporan> --cases K-01 K-02 --repeats 3
```

### Hitung ulang SHAP (`recompute_shap/app.py`)
Menghitung ulang penjelasan SHAP yang tersimpan agar menjelaskan teks yang sama dengan teks yang diberi skor (tanpa blok `[MITIGATION]`). Skor, kelas keparahan, dan urutan tidak berubah. Tanpa `--apply`, alat hanya menampilkan perubahan; buat cadangan basis data (`backup_db`) sebelum `--apply`.
```bash
uv run python tools/recompute_shap/app.py --batch DAST-1795409250
uv run python tools/recompute_shap/app.py --apply
```
