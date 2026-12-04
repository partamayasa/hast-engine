"""
Menghitung ulang penjelasan SHAP tersimpan agar menjelaskan teks yang sama dengan teks yang diberi skor.

Penjelasan lama untuk temuan OWASP ZAP tunggal dihitung dari deskripsi beserta blok saran perbaikan
("[MITIGATION]: ..."), padahal skor temuan dihitung dari deskripsi saja. Akibatnya prediksi pada penjelasan
(mis. 7,73) tidak sama dengan skor temuan (8,21), dan kata dari saran perbaikan muncul sebagai kata penurun.
Alat ini hanya mengubah kolom SHAP; skor, kelas keparahan, keputusan, dan urutan tidak berubah.

Tanpa --apply alat hanya menampilkan perubahan (uji coba). Buat cadangan basis data sebelum --apply
(tools/backup_db/app.py).

Pemakaian:
    uv run python tools/recompute_shap/app.py                      # uji coba, semua batch
    uv run python tools/recompute_shap/app.py --batch DAST-1795409250
    uv run python tools/recompute_shap/app.py --apply
"""
import argparse
import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from backend import model_loader  # noqa: E402
from backend.db.session import session_scope  # noqa: E402
from backend.repositories import history as history_repo  # noqa: E402
from backend.services import scoring  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--batch", action="append", help="Batch yang diproses (boleh berulang); bawaan semua batch.")
    ap.add_argument("--apply", action="store_true", help="Simpan hasil; tanpa opsi ini hanya uji coba.")
    args = ap.parse_args()

    model_loader.init_models()
    with session_scope() as s:
        batches = args.batch or [b["batch_id"] for b in history_repo.list_batches(s)]
        rows = [r for b in batches for r in history_repo.list_batch(s, b)]
        updates, report = scoring.recompute_shap_updates(rows)
        print(f"Baris diperiksa: {len(rows)} di {len(batches)} batch; berubah: {len(updates)}")
        for r in report:
            print(f"  [{r['batch_id']}] {r['key_id'][:48]:48s} skor {r['predicted_score']:5.2f} | prediksi SHAP "
                  f"{r['old_shap_predicted']} -> {r['new_shap_predicted']} | bukti kata "
                  f"{r['old_text_evidence']:.2f} -> {r['new_text_evidence']:.2f}")
        if args.apply and updates:
            n = history_repo.update_shap_fields(s, updates)
            print(f"Disimpan: {n} baris.")
        elif updates:
            print("Uji coba: tidak ada yang disimpan. Jalankan ulang dengan --apply setelah membuat cadangan.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
