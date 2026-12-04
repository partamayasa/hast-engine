"""Lokasi keluaran bersama untuk semua tools.

Setiap tool menyimpan hasilnya di ``tools/data/YYYY-MM-DD-<nama tool>/``. Nama berkas di dalamnya diawali
jam ``HHMMSS_`` agar menjalankan tool yang sama dua kali dalam sehari tidak menimpa hasil sebelumnya
(misalnya lembar verifikasi yang sudah diisi manual). ``tools/data/`` diabaikan git.

Pemakaian dari ``tools/<nama>/app.py``::

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from output_paths import output_file
    out = output_file("dss_evaluation", "evaluation.json")
"""
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"


def output_dir(tool_name: str, when: datetime | None = None) -> Path:
    """``tools/data/YYYY-MM-DD-<tool_name>/``; dibuat bila belum ada."""
    when = when or datetime.now()
    folder = DATA_DIR / f"{when:%Y-%m-%d}-{tool_name}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def output_file(tool_name: str, file_name: str, when: datetime | None = None) -> Path:
    """``tools/data/YYYY-MM-DD-<tool_name>/HHMMSS_<file_name>``."""
    when = when or datetime.now()
    return output_dir(tool_name, when) / f"{when:%H%M%S}_{file_name}"
