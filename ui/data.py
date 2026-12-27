"""Membaca dan memformat hasil eksperimen untuk dashboard DES Lab.

Semua angka di dashboard berasal dari ``results/experiments.json``; tidak ada
angka cadangan di kode. Bila berkas hilang atau rusak, pemanggil menerima pesan
kesalahan yang ramah.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_PATH = PROJECT_ROOT / "results" / "experiments.json"

REQUIRED_KEYS = (
    "meta",
    "regression",
    "roundtrip",
    "complementation",
    "weak_key",
    "sac_vs_rounds",
    "key_sensitivity",
    "timing",
    "key_space",
)

_BULAN = (
    "Januari",
    "Februari",
    "Maret",
    "April",
    "Mei",
    "Juni",
    "Juli",
    "Agustus",
    "September",
    "Oktober",
    "November",
    "Desember",
)

_WIB = timezone(timedelta(hours=7))


class ExperimentsError(Exception):
    """Berkas hasil eksperimen tidak ada, rusak, atau tidak lengkap."""


def load_experiments() -> tuple[dict[str, Any], str | None]:
    """Kembalikan ``(data, error)``; salah satu bernilai None."""
    try:
        raw = RESULTS_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
    except FileNotFoundError:
        return {}, (
            "Berkas results/experiments.json tidak ditemukan. "
            "Bangkitkan ulang dengan `python scripts/run_experiments.py`."
        )
    except (OSError, ValueError):
        return {}, (
            "Berkas results/experiments.json tidak dapat dibaca atau rusak. "
            "Bangkitkan ulang dengan `python scripts/run_experiments.py`."
        )
    if not isinstance(data, dict) or any(k not in data for k in REQUIRED_KEYS):
        return {}, (
            "Isi results/experiments.json tidak lengkap. "
            "Bangkitkan ulang dengan `python scripts/run_experiments.py`."
        )
    return data, None


# --------------------------------------------------------------------------
# Format angka gaya Indonesia
# --------------------------------------------------------------------------


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def fmt_int(value: Any) -> str:
    return f"{int(round(_num(value))):,}".replace(",", ".")


def fmt_dec(value: Any, digits: int) -> str:
    text = f"{_num(value):,.{digits}f}"
    return text.replace(",", "_").replace(".", ",").replace("_", ".")


def fmt_auto(value: Any) -> str:
    n = _num(value)
    if abs(n - round(n)) < 1e-9:
        return fmt_int(n)
    text = f"{n:,.2f}".rstrip("0").rstrip(".")
    return text.replace(",", "_").replace(".", ",").replace("_", ".")


def fmt_pct(value: Any) -> str:
    return fmt_auto(value) + "%"


def fmt_rate(rate: Any) -> str:
    return fmt_auto(_num(rate) * 100) + "%"


def fmt_rel(value: Any) -> str:
    return fmt_dec(value, 2) + "\u00d7"


def format_date(iso: Any) -> str:
    """Format waktu ISO menjadi '27 Desember 2026 pukul 13.01' (WIB)."""
    if not iso:
        return ""
    try:
        dt = datetime.fromisoformat(str(iso))
    except ValueError:
        return str(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_WIB)
    dt = dt.astimezone(_WIB)
    return f"{dt.day} {_BULAN[dt.month - 1]} {dt.year} pukul {dt.hour:02d}.{dt.minute:02d}"
