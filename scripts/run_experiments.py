#!/usr/bin/env python3
"""Jalankan suite eksperimen DES-16 vs DES-X20 dan tulis results/experiments.json."""

from __future__ import annotations

import json
import random
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from des_mod import metrics  # noqa: E402
from des_mod.tables import EXTRA_SHIFTS_20  # noqa: E402

SEED = 20261227
SAMPLES = {
    "sac": 200,
    "key_sensitivity": 200,
    "complementation": 200,
    "timing_blocks": 1000,
}


def build_experiments() -> dict:
    """Susun seluruh hasil eksperimen secara deterministik."""
    rng = random.Random(SEED)

    return {
        "meta": {
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "seed": SEED,
            "samples": dict(SAMPLES),
            "des_rounds": 16,
            "modified_rounds": 20,
            "extra_shifts": list(EXTRA_SHIFTS_20),
            "notes": (
                "Nominal tidak sama dengan efektif: DES 56 bit nominal (~55 bit efektif); "
                "DES-X20+ 184 bit nominal (K, K1, K2 @ 64 bit) dengan estimasi efektif ~120 bit "
                "(perkiraan literatur untuk DES-X, bukan bukti untuk varian ini). Varian modifikasi ini bersifat edukatif/"
                "eksperimen, BUKAN untuk produksi. Metrik SAC dan sensitivitas kunci adalah "
                "statistik empiris dengan sampel terbatas, bukan klaim keamanan formal. "
                "Varian modifikasi disebut DES-X20+: (1) DES-X murni dengan whitening XOR "
                "mempertahankan sifat komplementasi (E(~K,~P) == ~E(K,P)); varian ini "
                "menambahkan round constants 48-bit pada subkey, RK_i' = (RK_i + RC_i) mod "
                "2^48 dengan RC_i = sha256('DES-X20-ROUND-i')[:6], sehingga komplementasi "
                "terputus (terukur 0/200). (2) Whitening key mixing W1 = K1 XOR K2, W2 = K2 "
                "adalah reparameterisasi bijektif DES-X sehingga K1 dan K2 keduanya "
                "berdifusi melalui DES (~50%); tanpa mixing ini K2 hanya mengubah 1 bit "
                "ciphertext (1.5625%). (3) Flip bit K memakai bit efektif non-parity (8 bit "
                "parity diabaikan DES). (4) DES klasik 16 putaran tidak memakai round "
                "constants dan tetap memenuhi komplementasi 200/200."
            ),
        },
        "regression": metrics.regression(),
        "roundtrip": metrics.roundtrip(rng),
        "key_space": metrics.key_space(),
        "complementation": metrics.complementation(rng, trials=SAMPLES["complementation"]),
        "weak_key": metrics.weak_key_check(rng),
        "sac_vs_rounds": metrics.sac_vs_rounds(rng, samples=SAMPLES["sac"]),
        "key_sensitivity": metrics.key_sensitivity(rng, trials=SAMPLES["key_sensitivity"]),
        "timing": metrics.timing(rng, blocks=SAMPLES["timing_blocks"], repeats=9),
    }


def validate(data: dict) -> None:
    """Validasi ringan skema dan kewarasan angka hasil eksperimen."""
    required = [
        "meta",
        "regression",
        "roundtrip",
        "key_space",
        "complementation",
        "weak_key",
        "sac_vs_rounds",
        "key_sensitivity",
        "timing",
    ]
    for key in required:
        assert key in data, f"Missing section: {key}"
    assert data["regression"]["pass"] is True
    assert all(item["pass"] for item in data["roundtrip"])
    assert data["complementation"]["des16"]["rate"] == 1.0
    # DES-X20+ memakai round constants pada subkey sehingga memutus komplementasi
    assert data["complementation"]["desx20"]["rate"] == 0.0
    for variant in ("des16", "desx20"):
        block = data["complementation"][variant]
        assert block["rate"] == block["matches"] / block["trials"]
    assert data["weak_key"]["all_modified_rejected"] is True
    assert all(c["des16_involution_or_pair"] for c in data["weak_key"]["checked"])
    assert len(data["sac_vs_rounds"]) == 9
    for item in data["sac_vs_rounds"]:
        assert 0.0 <= item["mean_hamming"] <= 64.0
    for item in data["key_sensitivity"]:
        assert 40.0 <= item["mean_percent"] <= 60.0, item


def main() -> int:
    data = build_experiments()
    validate(data)
    out_dir = PROJECT_ROOT / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "experiments.json"
    out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {out_path}")
    print(f"regression: {data['regression']['actual_cipher_hex']} pass={data['regression']['pass']}")
    print(f"complementation des16={data['complementation']['des16']['rate']} desx20={data['complementation']['desx20']['rate']}")
    print(f"weak keys rejected: {data['weak_key']['all_modified_rejected']} ({len(data['weak_key']['checked'])} checked)")
    for item in data["sac_vs_rounds"]:
        print(f"SAC rounds={item['rounds']:2d} mean={item['mean_hamming']:.2f}")
    for item in data["key_sensitivity"]:
        print(f"key sensitivity {item['target']}: {item['mean_percent']:.2f}%")
    for item in data["timing"]:
        print(f"timing {item['variant']}: {item['blocks_per_sec']:.1f} blk/s rel={item['relative']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
