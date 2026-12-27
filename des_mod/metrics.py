"""Fungsi-fungsi metrik eksperimen untuk DES klasik dan DES-X20."""

from __future__ import annotations

import random
import statistics
import time
from typing import Any, Callable

from .core import DES, default_shifts
from .tables import (
    EXTRA_SHIFTS_20,
    SHIFTS_20,
    SHIFTS_24,
    STANDARD_SHIFTS_16,
)
from .variant import (
    DESX,
    SEMI_WEAK_KEYS,
    SEMI_WEAK_PAIRS,
    WEAK_KEYS,
    WeakKeyError,
    check_key,
    derive_keys_from_master,
    is_semi_weak_key,
    is_weak_key,
)

REGRESSION_PLAINTEXT = b"COMPUTER"
REGRESSION_KEY_HEX = "133457799BBCDFF1"
REGRESSION_EXPECTED_HEX = "56f1d5c852af813f"

SAC_ROUNDS: list[int] = [4, 6, 8, 10, 12, 14, 16, 20, 24]

# Posisi bit efektif kunci DES (non-parity): bit 0 = MSB; parity di bit ke-7 tiap byte
NON_PARITY_BIT_POSITIONS_64: list[int] = [
    b for b in range(64) if b % 8 != 7
]


def hamming_distance(a: bytes, b: bytes) -> int:
    """Jarak Hamming (jumlah bit berbeda) antara dua bytes sama panjang."""
    if len(a) != len(b):
        raise ValueError("Panjang harus sama")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def flip_bit(data: bytes, bit_index: int) -> bytes:
    """Balik satu bit pada ``data``; ``bit_index`` 0 = MSB."""
    x = int.from_bytes(data, "big") ^ (1 << (len(data) * 8 - 1 - bit_index))
    return x.to_bytes(len(data), "big")


def random_valid_key(rng: random.Random) -> bytes:
    """Kunci DES acak yang bukan weak/semi-weak."""
    while True:
        k = rng.randbytes(8)
        if not is_weak_key(k) and not is_semi_weak_key(k):
            return k


def regression() -> dict[str, Any]:
    """Uji regresi terhadap vektor slide."""
    key = bytes.fromhex(REGRESSION_KEY_HEX)
    actual = DES(key).encrypt_block(REGRESSION_PLAINTEXT).hex()
    return {
        "plaintext": REGRESSION_PLAINTEXT.decode("ascii"),
        "key_hex": REGRESSION_KEY_HEX.upper(),
        "expected_cipher_hex": REGRESSION_EXPECTED_HEX,
        "actual_cipher_hex": actual,
        "pass": actual == REGRESSION_EXPECTED_HEX,
    }


def roundtrip(rng: random.Random, blocks: int = 8) -> list[dict[str, Any]]:
    """Uji round-trip enkripsi-dekripsi untuk des16, des20, desx20."""
    results: list[dict[str, Any]] = []
    plaintexts = [rng.randbytes(8) for _ in range(blocks)]

    def check_des(rounds: int) -> bool:
        key = random_valid_key(rng)
        cipher = DES(key, rounds=rounds)
        return all(cipher.decrypt_block(cipher.encrypt_block(p)) == p for p in plaintexts)

    results.append({"variant": "des16", "pass": check_des(16)})
    results.append({"variant": "des20", "pass": check_des(20)})

    k = random_valid_key(rng)
    k1 = rng.randbytes(8)
    k2 = rng.randbytes(8)
    desx = DESX(k, k1, k2, rounds=20)
    ok = all(desx.decrypt_block(desx.encrypt_block(p)) == p for p in plaintexts)
    results.append({"variant": "desx20", "pass": ok})
    return results


def key_space() -> list[dict[str, Any]]:
    """Estimasi nominal vs efektif ruang kunci."""
    return [
        {
            "variant": "DES-16",
            "nominal_bits": 56,
            "effective_estimate_bits": 55,
            "note": "efektif ~55 bit karena faktor 2 komplementasi",
        },
        {
            "variant": "DES-X20",
            "nominal_bits": 184,
            "effective_estimate_bits": 120,
            "note": (
                "estimasi literatur ~120 bit untuk DES-X (perkiraan indikatif untuk "
                "DES-X20+, bukan bukti untuk varian ini); 184 bit nominal BUKAN "
                "berarti keamanan 184-bit"
            ),
        },
    ]


def complementation(rng: random.Random, trials: int = 200) -> dict[str, Any]:
    """Uji sifat komplementasi DES-16 dan ketiadaannya pada DES-X20."""
    des_matches = 0
    for _ in range(trials):
        key = rng.randbytes(8)
        pt = rng.randbytes(8)
        nkey = bytes(b ^ 0xFF for b in key)
        npt = bytes(b ^ 0xFF for b in pt)
        left = DES(nkey).encrypt_block(npt)
        right = bytes(b ^ 0xFF for b in DES(key).encrypt_block(pt))
        if left == right:
            des_matches += 1

    x_matches = 0
    for _ in range(trials):
        k = random_valid_key(rng)
        k1 = rng.randbytes(8)
        if k1 == bytes(8):
            k1 = bytes([1]) + bytes(7)
        k2 = rng.randbytes(8)
        pt = rng.randbytes(8)
        nk = bytes(b ^ 0xFF for b in k)
        npt = bytes(b ^ 0xFF for b in pt)
        # Hanya K yang dikomplemen; K1, K2 tetap.
        # DES-X murni (XOR whitening) mempertahankan komplementasi, tetapi round
        # constants pada subkey di DES-X20+ memutusnya -> diharapkan 0/200 cocok.
        left = DESX(nk, k1, k2, rounds=20).encrypt_block(npt)
        right = bytes(b ^ 0xFF for b in DESX(k, k1, k2, rounds=20).encrypt_block(pt))
        if left == right:
            x_matches += 1

    return {
        "des16": {
            "trials": trials,
            "matches": des_matches,
            "rate": des_matches / trials,
        },
        "desx20": {
            "trials": trials,
            "matches": x_matches,
            "rate": x_matches / trials,
        },
    }


def weak_key_check(rng: random.Random) -> dict[str, Any]:
    """Verifikasi properti weak/semi-weak DES-16 dan penolakannya pada DESX-20."""
    probes = [rng.randbytes(8) for _ in range(4)]
    pair_map: dict[str, list[str]] = {}
    for a, b in SEMI_WEAK_PAIRS:
        pair_map.setdefault(a, []).append(b)
        pair_map.setdefault(b, []).append(a)

    checked: list[dict[str, Any]] = []
    entries = [(hex_str, "weak") for hex_str in WEAK_KEYS] + [
        (hex_str, "semi-weak") for hex_str in SEMI_WEAK_KEYS
    ]
    for hex_str, label in entries:
        key = bytes.fromhex(hex_str)
        des16 = DES(key, rounds=16)
        # DES-16 klasik menerima kunci ini; check_key justru menandainya (raise)
        try:
            check_key(key)
            flagged = False
        except WeakKeyError:
            flagged = True
        accepted = flagged
        if label == "weak":
            property_ok = accepted and all(
                des16.encrypt_block(des16.encrypt_block(p)) == p for p in probes
            )
        else:
            partners = pair_map.get(hex_str, [])
            property_ok = accepted and bool(partners) and all(
                DES(bytes.fromhex(partner)).encrypt_block(p) == des16.decrypt_block(p)
                and des16.encrypt_block(p) == DES(bytes.fromhex(partner)).decrypt_block(p)
                for partner in partners
                for p in probes
            )
        try:
            DESX(key, rng.randbytes(8), rng.randbytes(8), rounds=20)
            rejected = False
        except WeakKeyError:
            rejected = True
        checked.append(
            {
                "hex": hex_str,
                "label": label,
                "des16_involution_or_pair": bool(property_ok),
                "modified_rejected": rejected,
            }
        )
    return {
        "checked": checked,
        "all_modified_rejected": all(c["modified_rejected"] for c in checked),
    }


def sac_vs_rounds(rng: random.Random, samples: int = 200) -> list[dict[str, Any]]:
    """Rata-rata jarak Hamming ciphertext saat 1 bit plaintext dibalik, per jumlah putaran."""
    results: list[dict[str, Any]] = []
    for rounds in SAC_ROUNDS:
        shifts = default_shifts(rounds)
        key = random_valid_key(rng)
        cipher = DES(key, rounds=rounds, shifts=shifts)
        distances: list[int] = []
        for _ in range(samples):
            pt = rng.randbytes(8)
            pt2 = flip_bit(pt, rng.randrange(64))
            c1 = cipher.encrypt_block(pt)
            c2 = cipher.encrypt_block(pt2)
            distances.append(hamming_distance(c1, c2))
        results.append(
            {
                "rounds": rounds,
                "mean_hamming": statistics.fmean(distances),
                "std": statistics.pstdev(distances) if len(distances) > 1 else 0.0,
                "ideal": 32.0,
                "samples": samples,
            }
        )
    return results


def key_sensitivity(rng: random.Random, trials: int = 200) -> list[dict[str, Any]]:
    """Sensitivitas ciphertext DES-X20+ terhadap perubahan 1 bit pada K, K1, K2.

    Karena whitening mixing W1 = K1 XOR K2 dan W2 = K2, ketiga target berdifusi
    melalui DES dan diharapkan ~50% bit ciphertext berubah.
    """
    results: list[dict[str, Any]] = []
    for target in ("K", "K1", "K2"):
        distances: list[int] = []
        for _ in range(trials):
            master = rng.randbytes(16).hex()
            k, k1, k2 = derive_keys_from_master(master)
            # Pastikan K valid (bukan weak/semi-weak)
            attempts = 0
            while is_weak_key(k) or is_semi_weak_key(k):
                master = rng.randbytes(16).hex()
                k, k1, k2 = derive_keys_from_master(master)
                attempts += 1
                if attempts > 100:
                    raise RuntimeError("Gagal mendapatkan kunci valid")
            pt = rng.randbytes(8)

            if target == "K":
                # Bit parity diabaikan DES, jadi balik bit efektif (non-parity)
                bit_pos = rng.choice(NON_PARITY_BIT_POSITIONS_64)
                nk = flip_bit(k, bit_pos)
                while is_weak_key(nk) or is_semi_weak_key(nk):
                    bit_pos = rng.choice(NON_PARITY_BIT_POSITIONS_64)
                    nk = flip_bit(k, bit_pos)
                c1 = DESX(k, k1, k2, rounds=20).encrypt_block(pt)
                c2 = DESX(nk, k1, k2, rounds=20).encrypt_block(pt)
            elif target == "K1":
                nk1 = flip_bit(k1, rng.randrange(64))
                c1 = DESX(k, k1, k2, rounds=20).encrypt_block(pt)
                c2 = DESX(k, nk1, k2, rounds=20).encrypt_block(pt)
            else:
                nk2 = flip_bit(k2, rng.randrange(64))
                c1 = DESX(k, k1, k2, rounds=20).encrypt_block(pt)
                c2 = DESX(k, k1, nk2, rounds=20).encrypt_block(pt)
            distances.append(hamming_distance(c1, c2))

        mean_h = statistics.fmean(distances)
        results.append(
            {
                "target": target,
                "mean_hamming": mean_h,
                "mean_percent": mean_h / 64.0 * 100.0,
                "ideal_percent": 50.0,
                "trials": trials,
            }
        )
    return results


def timing(
    rng: random.Random, blocks: int = 1000, repeats: int = 5
) -> list[dict[str, Any]]:
    """Ukur waktu enkripsi blok untuk DES-16, DES-20, dan DES-X20."""
    plaintexts = [rng.randbytes(8) for _ in range(blocks)]
    k_des = random_valid_key(rng)
    k1 = rng.randbytes(8)
    k2 = rng.randbytes(8)

    des16 = DES(k_des, rounds=16, shifts=STANDARD_SHIFTS_16)
    des20 = DES(k_des, rounds=20, shifts=SHIFTS_20)
    desx20 = DESX(k_des, k1, k2, rounds=20, shifts=SHIFTS_20)

    variants: list[tuple[str, Callable[[bytes], bytes], float]] = [
        ("DES-16", des16.encrypt_block, float("inf")),
        ("DES-20", des20.encrypt_block, float("inf")),
        ("DES-X20", desx20.encrypt_block, float("inf")),
    ]

    # Warm-up semua varian
    for _, encrypt, _ in variants:
        for p in plaintexts[:200]:
            encrypt(p)

    # Ukur bergantian (urutan dibalik tiap repetisi) agar drift CPU tidak bias
    best: dict[str, float] = {name: float("inf") for name, _, _ in variants}
    for rep in range(repeats):
        order = variants if rep % 2 == 0 else list(reversed(variants))
        for name, encrypt, _ in order:
            start = time.perf_counter()
            for p in plaintexts:
                encrypt(p)
            elapsed = time.perf_counter() - start
            if elapsed < best[name]:
                best[name] = elapsed

    t16 = best["DES-16"]
    t20 = best["DES-20"]
    tx = best["DES-X20"]

    def entry(name: str, elapsed: float, base: float) -> dict[str, Any]:
        bps = blocks / elapsed if elapsed > 0 else 0.0
        base_bps = blocks / base
        return {
            "variant": name,
            "blocks": blocks,
            "seconds": elapsed,
            "blocks_per_sec": bps,
            "relative": base_bps / bps,
        }

    return [
        entry("DES-16", t16, t16),
        entry("DES-20", t20, t16),
        entry("DES-X20", tx, t16),
    ]


__all__ = [
    "SAC_ROUNDS",
    "EXTRA_SHIFTS_20",
    "SHIFTS_24",
    "STANDARD_SHIFTS_16",
    "hamming_distance",
    "flip_bit",
    "random_valid_key",
    "regression",
    "roundtrip",
    "key_space",
    "complementation",
    "weak_key_check",
    "sac_vs_rounds",
    "key_sensitivity",
    "timing",
]
