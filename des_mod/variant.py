"""Varian modifikasi DES-X20: key whitening DES-X, 20 putaran, penolakan weak/semi-weak key."""

from __future__ import annotations

import hashlib
from typing import Sequence

from .core import DES, default_shifts
from .tables import PC1, SHIFTS_20, SHIFTS_24, STANDARD_SHIFTS_16


class WeakKeyError(ValueError):
    """Dilempar saat kunci K termasuk weak key atau semi-weak key DES."""


# Empat weak key DES (urutan dengan parity ganjil kanonik)
WEAK_KEYS: tuple[str, ...] = (
    "0101010101010101",
    "fefefefefefefefe",
    "e0e0e0e0f1f1f1f1",
    "1f1f1f1f0e0e0e0e",
)

# Dua belas semi-weak key DES (6 pasang)
SEMI_WEAK_KEYS: tuple[str, ...] = (
    "01fe01fe01fe01fe",
    "fe01fe01fe01fe01",
    "1fe01fe00ef10ef1",
    "e01fe01ff10ef10e",
    "01e001e001f101f1",
    "e001e001f101f101",
    "1ffe1ffe0efe0efe",
    "fe1ffe1ffe0efe0e",
    "011f011f010e010e",
    "1f011f010e010e01",
    "e0fee0fef1fef1fe",
    "fee0fee0fef1fef1",
)

# Pasangan semi-weak (K1, K2) dengan E_K1 == D_K2
SEMI_WEAK_PAIRS: tuple[tuple[str, str], ...] = (
    ("01fe01fe01fe01fe", "fe01fe01fe01fe01"),
    ("1fe01fe00ef10ef1", "e01fe01ff10ef10e"),
    ("01e001e001f101f1", "e001e001f101f101"),
    ("1ffe1ffe0efe0efe", "fe1ffe1ffe0efe0e"),
    ("011f011f010e010e", "1f011f010e010e01"),
    ("e0fee0fef1fef1fe", "fee0fee0fef1fef1"),
)

_ALL0 = 0x0000000
_ALL1 = 0x0FFFFFFF
_ALT0 = 0x5555555
_ALT1 = 0x0AAAAAAA


def _key_to_bytes(key: bytes | bytearray | str) -> bytes:
    """Normalisasi kunci 64-bit menjadi bytes 8 byte."""
    if isinstance(key, str):
        if len(key) == 16:
            try:
                key = bytes.fromhex(key)
            except ValueError as exc:
                raise ValueError("Kunci hex tidak valid") from exc
        else:
            key = key.encode("utf-8")
    if not isinstance(key, (bytes, bytearray)) or len(key) != 8:
        raise ValueError("Kunci harus 8 byte (atau 16 karakter hex)")
    return bytes(key)


def _split_cd(key: bytes) -> tuple[int, int]:
    """Ambil pasangan (C, D) 28-bit setelah PC-1."""
    x = int.from_bytes(key, "big")
    cd = 0
    for pos in PC1:
        cd = (cd << 1) | ((x >> (64 - pos)) & 1)
    return (cd >> 28) & 0x0FFFFFFF, cd & 0x0FFFFFFF


def is_weak_key(key: bytes | str) -> bool:
    """True jika kunci termasuk weak key DES (C dan D masing-masing konstan)."""
    c, d = _split_cd(_key_to_bytes(key))
    return c in (_ALL0, _ALL1) and d in (_ALL0, _ALL1)


_PERIODIC_HALVES = (_ALL0, _ALL1, _ALT0, _ALT1)
_CONSTANT_HALVES = (_ALL0, _ALL1)


def is_semi_weak_key(key: bytes | str) -> bool:
    """True jika kunci termasuk semi-weak key DES.

    Semi-weak terjadi bila C dan D masing-masing berperiode <= 2 (konstan atau
    selang-seling), minimal satu half selang-seling, sehingga ada kunci lain K2
    dengan E_K1(P) == D_K2(P) untuk semua P.
    """
    c, d = _split_cd(_key_to_bytes(key))
    if c not in _PERIODIC_HALVES or d not in _PERIODIC_HALVES:
        return False
    return not (c in _CONSTANT_HALVES and d in _CONSTANT_HALVES)


def check_key(key: bytes | str) -> bool:
    """Validasi kunci K.

    Mengembalikan True jika kunci bukan weak/semi-weak. Melempar
    ``WeakKeyError`` jika kunci weak atau semi-weak.
    """
    data = _key_to_bytes(key)
    if is_weak_key(data):
        raise WeakKeyError("Kunci K termasuk weak key DES; ditolak oleh varian modifikasi.")
    if is_semi_weak_key(data):
        raise WeakKeyError(
            "Kunci K termasuk semi-weak key DES; ditolak oleh varian modifikasi."
        )
    return True


def derive_keys_from_master(master: bytes | str) -> tuple[bytes, bytes, bytes]:
    """Turunkan (K, K1, K2) secara deterministik dari master key.

    ``digest = sha256(master).digest()``; 24 byte pertama dipecah 8/8/8.
    """
    if isinstance(master, str):
        master_bytes = master.encode("utf-8")
    elif isinstance(master, (bytes, bytearray)):
        master_bytes = bytes(master)
    else:
        raise ValueError("master harus bytes atau str")
    digest = hashlib.sha256(master_bytes).digest()
    return digest[0:8], digest[8:16], digest[16:24]


class DESX:
    """DES-X20+ : DES-X termodifikasi: 20 putaran, round constants, whitening mixing.

    Rumus:
    - ``W1 = K1 XOR K2``, ``W2 = K2``
    - Enkripsi: ``C = DES_RC_K(P XOR W1) XOR W2``
    - Dekripsi: ``P = DES_RC_K^{-1}(C XOR W2) XOR W1``

    ``DES_RC_K`` adalah DES dengan ``rounds`` putaran, jadwal shift varian, dan
    round constants pada subkey (``RK_i' = (RK_i + RC_i) mod 2^48``), yang
    memutus sifat komplementasi DES-X murni. Kunci K weak/semi-weak ditolak.
    """

    def __init__(
        self,
        k: bytes,
        k1: bytes,
        k2: bytes,
        rounds: int = 20,
        shifts: Sequence[int] | None = None,
    ) -> None:
        k = _key_to_bytes(k)
        k1 = _key_to_bytes(k1)
        k2 = _key_to_bytes(k2)
        check_key(k)
        if rounds <= 0:
            raise ValueError("rounds harus positif")
        self.k: bytes = k
        self.k1: bytes = k1
        self.k2: bytes = k2
        self.rounds: int = rounds
        if shifts is None:
            shifts = default_shifts(rounds)
        if len(shifts) != rounds:
            raise ValueError("Panjang shifts harus sama dengan rounds")
        self.shifts: list[int] = list(shifts)
        # Whitening key mixing: W1 = K1 XOR K2, W2 = K2 (reparameterisasi bijektif
        # DES-X; membuat K1 dan K2 keduanya berdifusi melalui DES).
        w1 = bytes(a ^ b for a, b in zip(k1, k2))
        self.w1: bytes = w1
        self.w2: bytes = k2
        self.des: DES = DES(
            k, rounds=rounds, shifts=self.shifts, use_round_constants=True
        )
        self.round_keys: list[int] = self.des.round_keys
        self._w1_int: int = int.from_bytes(w1, "big")
        self._w2_int: int = int.from_bytes(k2, "big")

    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Enkripsi satu blok 8 byte: C = DES_RC_K(P XOR W1) XOR W2."""
        if len(plaintext) != 8:
            raise ValueError("Blok harus 8 byte")
        pre = int.from_bytes(plaintext, "big") ^ self._w1_int
        mid = self.des.encrypt_block(pre.to_bytes(8, "big"))
        post = int.from_bytes(mid, "big") ^ self._w2_int
        return post.to_bytes(8, "big")

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        """Dekripsi satu blok 8 byte: P = DES_RC_K^{-1}(C XOR W2) XOR W1."""
        if len(ciphertext) != 8:
            raise ValueError("Blok harus 8 byte")
        mid = (int.from_bytes(ciphertext, "big") ^ self._w2_int).to_bytes(8, "big")
        pre = self.des.decrypt_block(mid)
        return (int.from_bytes(pre, "big") ^ self._w1_int).to_bytes(8, "big")

    def encrypt_block_with_trace(
        self, plaintext: bytes
    ) -> tuple[bytes, str, str, list[dict[str, int | str]]]:
        """Enkripsi satu blok dengan trace state DES.

        Mengembalikan ``(cipher, pre_whitening_hex, post_whitening_hex, trace)``
        dengan ``pre_whitening_hex = P XOR W1`` dan ``post_whitening_hex`` = ciphertext
        blok tersebut (= ``mid XOR W2``); round 0 trace = state setelah pre-whitening.
        """
        if len(plaintext) != 8:
            raise ValueError("Blok harus 8 byte")
        pre_int = int.from_bytes(plaintext, "big") ^ self._w1_int
        pre = pre_int.to_bytes(8, "big")
        mid, trace = self.des.encrypt_block_with_trace(pre)
        post = (int.from_bytes(mid, "big") ^ self._w2_int).to_bytes(8, "big")
        return post, pre.hex(), post.hex(), trace

    @staticmethod
    def _pad(data: bytes) -> bytes:
        pad_len = 8 - (len(data) % 8)
        return data + bytes([pad_len]) * pad_len

    @staticmethod
    def _unpad(data: bytes) -> bytes | None:
        if not data or len(data) % 8 != 0:
            return None
        pad_len = data[-1]
        if pad_len < 1 or pad_len > 8:
            return None
        if data[-pad_len:] != bytes([pad_len]) * pad_len:
            return None
        return data[:-pad_len]

    def encrypt_bytes(self, data: bytes) -> bytes:
        """Enkripsi multi-blok dengan PKCS#7 padding."""
        padded = self._pad(data)
        return b"".join(
            self.encrypt_block(padded[i : i + 8]) for i in range(0, len(padded), 8)
        )

    def decrypt_bytes(self, data: bytes) -> bytes:
        """Dekripsi multi-blok dan lepas PKCS#7 padding.

        Melempar ValueError jika padding tidak valid.
        """
        if len(data) == 0 or len(data) % 8 != 0:
            raise ValueError("Ciphertext harus kelipatan 8 byte")
        raw = b"".join(
            self.decrypt_block(data[i : i + 8]) for i in range(0, len(data), 8)
        )
        unpadded = self._unpad(raw)
        if unpadded is None:
            raise ValueError("Padding PKCS#7 tidak valid")
        return unpadded


__all__ = [
    "DESX",
    "WeakKeyError",
    "WEAK_KEYS",
    "SEMI_WEAK_KEYS",
    "SEMI_WEAK_PAIRS",
    "is_weak_key",
    "is_semi_weak_key",
    "check_key",
    "derive_keys_from_master",
    "STANDARD_SHIFTS_16",
    "SHIFTS_20",
    "SHIFTS_24",
]
