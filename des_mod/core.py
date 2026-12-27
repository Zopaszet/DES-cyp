"""Implementasi inti algoritma DES dengan jumlah putaran dan jadwal shift yang dapat dikonfigurasi."""

from __future__ import annotations

import hashlib
from typing import Iterable, Sequence

from .tables import (
    E,
    EXTRA_SHIFTS_20,
    EXTRA_SHIFTS_24,
    IP,
    IP_INV,
    P,
    PC1,
    PC2,
    S_BOXES,
    SHIFTS_20,
    SHIFTS_24,
    STANDARD_SHIFTS_16,
)


def _permute(value: int, table: Sequence[int], in_bits: int) -> int:
    """Terapkan permutasi berbasis tabel 1-indexed pada integer ``in_bits`` bit."""
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def bytes_to_int(data: bytes) -> int:
    """Konversi bytes big-endian ke integer."""
    return int.from_bytes(data, "big")


def int_to_bytes(value: int, length: int) -> bytes:
    """Konversi integer ke bytes big-endian sepanjang ``length``."""
    return value.to_bytes(length, "big")


def _rotl28(value: int, count: int) -> int:
    count %= 28
    return ((value << count) | (value >> (28 - count))) & 0x0FFFFFFF


def _f_function(right: int, subkey: int) -> int:
    """Fungsi F Feistel: ekspansi E, XOR subkunci, 8 S-box, lalu permutasi P."""
    expanded = _permute(right, E, 32)
    x = expanded ^ subkey
    out = 0
    for i in range(8):
        six = (x >> (42 - 6 * i)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 0x01)
        col = (six >> 1) & 0x0F
        out = (out << 4) | S_BOXES[i][row][col]
    return _permute(out, P, 32)


def round_constant(index: int) -> int:
    """Round constant 48-bit deterministik untuk putaran ke-``index`` (mulai 1).

    ``RC_i = int.from_bytes(sha256(f"DES-X20-ROUND-{i}".encode()).digest()[:6], "big")``
    """
    if index < 1:
        raise ValueError("index putaran dimulai dari 1")
    digest = hashlib.sha256(f"DES-X20-ROUND-{index}".encode("ascii")).digest()
    return int.from_bytes(digest[:6], "big")


def default_shifts(rounds: int) -> list[int]:
    """Jadwal shift default untuk jumlah putaran tertentu.

    - <= 16: prefix dari STANDARD_SHIFTS_16
    - 17..20: STANDARD + prefix EXTRA_SHIFTS_20
    - 21..24: STANDARD + EXTRA_SHIFTS_24 prefix
    - > 24: lanjut berputar dengan shift 2
    """
    if rounds <= 0:
        raise ValueError("rounds harus positif")
    if rounds <= 16:
        return STANDARD_SHIFTS_16[:rounds]
    if rounds <= 20:
        return STANDARD_SHIFTS_16 + EXTRA_SHIFTS_20[: rounds - 16]
    if rounds <= 24:
        return STANDARD_SHIFTS_16 + EXTRA_SHIFTS_24[: rounds - 16]
    shifts = STANDARD_SHIFTS_16 + EXTRA_SHIFTS_24
    shifts += [2] * (rounds - 24)
    return shifts


class DES:
    """DES dengan jumlah putaran dan jadwal rotasi kunci yang dapat dikonfigurasi."""

    def __init__(
        self,
        key: bytes,
        rounds: int = 16,
        shifts: Sequence[int] | None = None,
        use_round_constants: bool = False,
    ) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != 8:
            raise ValueError("Kunci DES harus 8 byte")
        if rounds <= 0:
            raise ValueError("rounds harus positif")
        self.key: bytes = bytes(key)
        self.rounds: int = rounds
        self.use_round_constants: bool = bool(use_round_constants)
        if shifts is None:
            shifts = default_shifts(rounds)
        if len(shifts) != rounds:
            raise ValueError("Panjang shifts harus sama dengan rounds")
        if any(s < 0 for s in shifts):
            raise ValueError("Shift tidak boleh negatif")
        self.shifts: list[int] = list(shifts)
        self.round_keys: list[int] = self._key_schedule()
        self._dec_keys: list[int] = list(reversed(self.round_keys))
        self.cumulative_offsets: list[int] = self._cumulative_offsets()

    def _cumulative_offsets(self) -> list[int]:
        """Offset rotasi kumulatif C/D mod 28 untuk setiap putaran."""
        offset = 0
        offsets = []
        for s in self.shifts:
            offset = (offset + s) % 28
            offsets.append(offset)
        return offsets

    def _key_schedule(self) -> list[int]:
        """Hasilkan daftar subkunci 48-bit.

        Jika ``use_round_constants`` aktif (varian DES-X20+), setiap subkunci
        ke-i ditambah round constant 48-bit: ``RK_i' = (RK_i + RC_i) mod 2^48``
        dengan ``RC_i = int.from_bytes(sha256(f"DES-X20-ROUND-{i}")[:6], "big")``.
        DES klasik (default) tidak memakai round constants.
        """
        key_int = bytes_to_int(self.key)
        pc1 = _permute(key_int, PC1, 64)
        c = (pc1 >> 28) & 0x0FFFFFFF
        d = pc1 & 0x0FFFFFFF
        subkeys: list[int] = []
        for index, s in enumerate(self.shifts, start=1):
            c = _rotl28(c, s)
            d = _rotl28(d, s)
            cd = (c << 28) | d
            subkey = _permute(cd, PC2, 56)
            if self.use_round_constants:
                subkey = (subkey + round_constant(index)) & 0xFFFFFFFFFFFF
            subkeys.append(subkey)
        return subkeys

    def _crypt_block_with_states(
        self, block: bytes, decrypt: bool = False
    ) -> tuple[bytes, list[tuple[int, int]]]:
        """Enkripsi/dekripsi satu blok dan kembalikan state (L,R) tiap putaran."""
        if len(block) != 8:
            raise ValueError("Blok harus 8 byte")
        x = _permute(bytes_to_int(block), IP, 64)
        left = (x >> 32) & 0xFFFFFFFF
        right = x & 0xFFFFFFFF
        states: list[tuple[int, int]] = [(left, right)]
        keys = list(reversed(self.round_keys)) if decrypt else self.round_keys
        for subkey in keys:
            left, right = right, left ^ _f_function(right, subkey)
            states.append((left, right))
        # Preoutput: R16 || L16
        preoutput = (right << 32) | left
        out_int = _permute(preoutput, IP_INV, 64)
        return int_to_bytes(out_int, 8), states

    def _crypt_block(self, block: bytes, decrypt: bool = False) -> bytes:
        """Enkripsi/dekripsi satu blok tanpa merekam state (jalur cepat)."""
        if len(block) != 8:
            raise ValueError("Blok harus 8 byte")
        x = _permute(bytes_to_int(block), IP, 64)
        left = (x >> 32) & 0xFFFFFFFF
        right = x & 0xFFFFFFFF
        keys = self._dec_keys if decrypt else self.round_keys
        for subkey in keys:
            left, right = right, left ^ _f_function(right, subkey)
        out_int = _permute((right << 32) | left, IP_INV, 64)
        return out_int.to_bytes(8, "big")

    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Enkripsi satu blok plaintext 8 byte."""
        return self._crypt_block(bytes(plaintext), decrypt=False)

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        """Dekripsi satu blok ciphertext 8 byte."""
        return self._crypt_block(bytes(ciphertext), decrypt=True)

    def encrypt_block_with_trace(
        self, plaintext: bytes
    ) -> tuple[bytes, list[dict[str, int | str]]]:
        """Enkripsi satu blok dan kembalikan trace state tiap putaran (round 0..rounds)."""
        cipher, states = self._crypt_block_with_states(bytes(plaintext), decrypt=False)
        trace = [
            {"round": i, "l_hex": f"{l:08x}", "r_hex": f"{r:08x}"}
            for i, (l, r) in enumerate(states)
        ]
        return cipher, trace

    def has_duplicate_round_keys(self) -> bool:
        """True jika terdapat subkunci duplikat dalam jadwal kunci."""
        return len(set(self.round_keys)) != len(self.round_keys)


def encrypt_ecb(des: DES, data: bytes) -> bytes:
    """Enkripsi ECB untuk data kelipatan 8 byte."""
    if len(data) % 8 != 0:
        raise ValueError("Panjang data harus kelipatan 8 byte")
    return b"".join(des.encrypt_block(data[i : i + 8]) for i in range(0, len(data), 8))


def decrypt_ecb(des: DES, data: bytes) -> bytes:
    """Dekripsi ECB untuk data kelipatan 8 byte."""
    if len(data) % 8 != 0:
        raise ValueError("Panjang data harus kelipatan 8 byte")
    return b"".join(des.decrypt_block(data[i : i + 8]) for i in range(0, len(data), 8))


def assert_unique_round_keys(
    key: bytes, rounds: int, shifts: Sequence[int] | None = None
) -> DES:
    """Bangun DES dan pastikan tidak ada round key duplikat."""
    des = DES(key, rounds=rounds, shifts=shifts)
    assert len(set(des.round_keys)) == rounds, "Round key duplikat terdeteksi"
    return des


def offsets_unique(shifts: Iterable[int]) -> bool:
    """Cek apakah offset kumulatif mod 28 unik."""
    offset = 0
    seen: set[int] = set()
    for s in shifts:
        offset = (offset + s) % 28
        if offset in seen:
            return False
        seen.add(offset)
    return True
