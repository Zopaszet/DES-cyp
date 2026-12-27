"""Logika enkripsi/dekripsi DES Lab yang dipanggil langsung di proses Python.

Aturan yang dipakai:
- DES-16 / DES-20 memakai kunci teks bebas tepat 8 byte UTF-8 (karakter apa saja);
  DES-20 menolak weak/semi-weak key.
- DES-X20 memakai master key teks bebas yang diturunkan menjadi K, K1, K2 (SHA-256).
- Plaintext teks UTF-8: bila panjang byte bukan kelipatan 8 diberi padding PKCS#7;
  bila sudah kelipatan 8 tidak diberi padding.
- Dekripsi: lepas PKCS#7 bila valid, selain itu coba baca UTF-8 mentah;
  plaintext_hex selalu berisi byte mentah hasil dekripsi.
"""

from __future__ import annotations

from typing import Any

from des_mod.core import DES
from des_mod.tables import SHIFTS_20, STANDARD_SHIFTS_16
from des_mod.variant import (
    DESX,
    WeakKeyError,
    check_key,
    derive_keys_from_master,
    is_semi_weak_key,
    is_weak_key,
)

WEAK_KEY_MESSAGE = (
    "Kunci K termasuk weak/semi-weak key DES; ditolak oleh varian modifikasi."
)

VARIANTS: dict[str, dict[str, Any]] = {
    "des16": {
        "label": "DES-16",
        "keyMode": "text",
        "keyDefault": "kunci-16",
        "keyLabel": "Kunci (8 byte)",
        "keyHelp": "Teks bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol); bit parity diabaikan.",
        "desc": "DES klasik, 16 putaran, kunci 56 bit.",
        "rounds": 16,
        "shifts": STANDARD_SHIFTS_16,
        "is_desx": False,
    },
    "des20": {
        "label": "DES-20",
        "keyMode": "text",
        "keyDefault": "kunci-16",
        "keyLabel": "Kunci (8 byte)",
        "keyHelp": "Teks bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol); bit parity diabaikan.",
        "desc": "DES dengan 20 putaran dan pergeseran kunci tambahan.",
        "rounds": 20,
        "shifts": SHIFTS_20,
        "is_desx": False,
    },
    "desx20": {
        "label": "DES-X20",
        "keyMode": "master",
        "keyDefault": "des-x20-demo",
        "keyLabel": "Master key",
        "keyHelp": "Teks bebas yang diturunkan menjadi K, K1, dan K2.",
        "desc": "DES-20 dengan whitening kunci K1 dan K2.",
        "rounds": 20,
        "shifts": SHIFTS_20,
        "is_desx": True,
    },
}


class ToolError(Exception):
    """Kesalahan input yang ditampilkan sebagai pesan ramah di halaman tool."""

    def __init__(self, title: str, message: str) -> None:
        super().__init__(message)
        self.title = title
        self.message = message


def _error(title: str, message: str) -> dict[str, Any]:
    return {"ok": False, "title": title, "message": message}


def _parse_text_key(value: str, label: str) -> bytes:
    text = value if isinstance(value, str) else ""
    if text == "":
        raise ToolError("Kunci tidak valid", f"{label} tidak boleh kosong.")
    data = text.encode("utf-8")
    if len(data) != 8:
        raise ToolError(
            "Kunci tidak valid",
            f"{label} harus tepat 8 byte UTF-8 (saat ini {len(data)} byte).",
        )
    return data


def _key_status(
    *,
    variant: str,
    nbytes: int,
    byte_limit: int | None,
    status: str,
    strength: str | None,
    valid: bool,
    tone: str,
    label: str,
    message: str,
) -> dict[str, Any]:
    count = f"{nbytes} / {byte_limit} byte" if byte_limit is not None else f"{nbytes} byte"
    return {
        "variant": variant,
        "bytes": nbytes,
        "byte_limit": byte_limit,
        "count": count,
        "status": status,
        "strength": strength,
        "valid": valid,
        "tone": tone,
        "label": label,
        "message": message,
    }


def _text_key_feedback(variant: str, data: bytes) -> dict[str, Any]:
    spec = VARIANTS[variant]
    nbytes = len(data)
    base: dict[str, Any] = {"variant": variant, "nbytes": nbytes, "byte_limit": 8}
    if nbytes == 0:
        return _key_status(
            **base, status="empty", strength=None, valid=False, tone="muted",
            label="Kosong", message="Kunci belum diisi; isi tepat 8 byte UTF-8.",
        )
    if nbytes < 8:
        return _key_status(
            **base, status="short", strength=None, valid=False, tone="warn",
            label="Kurang",
            message=f"Baru {nbytes} dari 8 byte; kunci harus tepat 8 byte UTF-8.",
        )
    if nbytes > 8:
        return _key_status(
            **base, status="long", strength=None, valid=False, tone="bad",
            label="Lebih",
            message=f"Kelebihan {nbytes - 8} byte; kunci harus tepat 8 byte UTF-8.",
        )
    if is_weak_key(data):
        status, kind = "weak", "weak"
    elif is_semi_weak_key(data):
        status, kind = "semi-weak", "semi-weak"
    else:
        return _key_status(
            **base, status="strong", strength="strong", valid=True, tone="ok",
            label="Kuat",
            message="Kuat: 8 byte UTF-8 dan bukan weak/semi-weak key DES.",
        )
    if variant == "des16":
        return _key_status(
            **base, status=status, strength=status, valid=True, tone="warn",
            label=f"Lemah ({kind})",
            message=f"{kind.capitalize()} key DES; DES-16 tetap menerima, tapi kuncinya lemah.",
        )
    return _key_status(
        **base, status=status, strength=status, valid=False, tone="bad",
        label=f"Lemah ({kind})",
        message=f"{kind.capitalize()} key DES; akan ditolak oleh {spec['label']}.",
    )


def _desx_key_feedback(variant: str, master: str, nbytes: int) -> dict[str, Any]:
    spec = VARIANTS[variant]
    base: dict[str, Any] = {"variant": variant, "nbytes": nbytes, "byte_limit": None}
    if master == "":
        return _key_status(
            **base, status="empty", strength=None, valid=False, tone="muted",
            label="Kosong", message="Master key tidak boleh kosong.",
        )
    try:
        k, _k1, _k2 = derive_keys_from_master(master)
    except Exception:
        return _key_status(
            **base, status="empty", strength=None, valid=False, tone="bad",
            label="Tidak valid", message="Master key tidak dapat diproses.",
        )
    if is_weak_key(k):
        return _key_status(
            **base, status="weak", strength="weak", valid=False, tone="bad",
            label="Lemah (weak)",
            message=f"K turunan termasuk weak key DES; akan ditolak oleh {spec['label']}.",
        )
    if is_semi_weak_key(k):
        return _key_status(
            **base, status="semi-weak", strength="semi-weak", valid=False, tone="bad",
            label="Lemah (semi-weak)",
            message=f"K turunan termasuk semi-weak key DES; akan ditolak oleh {spec['label']}.",
        )
    return _key_status(
        **base, status="strong", strength="strong", valid=True, tone="ok",
        label="Kuat", message="Kuat: K turunan bukan weak/semi-weak key DES.",
    )


def key_feedback(variant: str, key_input: Any) -> dict[str, Any]:
    """Ringkasan langsung keadaan kunci untuk ditampilkan di bawah input kunci.

    Mengikuti aturan yang sama dengan ``_parse_text_key``, ``_resolve_keys``,
    dan ``_build_cipher``: ``valid`` hanya True bila Enkripsi/Dekripsi dengan
    kunci tersebut akan lolos validasi kunci, dan status ``strong`` tidak pernah
    diberikan pada kunci yang ditolak varian.
    """
    spec = VARIANTS.get(variant, VARIANTS["des16"])
    text = key_input if isinstance(key_input, str) else ""
    data = text.encode("utf-8")
    if spec["is_desx"]:
        return _desx_key_feedback(variant if variant in VARIANTS else "des16", text, len(data))
    return _text_key_feedback(variant if variant in VARIANTS else "des16", data)


def _resolve_keys(
    variant: str, key_input: str
) -> tuple[bytes, bytes | None, bytes | None, dict[str, str] | None]:
    spec = VARIANTS[variant]
    if not spec["is_desx"]:
        return _parse_text_key(key_input, "Kunci"), None, None, None
    master = key_input if isinstance(key_input, str) else ""
    if master == "":
        raise ToolError("Kunci tidak valid", "Master key tidak boleh kosong.")
    k, k1, k2 = derive_keys_from_master(master)
    return k, k1, k2, {"k_hex": k.hex(), "k1_hex": k1.hex(), "k2_hex": k2.hex()}


def _build_cipher(
    variant: str, k: bytes, k1: bytes | None, k2: bytes | None
) -> Any:
    spec = VARIANTS[variant]
    if spec["is_desx"]:
        assert k1 is not None and k2 is not None
        try:
            return DESX(k, k1, k2, rounds=spec["rounds"], shifts=spec["shifts"])
        except WeakKeyError as exc:
            raise ToolError("Kunci ditolak", WEAK_KEY_MESSAGE) from exc
    if variant != "des16":
        try:
            check_key(k)
        except WeakKeyError as exc:
            raise ToolError("Kunci ditolak", WEAK_KEY_MESSAGE) from exc
    return DES(k, rounds=spec["rounds"], shifts=spec["shifts"])


def _pkcs7_unpad(data: bytes) -> bytes | None:
    if not data or len(data) % 8 != 0:
        return None
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        return None
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return data[:-pad_len]


def chunk_bits(cipher_bin: str) -> str:
    """Kelompokkan string biner per 4 byte (32 bit) untuk ditampilkan."""
    parts = (cipher_bin or "").split()
    return "\n".join(" ".join(parts[i : i + 4]) for i in range(0, len(parts), 4))


def encrypt_text(variant: str, plaintext: str, key_input: str) -> dict[str, Any]:
    """Enkripsi teks; kembalikan dict hasil atau dict error (``ok`` False)."""
    try:
        spec = VARIANTS[variant]
        k, k1, k2, derived = _resolve_keys(variant, key_input)
        cipher = _build_cipher(variant, k, k1, k2)
        if plaintext is None or plaintext == "":
            raise ToolError("Input tidak valid", "Plaintext tidak boleh kosong.")
        data = plaintext.encode("utf-8")
        if len(data) % 8 == 0:
            padded_bytes, padded = data, False
        else:
            pad_len = 8 - (len(data) % 8)
            padded_bytes = data + bytes([pad_len]) * pad_len
            padded = True
        blocks = [padded_bytes[i : i + 8] for i in range(0, len(padded_bytes), 8)]
        cipher_blocks: list[bytes] = []
        trace: list[dict[str, Any]] | None = None
        pre_hex: str | None = None
        post_hex: str | None = None
        is_desx = bool(spec["is_desx"])
        for i, block in enumerate(blocks):
            if i == 0:
                if is_desx:
                    ct, pre_hex, post_hex, trace = cipher.encrypt_block_with_trace(block)
                else:
                    ct, trace = cipher.encrypt_block_with_trace(block)
            else:
                ct = cipher.encrypt_block(block)
            cipher_blocks.append(ct)
        ciphertext = b"".join(cipher_blocks)
        return {
            "ok": True,
            "mode": "encrypt",
            "variant": variant,
            "label": spec["label"],
            "rounds": spec["rounds"],
            "plaintext_hex": padded_bytes.hex(),
            "padded": padded,
            "cipher_hex": ciphertext.hex(),
            "cipher_bin": " ".join(f"{b:08b}" for b in ciphertext),
            "derived_keys": derived,
            "pre_whitening_hex": pre_hex if is_desx else None,
            "post_whitening_hex": post_hex if is_desx else None,
            "trace": trace or [],
        }
    except ToolError as exc:
        return _error(exc.title, exc.message)
    except Exception:  # pragma: no cover - jaring keamanan agar UI tidak retak
        return _error("Kesalahan internal", "Terjadi kesalahan saat memproses permintaan.")


def decrypt_text(variant: str, ciphertext_hex: str, key_input: str) -> dict[str, Any]:
    """Dekripsi ciphertext hex; kembalikan dict hasil atau dict error."""
    try:
        spec = VARIANTS[variant]
        k, k1, k2, derived = _resolve_keys(variant, key_input)
        cipher = _build_cipher(variant, k, k1, k2)
        text = (ciphertext_hex or "").strip()
        if text == "":
            raise ToolError(
                "Ciphertext kosong",
                "Isi ciphertext hex dulu, atau tekan Enkripsi untuk mengisinya otomatis.",
            )
        if len(text) % 16 != 0:
            raise ToolError(
                "Input tidak valid",
                "Ciphertext harus kelipatan 16 karakter hex (8 byte).",
            )
        try:
            ciphertext = bytes.fromhex(text)
        except ValueError as exc:
            raise ToolError(
                "Input tidak valid",
                "Ciphertext bukan hex yang valid; gunakan karakter 0-9 dan a-f.",
            ) from exc
        blocks = [ciphertext[i : i + 8] for i in range(0, len(ciphertext), 8)]
        raw = b"".join(cipher.decrypt_block(block) for block in blocks)
        unpadded_bytes = _pkcs7_unpad(raw)
        plaintext_text: str | None = None
        if unpadded_bytes is not None:
            try:
                plaintext_text = unpadded_bytes.decode("utf-8")
            except UnicodeDecodeError:
                plaintext_text = None
        else:
            try:
                plaintext_text = raw.decode("utf-8")
            except UnicodeDecodeError:
                plaintext_text = None
        return {
            "ok": True,
            "mode": "decrypt",
            "variant": variant,
            "label": spec["label"],
            "rounds": spec["rounds"],
            "plaintext_hex": raw.hex(),
            "plaintext_text": plaintext_text,
            "unpadded": unpadded_bytes is not None,
            "derived_keys": derived,
        }
    except ToolError as exc:
        return _error(exc.title, exc.message)
    except Exception:  # pragma: no cover
        return _error("Kesalahan internal", "Terjadi kesalahan saat memproses permintaan.")
