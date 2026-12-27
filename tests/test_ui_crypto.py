"""Test logika inti DES Lab lewat modul ``ui.crypto`` dan ``ui.data``.

Semua perilaku enkripsi/dekripsi dipanggil langsung sebagai fungsi Python
tanpa server HTTP.
"""

import json

import pytest

from des_mod.core import DES
from des_mod.tables import SHIFTS_20
from des_mod.variant import (
    DESX,
    WeakKeyError,
    check_key,
    derive_keys_from_master,
)
from ui import crypto, data
from ui.crypto import WEAK_KEY_MESSAGE, decrypt_text, encrypt_text


# --------------------------------------------------------------------------
# Vektor regresi & format plaintext/ciphertext
# --------------------------------------------------------------------------


def test_encrypt_regression_vector():
    res = encrypt_text("des16", "COMPUTER", "kunci-16")
    assert res["ok"] is True
    assert res["mode"] == "encrypt"
    assert res["variant"] == "des16"
    assert res["rounds"] == 16
    assert res["plaintext_hex"] == "434f4d5055544552"
    assert res["padded"] is False
    assert res["cipher_hex"] == "d3aebf956a2f6856"
    assert res["cipher_bin"] == (
        "11010011 10101110 10111111 10010101 01101010 00101111 01101000 01010110"
    )
    assert res["derived_keys"] is None
    assert res["pre_whitening_hex"] is None
    assert res["post_whitening_hex"] is None


def test_encrypt_text_adds_pkcs7_padding():
    res = encrypt_text("des16", "abc", "kunci-16")
    assert res["ok"] is True
    assert res["padded"] is True
    assert res["plaintext_hex"] == "6162630505050505"
    assert len(res["cipher_hex"]) == 16


def test_encrypt_exact_block_no_padding():
    res = encrypt_text("des16", "COMPUTER", "kunci-16")
    assert res["ok"] is True
    assert res["padded"] is False
    assert len(res["plaintext_hex"]) == 16


def test_hex_plaintext_vector_via_des_core():
    # Vektor klasik backend DES: kunci 133457799BBCDFF1 dan plaintext
    # 0123456789ABCDEF -> ciphertext 85e813540f0ab405 (tidak lewat UI).
    des = DES(bytes.fromhex("133457799BBCDFF1"))
    cipher = des.encrypt_block(bytes.fromhex("0123456789ABCDEF"))
    assert cipher.hex() == "85e813540f0ab405"

    # Dekripsi lewat ui memakai kunci teks 8 byte "kunci-16".
    des_ui = DES(b"kunci-16")
    ct = des_ui.encrypt_block(bytes.fromhex("0123456789ABCDEF"))
    assert ct.hex() == "007c53ea29690f11"
    dec = decrypt_text("des16", ct.hex(), "kunci-16")
    assert dec["ok"] is True
    assert dec["plaintext_hex"] == "0123456789abcdef"


def test_include_trace_des16():
    res = encrypt_text("des16", "COMPUTER", "kunci-16")
    trace = res["trace"]
    assert isinstance(trace, list)
    assert trace[0]["round"] == 0
    assert trace[0]["l_hex"] == "ffb87657"
    assert trace[0]["r_hex"] == "00000683"
    assert len(trace) == 17
    assert trace[-1]["round"] == 16


def test_free_text_symbol_and_unicode_keys():
    res = encrypt_text("des16", "COMPUTER", "?!><abcd")
    assert res["ok"] is True
    assert res["cipher_hex"] == "698600c47c8c0289"

    for key in ["?!><abcd", "éééé", " ab cd  "]:
        assert len(key.encode("utf-8")) == 8, key
        enc = encrypt_text("des16", "Halo DES!", key)
        assert enc["ok"] is True, (key, enc)
        dec = decrypt_text("des16", enc["cipher_hex"], key)
        assert dec["ok"] is True, (key, dec)
        assert dec["plaintext_text"] == "Halo DES!"


# --------------------------------------------------------------------------
# Roundtrip semua varian
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "variant,key_input,rounds",
    [
        ("des16", "kunci-16", 16),
        ("des20", "kunci-16", 20),
        ("desx20", "des-x20-demo", 20),
    ],
)
def test_roundtrip_text(variant, key_input, rounds):
    enc = encrypt_text(variant, "Halo DES!", key_input)
    assert enc["ok"] is True, enc
    assert enc["rounds"] == rounds
    assert enc["padded"] is True
    dec = decrypt_text(variant, enc["cipher_hex"], key_input)
    assert dec["ok"] is True, dec
    assert dec["plaintext_text"] == "Halo DES!"
    assert dec["plaintext_hex"] == enc["plaintext_hex"]
    assert dec["unpadded"] is True
    if variant == "desx20":
        assert enc["derived_keys"] is not None
        assert dec["derived_keys"] == enc["derived_keys"]
    else:
        assert enc["derived_keys"] is None
        assert dec["derived_keys"] is None


def test_all_variants_encrypt_decrypt_exact_block():
    key = "kunci-16"
    for variant, key_input in [
        ("des16", key),
        ("des20", key),
        ("desx20", "des-x20-demo"),
    ]:
        enc = encrypt_text(variant, "COMPUTER", key_input)
        assert enc["ok"] is True, (variant, enc)
        assert enc["rounds"] == (16 if variant == "des16" else 20)
        if variant == "desx20":
            assert enc["pre_whitening_hex"] is not None
            assert len(enc["pre_whitening_hex"]) == 16
            assert enc["post_whitening_hex"] is not None
            assert len(enc["post_whitening_hex"]) == 16
        dec = decrypt_text(variant, enc["cipher_hex"], key_input)
        assert dec["ok"] is True
        assert dec["plaintext_hex"] == "434f4d5055544552"
        assert dec["plaintext_text"] == "COMPUTER"
        assert dec["unpadded"] is False


# --------------------------------------------------------------------------
# DES-X20: penurunan kunci, whitening, dekripsi, trace
# --------------------------------------------------------------------------


def test_desx_master_key_derivation_and_decrypt():
    master = "des-x20-demo"
    enc = encrypt_text("desx20", "rahasia", master)
    assert enc["ok"] is True, enc
    derived = enc["derived_keys"]
    k, k1, k2 = derive_keys_from_master(master)
    assert derived == {"k_hex": k.hex(), "k1_hex": k1.hex(), "k2_hex": k2.hex()}
    assert len(derived["k_hex"]) == 16
    assert len(derived["k1_hex"]) == 16
    assert len(derived["k2_hex"]) == 16
    assert enc["pre_whitening_hex"] is not None
    assert enc["post_whitening_hex"] is not None

    dec = decrypt_text("desx20", enc["cipher_hex"], master)
    assert dec["ok"] is True
    assert dec["plaintext_text"] == "rahasia"
    assert dec["unpadded"] is True
    assert dec["derived_keys"] == derived

    # Dekripsi langsung dengan DESX dari kunci turunan.
    desx = DESX(k, k1, k2, rounds=20, shifts=SHIFTS_20)
    raw = b"".join(
        desx.decrypt_block(bytes.fromhex(enc["cipher_hex"])[i : i + 8])
        for i in range(0, len(bytes.fromhex(enc["cipher_hex"])), 8)
    )
    assert raw == b"rahasia\x01"


def test_desx_trace_round0_after_prewhitening():
    master = "des-x20-demo"
    enc = encrypt_text("desx20", "COMPUTER", master)
    assert enc["ok"] is True
    assert enc["rounds"] == 20
    assert len(enc["trace"]) == 21
    assert enc["trace"][0]["round"] == 0
    assert enc["trace"][-1]["round"] == 20

    k, k1, k2 = derive_keys_from_master(master)
    w1 = bytes(a ^ b for a, b in zip(k1, k2))
    pre = bytes(a ^ b for a, b in zip(b"COMPUTER", w1))
    assert bytes.fromhex(enc["pre_whitening_hex"]) == pre
    # post_whitening = ciphertext blok pertama
    assert enc["post_whitening_hex"] == enc["cipher_hex"]
    # Round 0 trace sama dengan state setelah pre-whitening pada DES internal.
    des = DES(k, rounds=20, shifts=SHIFTS_20, use_round_constants=True)
    _, trace = des.encrypt_block_with_trace(pre)
    assert enc["trace"][0] == trace[0]
    # Round constants mengubah round key dibanding DES-20 tanpa konstanta.
    des_plain = DES(k, rounds=20, shifts=SHIFTS_20)
    assert des.round_keys != des_plain.round_keys


# --------------------------------------------------------------------------
# Weak / semi-weak key
# --------------------------------------------------------------------------


def test_weak_key_behavior():
    weak = "\x01" * 8  # UTF-8 = 0101010101010101, weak key DES
    # DES-16 klasik menerima weak key.
    ok = encrypt_text("des16", "COMPUTER", weak)
    assert ok["ok"] is True

    # DES-20 menolak weak key dengan pesan ramah.
    res = encrypt_text("des20", "COMPUTER", weak)
    assert res["ok"] is False
    assert res["title"] == "Kunci ditolak"
    assert res["message"] == WEAK_KEY_MESSAGE
    assert res["message"] == (
        "Kunci K termasuk weak/semi-weak key DES; ditolak oleh varian modifikasi."
    )


def test_semi_weak_key_rejected():
    # Vektor semi-weak backend tetap ditolak check_key.
    with pytest.raises(WeakKeyError):
        check_key(bytes.fromhex("01fe01fe01fe01fe"))

    # Lewat UI, string hex 16 karakter bukan lagi kunci valid 8 byte UTF-8.
    res20 = encrypt_text("des20", "COMPUTER", "01fe01fe01fe01fe")
    assert res20["ok"] is False
    assert res20["title"] == "Kunci tidak valid"
    assert res20["message"] != WEAK_KEY_MESSAGE
    assert "8 byte UTF-8" in res20["message"]


def test_desx_rejects_weak_derived_key(monkeypatch):
    weak = bytes.fromhex("0101010101010101")
    monkeypatch.setattr(
        crypto,
        "derive_keys_from_master",
        lambda master: (weak, b"\x11" * 8, b"\x22" * 8),
    )
    res = encrypt_text("desx20", "COMPUTER", "apa-saja")
    assert res["ok"] is False
    assert res["title"] == "Kunci ditolak"
    assert res["message"] == WEAK_KEY_MESSAGE

    with pytest.raises(WeakKeyError):
        DESX(weak, b"\x11" * 8, b"\x22" * 8)


# --------------------------------------------------------------------------
# Input tidak valid -> error ramah (bukan traceback)
# --------------------------------------------------------------------------


def test_invalid_encrypt_inputs_return_friendly_errors():
    cases = [
        ("des16", "", "kunci-16"),
        ("des16", "x", ""),
        ("des16", "x", "1234"),
        ("des16", "x", "kunci-16x"),
        ("des16", "x", "zzzzzzzzzzzzzzzz"),
        ("des16", "x", "133457799BBCDFF1"),
        ("des20", "x", "133457799BBCDFF1"),
        ("desx20", "x", ""),
        ("desx20", "x", None),
    ]
    for variant, plaintext, key_input in cases:
        res = encrypt_text(variant, plaintext, key_input)
        assert res["ok"] is False, (variant, plaintext, key_input, res)
        assert isinstance(res["title"], str) and res["title"]
        assert isinstance(res["message"], str) and res["message"]
        assert "Traceback" not in res["message"]


def test_unknown_variant_returns_friendly_error():
    res = encrypt_text("des99", "x", "kunci-16")
    assert res["ok"] is False
    assert isinstance(res["title"], str) and res["title"]
    assert isinstance(res["message"], str) and res["message"]


def test_invalid_decrypt_ciphertext():
    for ct in ["", "abcd", "zzzzzzzzzzzzzzzz"]:
        res = decrypt_text("des16", ct, "kunci-16")
        assert res["ok"] is False, ct
        assert isinstance(res["title"], str) and res["title"]
        assert isinstance(res["message"], str) and res["message"]
        assert "Traceback" not in res["message"]


def test_decrypt_weak_key_rejected():
    res = decrypt_text("des20", "0011223344556677", "\x01" * 8)
    assert res["ok"] is False
    assert res["message"] == WEAK_KEY_MESSAGE


# --------------------------------------------------------------------------
# Dekripsi teks non-padded & UTF-8 invalid
# --------------------------------------------------------------------------


def test_decrypt_non_padded_8byte_text_still_decodes():
    enc = encrypt_text("des16", "COMPUTER", "kunci-16")
    assert enc["padded"] is False
    dec = decrypt_text("des16", enc["cipher_hex"], "kunci-16")
    assert dec["unpadded"] is False
    assert dec["plaintext_text"] == "COMPUTER"
    assert dec["plaintext_hex"] == "434f4d5055544552"


def test_decrypt_non_padded_invalid_utf8_returns_null_text():
    # Ciphertext 0000000000000000 dgn kunci "kunci-16" mendekripsi ke
    # a2b886f25c3235d5 (bukan UTF-8 valid, dan bukan padding PKCS#7 valid).
    dec = decrypt_text("des16", "0000000000000000", "kunci-16")
    assert dec["ok"] is True
    assert dec["plaintext_hex"] == "a2b886f25c3235d5"
    assert dec["plaintext_text"] is None
    assert dec["unpadded"] is False


# --------------------------------------------------------------------------
# ui.data: memuat results/experiments.json
# --------------------------------------------------------------------------


def test_load_experiments_data():
    loaded, error = data.load_experiments()
    assert error is None
    assert isinstance(loaded, dict)
    for key in data.REQUIRED_KEYS:
        assert key in loaded, key

    assert loaded["regression"]["pass"] is True
    assert loaded["regression"]["actual_cipher_hex"] == "56f1d5c852af813f"

    comp = loaded["complementation"]
    assert comp["des16"]["trials"] == 200
    assert comp["des16"]["matches"] == 200
    assert comp["des16"]["rate"] == 1.0
    assert comp["desx20"]["trials"] == 200
    assert comp["desx20"]["matches"] == 0
    assert comp["desx20"]["rate"] == 0.0

    assert isinstance(loaded["sac_vs_rounds"], list)
    assert len(loaded["sac_vs_rounds"]) == 9

    weak = loaded["weak_key"]
    assert len(weak["checked"]) == 16
    assert all(entry["modified_rejected"] is True for entry in weak["checked"])
    assert weak["all_modified_rejected"] is True


def test_load_experiments_missing_file(monkeypatch, tmp_path):
    monkeypatch.setattr(data, "RESULTS_PATH", tmp_path / "tidak_ada.json")
    loaded, error = data.load_experiments()
    assert loaded == {}
    assert error is not None
    assert "experiments.json" in error
    assert "tidak ditemukan" in error


def test_load_experiments_corrupt_file(monkeypatch, tmp_path):
    bad = tmp_path / "rusak.json"
    bad.write_text("{bukan json", encoding="utf-8")
    monkeypatch.setattr(data, "RESULTS_PATH", bad)
    loaded, error = data.load_experiments()
    assert loaded == {}
    assert error is not None
    assert "rusak" in error


def test_load_experiments_incomplete_file(monkeypatch, tmp_path):
    partial = tmp_path / "sebagian.json"
    partial.write_text(json.dumps({"meta": {}}), encoding="utf-8")
    monkeypatch.setattr(data, "RESULTS_PATH", partial)
    loaded, error = data.load_experiments()
    assert loaded == {}
    assert error is not None
    assert "tidak lengkap" in error
