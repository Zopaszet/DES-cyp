import hashlib
import random

import pytest

from des_mod.core import DES
from des_mod.tables import SHIFTS_20, SHIFTS_24
from des_mod.variant import (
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


def test_key_list_counts():
    assert len(WEAK_KEYS) == 4
    assert len(SEMI_WEAK_KEYS) == 12
    assert len(SEMI_WEAK_PAIRS) == 6
    flat = [k for pair in SEMI_WEAK_PAIRS for k in pair]
    assert sorted(flat) == sorted(SEMI_WEAK_KEYS)
    assert set(WEAK_KEYS).isdisjoint(SEMI_WEAK_KEYS)


def test_weak_keys_are_involutions():
    rng = random.Random(1)
    probes = [rng.randbytes(8) for _ in range(5)]
    for hex_key in WEAK_KEYS:
        key = bytes.fromhex(hex_key)
        assert is_weak_key(key)
        assert not is_semi_weak_key(key)
        des = DES(key, rounds=16)
        for p in probes:
            assert des.encrypt_block(des.encrypt_block(p)) == p
            assert des.decrypt_block(des.encrypt_block(p)) == p
        with pytest.raises(WeakKeyError):
            check_key(key)


def test_semi_weak_pairs_encrypt_decrypt_equivalence():
    rng = random.Random(2)
    probes = [rng.randbytes(8) for _ in range(5)]
    for hex_a, hex_b in SEMI_WEAK_PAIRS:
        ka = bytes.fromhex(hex_a)
        kb = bytes.fromhex(hex_b)
        assert is_semi_weak_key(ka)
        assert is_semi_weak_key(kb)
        assert not is_weak_key(ka)
        assert not is_weak_key(kb)
        da = DES(ka, rounds=16)
        db = DES(kb, rounds=16)
        for p in probes:
            assert da.encrypt_block(p) == db.decrypt_block(p)
            assert db.encrypt_block(p) == da.decrypt_block(p)
        for k in (ka, kb):
            with pytest.raises(WeakKeyError):
                check_key(k)


def test_normal_key_passes_check_key():
    key = bytes.fromhex("133457799BBCDFF1")
    assert not is_weak_key(key)
    assert not is_semi_weak_key(key)
    assert check_key(key) is True


def test_derive_keys_from_master_deterministic():
    master = "rahasia-master-key"
    k, k1, k2 = derive_keys_from_master(master)
    assert (k, k1, k2) == derive_keys_from_master(master.encode("utf-8"))
    digest = hashlib.sha256(master.encode("utf-8")).digest()
    assert k == digest[0:8]
    assert k1 == digest[8:16]
    assert k2 == digest[16:24]
    assert len(k) == len(k1) == len(k2) == 8
    assert derive_keys_from_master("lain") != (k, k1, k2)


def test_desx_default_rounds_and_shifts():
    k = bytes.fromhex("133457799BBCDFF1")
    x = DESX(k, b"11111111", b"22222222")
    assert x.rounds == 20
    assert x.shifts == SHIFTS_20
    assert x.des.rounds == 20
    assert x.round_keys == x.des.round_keys


def test_desx_roundtrip_all_round_sets():
    rng = random.Random(3)
    for rounds, shifts in [(16, None), (20, SHIFTS_20), (24, SHIFTS_24)]:
        k = bytes.fromhex("133457799BBCDFF1")
        x = DESX(k, rng.randbytes(8), rng.randbytes(8), rounds=rounds, shifts=shifts)
        for _ in range(5):
            pt = rng.randbytes(8)
            assert x.decrypt_block(x.encrypt_block(pt)) == pt


def test_desx_whitening_formula_and_mixing():
    rng = random.Random(4)
    k = bytes.fromhex("133457799BBCDFF1")
    k1 = rng.randbytes(8)
    k2 = rng.randbytes(8)
    x = DESX(k, k1, k2, rounds=20)
    assert x.w1 == bytes(a ^ b for a, b in zip(k1, k2))
    assert x.w2 == k2
    pt = rng.randbytes(8)
    w1 = bytes(a ^ b for a, b in zip(k1, k2))
    manual = bytes(
        a ^ b
        for a, b in zip(
            DES(
                k, rounds=20, shifts=SHIFTS_20, use_round_constants=True
            ).encrypt_block(bytes(a ^ b for a, b in zip(pt, w1))),
            k2,
        )
    )
    assert x.encrypt_block(pt) == manual
    # round constants aktif pada DES internal DESX, tetapi tidak pada DES klasik
    assert x.des.use_round_constants is True
    plain = DES(k, rounds=20, shifts=SHIFTS_20)
    assert plain.use_round_constants is False
    assert x.des.round_keys != plain.round_keys


def test_round_constants_deterministic_and_apply_on_subkeys():
    from des_mod.core import round_constant

    for i in (1, 2, 20, 24):
        rc = round_constant(i)
        assert 0 <= rc < (1 << 48)
        assert rc == round_constant(i)
    assert round_constant(1) != round_constant(2)
    key = bytes.fromhex("133457799BBCDFF1")
    plain = DES(key, rounds=20, shifts=SHIFTS_20)
    with_rc = DES(key, rounds=20, shifts=SHIFTS_20, use_round_constants=True)
    for i, (rk, rk_rc) in enumerate(zip(plain.round_keys, with_rc.round_keys), start=1):
        assert rk_rc == (rk + round_constant(i)) % (1 << 48)
    assert with_rc.encrypt_block(b"COMPUTER") != plain.encrypt_block(b"COMPUTER")


def test_round_constants_break_complementation():
    rng = random.Random(7)
    key = bytes.fromhex("133457799BBCDFF1")
    k1 = b"11111111"
    k2 = b"22222222"
    x = DESX(key, k1, k2, rounds=20)
    nkey = bytes(b ^ 0xFF for b in key)
    nx = DESX(nkey, k1, k2, rounds=20)
    matches = 0
    for _ in range(20):
        p = rng.randbytes(8)
        np_ = bytes(b ^ 0xFF for b in p)
        left = nx.encrypt_block(np_)
        right = bytes(b ^ 0xFF for b in x.encrypt_block(p))
        if left == right:
            matches += 1
    assert matches == 0
    # DES klasik tetap komplementatif
    d1 = DES(key)
    d2 = DES(nkey)
    for _ in range(5):
        p = rng.randbytes(8)
        np_ = bytes(b ^ 0xFF for b in p)
        assert d2.encrypt_block(np_) == bytes(b ^ 0xFF for b in d1.encrypt_block(p))


def test_desx_rejects_weak_and_semi_weak_keys():
    k1 = b"11111111"
    k2 = b"22222222"
    for hex_key in list(WEAK_KEYS) + list(SEMI_WEAK_KEYS):
        key = bytes.fromhex(hex_key)
        with pytest.raises(WeakKeyError):
            DESX(key, k1, k2, rounds=20)
        with pytest.raises(WeakKeyError):
            check_key(key)


def test_desx_multiblock_pkcs7():
    k = bytes.fromhex("133457799BBCDFF1")
    x = DESX(k, b"11111111", b"22222222", rounds=20)
    for msg in [b"", b"abc", b"12345678", b"pesan rahasia yang lebih panjang dari delapan byte"]:
        ct = x.encrypt_bytes(msg)
        assert len(ct) % 8 == 0
        assert x.decrypt_bytes(ct) == msg
