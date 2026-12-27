import random

import pytest

from des_mod.core import (
    DES,
    assert_unique_round_keys,
    default_shifts,
    offsets_unique,
)
from des_mod.tables import SHIFTS_20, SHIFTS_24, STANDARD_SHIFTS_16


def test_regression_computer_vector():
    des = DES(bytes.fromhex("133457799BBCDFF1"))
    ct = des.encrypt_block(b"COMPUTER")
    assert ct.hex() == "56f1d5c852af813f"
    assert ct == bytes.fromhex("56f1d5c852af813f")
    assert des.decrypt_block(ct) == b"COMPUTER"


def test_standard_vector_0123456789abcdef():
    des = DES(bytes.fromhex("133457799BBCDFF1"))
    pt = bytes.fromhex("0123456789ABCDEF")
    ct = des.encrypt_block(pt)
    assert ct.hex() == "85e813540f0ab405"
    assert des.decrypt_block(ct) == pt


def test_intermediate_l0_r0_matches_slide():
    des = DES(bytes.fromhex("133457799BBCDFF1"))
    _, trace = des.encrypt_block_with_trace(b"COMPUTER")
    assert trace[0]["round"] == 0
    assert trace[0]["l_hex"] == "ffb87657"
    assert trace[0]["r_hex"] == "00000683"
    assert len(trace) == 17
    assert trace[-1]["round"] == 16


def test_round_keys_length_and_encrypt_decrypt_roundtrip():
    rng = random.Random(1234)
    for rounds, shifts in [
        (16, STANDARD_SHIFTS_16),
        (20, SHIFTS_20),
        (24, SHIFTS_24),
    ]:
        key = rng.randbytes(8)
        des = DES(key, rounds=rounds, shifts=shifts)
        assert len(des.round_keys) == rounds
        for _ in range(5):
            pt = rng.randbytes(8)
            assert des.decrypt_block(des.encrypt_block(pt)) == pt


def test_cumulative_offsets_unique_16_20_24():
    expected16 = {0, 1, 2, 4, 6, 8, 10, 12, 14, 15, 17, 19, 21, 23, 25, 27}
    des16 = DES(b"12345678", rounds=16, shifts=STANDARD_SHIFTS_16)
    assert set(des16.cumulative_offsets) == expected16
    assert len(des16.cumulative_offsets) == 16

    des20 = DES(b"12345678", rounds=20, shifts=SHIFTS_20)
    assert des20.cumulative_offsets[16:] == [3, 5, 7, 9]
    assert len(set(des20.cumulative_offsets)) == 20

    des24 = DES(b"12345678", rounds=24, shifts=SHIFTS_24)
    assert des24.cumulative_offsets[16:] == [3, 5, 7, 9, 11, 13, 16, 18]
    assert len(set(des24.cumulative_offsets)) == 24

    assert offsets_unique(STANDARD_SHIFTS_16)
    assert offsets_unique(SHIFTS_20)
    assert offsets_unique(SHIFTS_24)


def test_default_shifts():
    assert default_shifts(16) == STANDARD_SHIFTS_16
    assert default_shifts(20) == SHIFTS_20
    assert default_shifts(24) == SHIFTS_24
    assert default_shifts(4) == STANDARD_SHIFTS_16[:4]
    assert default_shifts(8) == STANDARD_SHIFTS_16[:8]
    assert len(default_shifts(10)) == 10


def test_no_duplicate_round_keys_random_keys_20_and_24():
    rng = random.Random(20261227)
    for _ in range(25):
        key = rng.randbytes(8)
        for rounds, shifts in [(20, SHIFTS_20), (24, SHIFTS_24)]:
            des = DES(key, rounds=rounds, shifts=shifts)
            assert len(des.round_keys) == rounds
            assert not des.has_duplicate_round_keys()
            assert len(set(des.round_keys)) == rounds
            assert_unique_round_keys(key, rounds, shifts)


def test_invalid_inputs():
    with pytest.raises(ValueError):
        DES(b"short")
    with pytest.raises(ValueError):
        DES(b"12345678", rounds=20, shifts=[1, 2])
    des = DES(b"12345678")
    with pytest.raises(ValueError):
        des.encrypt_block(b"1234567")
    with pytest.raises(ValueError):
        des.decrypt_block(b"1234567")
