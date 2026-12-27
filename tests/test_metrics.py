import random

from des_mod import metrics
from des_mod.variant import SEMI_WEAK_KEYS, WEAK_KEYS


def test_hamming_and_flip_bit():
    assert metrics.hamming_distance(b"\x00", b"\x00") == 0
    assert metrics.hamming_distance(b"\x00", b"\xff") == 8
    assert metrics.hamming_distance(b"\x00\x00", b"\x01\x80") == 2
    flipped = metrics.flip_bit(b"\x00\x00", 0)
    assert flipped == b"\x80\x00"
    flipped_last = metrics.flip_bit(b"\x00\x00", 15)
    assert flipped_last == b"\x00\x01"
    assert metrics.hamming_distance(b"\xaa\x55", metrics.flip_bit(b"\xaa\x55", 7)) == 1


def test_regression_metric():
    result = metrics.regression()
    assert result["pass"] is True
    assert result["actual_cipher_hex"] == "56f1d5c852af813f"
    assert result["expected_cipher_hex"] == "56f1d5c852af813f"
    assert result["plaintext"] == "COMPUTER"
    assert result["key_hex"].upper() == "133457799BBCDFF1"


def test_roundtrip_metric_small():
    result = metrics.roundtrip(random.Random(1), blocks=3)
    assert [r["variant"] for r in result] == ["des16", "des20", "desx20"]
    assert all(r["pass"] for r in result)


def test_complementation_small():
    result = metrics.complementation(random.Random(2), trials=10)
    assert result["des16"]["trials"] == 10
    assert result["des16"]["rate"] == 1.0
    assert result["des16"]["matches"] == 10
    # DES-X20+ memakai round constants pada subkey -> komplementasi terputus
    assert result["desx20"]["trials"] == 10
    assert result["desx20"]["matches"] == 0
    assert result["desx20"]["rate"] == 0.0


def test_weak_key_check_small():
    result = metrics.weak_key_check(random.Random(3))
    checked = result["checked"]
    assert len(checked) == len(WEAK_KEYS) + len(SEMI_WEAK_KEYS) == 16
    assert all(c["des16_involution_or_pair"] for c in checked)
    assert all(c["modified_rejected"] for c in checked)
    assert result["all_modified_rejected"] is True
    labels = [c["label"] for c in checked]
    assert labels.count("weak") == 4
    assert labels.count("semi-weak") == 12


def test_sac_vs_rounds_small():
    result = metrics.sac_vs_rounds(random.Random(4), samples=8)
    assert [r["rounds"] for r in result] == [4, 6, 8, 10, 12, 14, 16, 20, 24]
    for item in result:
        assert item["samples"] == 8
        assert item["ideal"] == 32.0
        assert 0.0 <= item["mean_hamming"] <= 64.0
        assert item["std"] >= 0.0
    by_rounds = {r["rounds"]: r["mean_hamming"] for r in result}
    # putaran 16 dan 20 harus menghasilkan rerata mendekati ideal 32
    assert 16.0 <= by_rounds[16] <= 48.0
    assert 16.0 <= by_rounds[20] <= 48.0


def test_key_sensitivity_small():
    result = metrics.key_sensitivity(random.Random(5), trials=30)
    assert [r["target"] for r in result] == ["K", "K1", "K2"]
    for item in result:
        assert item["trials"] == 30
        assert item["ideal_percent"] == 50.0
        # Dengan whitening mixing, K, K1, K2 semuanya berdifusi melalui DES (~50%)
        assert 30.0 <= item["mean_percent"] <= 70.0, item


def test_key_space_metric():
    ks = metrics.key_space()
    assert len(ks) == 2
    assert ks[0]["nominal_bits"] == 56 and ks[0]["effective_estimate_bits"] == 55
    assert ks[1]["nominal_bits"] == 184 and ks[1]["effective_estimate_bits"] == 120


def test_timing_metric_small():
    result = metrics.timing(random.Random(6), blocks=30, repeats=1)
    assert [r["variant"] for r in result] == ["DES-16", "DES-20", "DES-X20"]
    assert result[0]["relative"] == 1.0
    assert all(r["blocks"] == 30 for r in result)
    assert all(r["seconds"] > 0 for r in result)
    assert all(r["blocks_per_sec"] > 0 for r in result)
    assert all(r["relative"] > 0 for r in result)
