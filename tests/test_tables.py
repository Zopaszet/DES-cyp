from des_mod import tables


def test_permutation_lengths_and_ranges():
    assert len(tables.IP) == 64 and sorted(tables.IP) == list(range(1, 65))
    assert len(tables.IP_INV) == 64 and sorted(tables.IP_INV) == list(range(1, 65))
    assert len(tables.PC1) == 56
    assert len(set(tables.PC1)) == 56
    assert all(1 <= x <= 64 for x in tables.PC1)
    assert len(tables.PC2) == 48
    assert len(set(tables.PC2)) == 48
    assert all(1 <= x <= 56 for x in tables.PC2)
    assert len(tables.E) == 48 and all(1 <= x <= 32 for x in tables.E)
    assert len(tables.P) == 32 and sorted(tables.P) == list(range(1, 33))


def test_s_boxes_shape_and_values():
    assert len(tables.S_BOXES) == 8
    for sbox in tables.S_BOXES:
        assert len(sbox) == 4
        for row in sbox:
            assert len(row) == 16
            assert sorted(row) == list(range(16))


def test_standard_shifts():
    assert tables.STANDARD_SHIFTS_16 == [
        1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1
    ]
    assert tables.EXTRA_SHIFTS_20 == [3, 2, 2, 2]
    assert tables.SHIFTS_20 == tables.STANDARD_SHIFTS_16 + [3, 2, 2, 2]
    assert tables.SHIFTS_24 == tables.STANDARD_SHIFTS_16 + [3, 2, 2, 2, 2, 2, 3, 2]


def test_ip_inverse_pairing():
    # IP diikuti IP_INV harus mengembalikan posisi semula
    for i, pos in enumerate(tables.IP):
        assert tables.IP_INV[pos - 1] == i + 1
