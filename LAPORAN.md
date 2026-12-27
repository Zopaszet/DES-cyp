# Laporan Eksperimen Algoritma DES dan Varian Modifikasi DES-X20+

**Judul:** Implementasi, Pengujian, dan Analisis Sifat Statistik DES Klasik (16 Putaran) beserta Varian Modifikasi DES-X20+ (20 Putaran, Round Constants, Whitening Key Mixing)

**Mata kuliah/lingkup:** Tugas Algoritma DES

**Tanggal analisis:** 27 Desember 2026

**Sumber data:** `results/experiments.json` (dibangkitkan `2026-12-27T13:01:40+07:00`, seed `20261227`), kode `des_mod/`, `scripts/run_experiments.py`, aplikasi web `streamlit_app.py` + `ui/`, dan test `tests/`

---

## 1. Ringkasan Eksekutif

Proyek ini mengimplementasikan **DES klasik 16 putaran** dari nol dalam Python (tabel permutasi dan S-box standar, key schedule 56→48 bit, 16 putaran Feistel, `IP`/`IP^-1`), lalu merancang dan menguji **varian modifikasi DES-X20+**. Varian ini adalah DES-X (key whitening) yang diperluas dengan empat perubahan yang semuanya dapat diverifikasi pada kode:

1. **20 putaran** dengan jadwal pergeseran kunci tambahan `[3, 2, 2, 2]` sehingga offset kumulatif 20 putaran tetap unik (tidak ada round key berulang).
2. **Round constants 48-bit** pada subkey, `RK_i' = (RK_i + RC_i) mod 2^48` dengan `RC_i = SHA-256("DES-X20-ROUND-{i}")[:6]`, yang memutus sifat komplementasi DES/DES-X.
3. **Whitening key mixing** `W1 = K1 XOR K2`, `W2 = K2`, sehingga `K1` dan `K2` sama-sama berdifusi melalui DES dan perubahan 1 bit pada salah satunya mengubah sekitar 50% bit ciphertext.
4. **Penolakan weak key dan semi-weak key DES** (4 + 12 kunci) pada kunci `K` varian modifikasi.

Hasil eksperimen terhadap 8 kelompok uji (regresi, round-trip, komplementasi, SAC, sensitivitas kunci, timing, weak key, ruang kunci) menunjukkan:

- Uji regresi vektor slide `COMPUTER` / `133457799BBCDFF1` menghasilkan `56f1d5c852af813f` **sesuai harapan**; round-trip DES-16, DES-20, dan DES-X20 semuanya **lulus**.
- **Komplementasi terputus**: DES-16 cocok 200/200 (rate 1,0), DES-X20+ cocok **0/200** (rate 0,0).
- **Penolakan kunci lemah**: 16 kunci (4 weak + 12 semi-weak) diperiksa; DES-16 memperlihatkan sifat aslinya (involusi/pasangan), dan **semua 16 ditolak** varian modifikasi.
- **SAC** mendekati ideal 32/64 bit saat putaran bertambah (4 putaran: 30,045; 16 putaran: 32,265; 20 putaran: 32,22; 24 putaran: 31,855) dan perbedaan antar 16/20/24 berada dalam galat sampel.
- **Sensitivitas kunci** DES-X20+ mendekati 50% untuk ketiga komponen: K 49,14%, K1 50,35%, K2 49,38%.
- **Timing** relatif terhadap DES-16: DES-20 1,221×, DES-X20+ 1,227× (nominal 20/16 = 1,25, sedikit di bawahnya karena overhead tetap per blok).
- **Ruang kunci**: DES-16 56 bit nominal (estimasi efektif ~55 bit); DES-X20+ 184 bit nominal dengan estimasi efektif ~120 bit yang **hanya merupakan perkiraan literatur untuk DES-X, bukan bukti untuk varian ini**.

Varian ini **edukatif dan tidak untuk produksi**. Laporan ini juga mencatat dengan jujur bahwa desain DES-X murni (tanpa round constants dan tanpa mixing) gagal memenuhi target uji, dan perbaikan itulah yang menjadikan varian bernama DES-X20+.

---

## 2. Dasar Teori DES

### 2.1 Parameter dasar

DES adalah block cipher Feistel dengan parameter berikut (sesuai slide dan diimplementasikan di `des_mod/tables.py` dan `des_mod/core.py`):

- **Ukuran blok:** 64 bit (8 byte). Plaintext dan ciphertext selalu diproses per blok 8 byte.
- **Ukuran kunci eksternal:** 64 bit (8 byte), tetapi **8 bit adalah bit parity** (satu per byte, bit ke-8/terakhir setiap byte) yang dibuang oleh permutasi `PC-1` sehingga kunci efektif adalah **56 bit**.
- **Jumlah putaran:** 16 putaran Feistel.

### 2.2 Struktur Feistel dan alur enkripsi

Setiap putaran Feistel dengan blok 32/32 bit memenuhi

```
L_i = R_{i-1}
R_i = L_{i-1} XOR f(R_{i-1}, K_i)
```

Untuk enkripsi satu blok:

1. Terapkan **Initial Permutation (IP)** pada plaintext 64 bit.
2. Pecah hasil menjadi `L0` (32 bit kiri) dan `R0` (32 bit kanan).
3. Jalankan **16 putaran** dengan subkunci `K_1 … K_16`.
4. Preoutput adalah `R16 || L16` (32 bit kanan-putaran-terakhir diikuti 32 bit kiri-putaran-terakhir), lalu terapkan **IP^-1** untuk memperoleh ciphertext.

Pada kode, langkah ini tampak pada `DES._crypt_block` (`des_mod/core.py`): `left, right = right, left ^ _f_function(right, subkey)` dan `preoutput = (right << 32) | left`, lalu `_permute(..., IP_INV, 64)`. Dekripsi memakai struktur yang sama dengan urutan subkunci dibalik (`_dec_keys = list(reversed(round_keys))`).

**Contoh slide (yang dijadikan uji regresi):**

| Item | Nilai |
|---|---|
| Plaintext | `COMPUTER` (`434f4d5055544552`) |
| Kunci (hex) | `13 34 57 79 9B BC DF F1` |
| Ciphertext (hex) | `56 F1 D5 C8 52 AF 81 3F` |
| State setelah IP | `L0 = FFB87657`, `R0 = 00000683` |

Nilai `L0`/`R0` tersebut diuji di `tests/test_des.py::test_intermediate_l0_r0_matches_slide`. Trace berisi 17 state (putaran 0 sampai 16), dan halaman tool Streamlit menampilkan trace blok pertama dengan fungsi `encrypt_block_with_trace` (`ui/crypto.py`). Sebagai vektor tambahan, `tests/test_des.py` juga menguji `0123456789ABCDEF` → `85e813540f0ab405` dengan kunci yang sama.

### 2.3 Key schedule

1. **PC-1** (64 → 56 bit): membuang 8 bit parity dan mengubah urutan, menghasilkan `C0` (28 bit atas) dan `D0` (28 bit bawah).
2. Setiap putaran, `C` dan `D` digeser kiri melingkar (**left shift wrapping** mod 28) sesuai jadwal standar 16 putaran:

   ```
   [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
   ```

   Total pergeseran 16 putaran = 28 ≡ 0 (mod 28), sehingga offset kumulatif putaran ke-16 kembali ke 0.
3. **PC-2** (56 → 48 bit) mengambil 48 dari 56 bit `C_i || D_i` menjadi subkunci `K_i` 48 bit.

Kode: `DES._key_schedule` di `des_mod/core.py`, dengan tabel `PC1`, `PC2`, `STANDARD_SHIFTS_16` di `des_mod/tables.py`.

### 2.4 Fungsi f (fungsi putaran)

`f(R, K)` pada satu putaran:

1. **Ekspansi E** 32 → 48 bit (menggandakan sebagian bit untuk efek avalanche).
2. **XOR** dengan subkunci `K_i` (48 bit).
3. **8 S-box** (masing-masing 6 → 4 bit): bit luar membentuk baris (0–3), 4 bit tengah membentuk kolom (0–15).
4. **Permutasi P** (32 → 32 bit).

Kode: `_f_function` di `des_mod/core.py`; S-box dan tabel `E`, `P` di `des_mod/tables.py`.

### 2.5 Sifat komplementasi DES

DES memiliki sifat komplementasi:

```
E_{~K}(~P) = ~E_K(P)
```

yakni mengomplemen seluruh bit kunci (64 bit, termasuk parity) dan seluruh bit plaintext menghasilkan komplemen ciphertext. Sifat ini muncul karena untuk setiap putaran, komplemen pada `R` dan pada subkunci saling meniadakan di dalam fungsi `f` (S-box memetakan input terkomplemen ke output terkomplemen). Konsekuensinya, ruang kunci efektif terbagi dua (faktor 2): kunci `K` dan `~K` berpasangan. Inilah dasar catatan "efektif ~55 bit" untuk DES 56 bit.

---

## 3. Desain Modifikasi DES-X20+

Bagian ini mengikuti persis implementasi pada `des_mod/variant.py` (kelas `DESX`), `des_mod/core.py` (`round_constant`, `DES(..., use_round_constants=True)`), dan `des_mod/tables.py` (`SHIFTS_20`, `SHIFTS_24`, `EXTRA_SHIFTS_20`, `EXTRA_SHIFTS_24`).

### 3.1 Ringkasan komponen

| Komponen | Implementasi |
|---|---|
| Blok | 64 bit (tidak berubah) |
| Putaran internal | 20 putaran (`DESX(..., rounds=20)` sebagai default) |
| Jadwal shift | `SHIFTS_20 = STANDARD_SHIFTS_16 + [3, 2, 2, 2]` |
| Round constants | `RK_i' = (RK_i + RC_i) mod 2^48`, `RC_i = int.from_bytes(SHA-256("DES-X20-ROUND-{i}")[:6], "big")` |
| Whitening | `W1 = K1 XOR K2`, `W2 = K2` |
| Enkripsi | `C = DES_RC_K(P XOR W1) XOR W2` |
| Dekripsi | `P = DES_RC_K^{-1}(C XOR W2) XOR W1` |
| Kunci | `K` (8 byte, 56 bit efektif), `K1` (8 byte), `K2` (8 byte) |
| Derivasi | `K, K1, K2 = SHA-256(master)[0:8], [8:16], [16:24]` |
| Validasi kunci | `K` weak/semi-weak ditolak (`WeakKeyError`) |

`DES_RC_K` adalah `DES(K, rounds=20, shifts=SHIFTS_20, use_round_constants=True)`. DES klasik 16 putaran **tidak** memakai round constants (`use_round_constants=False` sebagai default), sehingga perilakunya tetap DES standar dan tetap memenuhi sifat komplementasi.

### 3.2 Whitening dengan key mixing

DES-X murni (Rivest) mendefinisikan `C = DES_K(P XOR K1) XOR K2`. Varian ini memakai **reparameterisasi bijektif**:

```
W1 = K1 XOR K2          W2 = K2
C = DES_RC_K(P XOR W1) XOR W2
P = DES_RC_K^{-1}(C XOR W2) XOR W1
```

Karena `K1 = W1 XOR W2`, pemetaan `(K1, K2) ↔ (W1, W2)` adalah bijeksi (tidak mengurangi ruang kunci). Yang berubah adalah peran kunci: pada DES-X murni, `K2` hanya di-XOR-kan pada output sehingga perubahan 1 bit `K2` **hanya membalik 1 bit ciphertext** (sensitivitas 1/64 = 1,5625%). Dengan mixing, bit yang sama pada `K2` ikut memengaruhi input DES (lewat `W1`), sehingga efeknya melewati seluruh 20 putaran dan berdifusi (~50%). Reparameterisasi ini konsisten dengan kode: `self.w1 = bytes(a ^ b for a, b in zip(k1, k2))`, `self.w2 = k2` (`tests/test_variant.py::test_desx_whitening_formula_and_mixing`).

### 3.3 20 putaran dan jadwal shift

`DES` menerima daftar `shifts` per putaran. Untuk 20 putaran, jadwalnya `STANDARD_SHIFTS_16 + EXTRA_SHIFTS_20` dengan `EXTRA_SHIFTS_20 = [3, 2, 2, 2]`. Offset kumulatif mod 28 setelah 16 putaran standar adalah 0 (lihat 2.3), lalu ditambah:

```
putaran 17: (0 + 3)  = 3
putaran 18: (3 + 2)  = 5
putaran 19: (5 + 2)  = 7
putaran 20: (7 + 2)  = 9
```

Ke-20 offset (`{0, 1, 2, 4, 6, 8, 10, 12, 14, 15, 17, 19, 21, 23, 25, 27}` ditambah `{3, 5, 7, 9}`) unik, sehingga tidak ada subkunci yang berasal dari pasangan `(C, D)` yang sama. Hal ini diuji di `tests/test_des.py::test_cumulative_offsets_unique_16_20_24` (`des20.cumulative_offsets[16:] == [3, 5, 7, 9]`).

**Pitfall yang dihindari.** Bila putaran 17–20 sekadar memakai shift 2 semua (offset 2, 4, 6, 8), offset 2 bertabrakan dengan offset putaran ke-2 pada jadwal standar, sehingga **K17 = K2** dan subkunci berulang. Karena itu dipilih shift 3 pada putaran ke-17 (offset 3 belum terpakai) dan shift 2 setelahnya. Kode menyediakan penjaga `DES.has_duplicate_round_keys()` dan `assert_unique_round_keys()`; `tests/test_des.py::test_no_duplicate_round_keys_random_keys_20_and_24` memeriksa 25 kunci acak untuk 20 dan 24 putaran dan memastikan tidak ada duplikat.

Skema yang sama digunakan untuk 24 putaran (`DES(..., rounds=24, shifts=SHIFTS_24)` dan `DESX(..., rounds=24, shifts=SHIFTS_24)`): `EXTRA_SHIFTS_24 = [3, 2, 2, 2, 2, 2, 3, 2]` dengan offset kumulatif `3, 5, 7, 9, 11, 13, 16, 18` (kembali diuji di test yang sama). Untuk `rounds` lain, `default_shifts` mengambil prefix jadwal standar (≤16), menambah prefix `EXTRA_SHIFTS_20` (17–20) atau `EXTRA_SHIFTS_24` (21–24), dan untuk >24 melanjutkan shift 2.

### 3.4 Round constants 48-bit

Untuk setiap putaran `i` (mulai 1):

```
RC_i  = int.from_bytes(SHA-256("DES-X20-ROUND-{i}")[:6], "big")   # 48 bit
RK_i' = (RK_i + RC_i) mod 2^48
```

Fungsi `round_constant(index)` di `des_mod/core.py`; penambahan dilakukan di `DES._key_schedule` hanya bila `use_round_constants=True`. Round constants hanya aktif pada `DESX` (`use_round_constants=True`), yang dipakai varian DES-X20 di halaman tool; `DES` klasik (16 putaran) dan `DES-20` tanpa whitening tidak memakainya. Pemilihan round constants hanya untuk DES-X20+ dan bukan untuk DES-20 ditegaskan oleh `tests/test_variant.py::test_desx_whitening_formula_and_mixing` (`x.des.use_round_constants is True` sedangkan `DES(k, rounds=20, shifts=SHIFTS_20).use_round_constants is False`).

**Tujuan dan alasan pemutusan komplementasi.**

- DES-X murni hanya memakai XOR: `~(P XOR K1) = ~P XOR K1` (karena komplemen dan XOR dengan konstanta tetap saling menukar), dan `~(mid XOR K2) = ~mid XOR K2`. Maka sifat `E_{~K}(~P) = ~E_K(P)` yang berlaku di DES **tetap berlaku** di DES-X — whitening XOR tidak memutusnya.
- Penjumlahan modulo 2^48 dengan konstanta tidak kompatibel dengan komplemen. Untuk `x` 48-bit dan konstanta `c`:

  ```
  (~x + c) mod 2^48  =  (2^48 - 1 - x + c) mod 2^48
  ~(x + c) mod 2^48  =  (2^48 - 1 - x - c) mod 2^48
  selisih            =  2c mod 2^48
  ```

  Keduanya sama hanya bila `2c ≡ 0 (mod 2^48)`, yakni `c = 0` atau `c = 2^47`. Karena `RC_i` adalah nilai hash yang bukan 0 dan bukan `2^47`, subkunci terkomplemen **tidak lagi** berkorespondensi dengan komplemen subkunci, sehingga jalur komplementasi putus di putaran pertama. Secara algebra: `~K` menghasilkan `RK_i(~K) = ~RK_i(K)` (PC-1/PC-2 hanya memilih dan mengurutkan bit), lalu `(~RK_i + RC_i)` ≠ `~(RK_i + RC_i)` karena alasan di atas.

Ini terverifikasi oleh `tests/test_variant.py::test_round_constants_deterministic_and_apply_on_subkeys` (subkunci dengan RC = `(rk + round_constant(i)) mod 2^48`, dan ciphertext `COMPUTER` berubah) serta `test_round_constants_break_complementation` (0 dari 20 cocok untuk DESX, sedangkan DES klasik tetap komplementatif). Eksperimen penuh: 0/200 (lihat 5.2).

### 3.5 Penolakan weak dan semi-weak key

Daftar di `des_mod/variant.py`:

- 4 **weak key**: `0101010101010101`, `fefefefefefefefe`, `e0e0e0e0f1f1f1f1`, `1f1f1f1f0e0e0e0e`
- 12 **semi-weak key** dalam 6 pasang (`SEMI_WEAK_PAIRS`): `01fe…/fe01…`, `1fe0…/e01f…`, `01e0…/e001…`, `1ffe…/fe1f…`, `011f…/1f01…`, `e0fe…/fee0…` (hex lengkap di Lampiran 9.5)

Deteksi tidak memakai tabel hex, melainkan **membedah `C`/`D` hasil PC-1** (`_split_cd`):

- **Weak key**: `C` dan `D` masing-masing konstan (semua 0 atau semua 1) → `is_weak_key`.
- **Semi-weak key**: `C` dan `D` masing-masing berperiode ≤ 2 (konstan atau selang-seling `0101…`/`1010…`), minimal satu bagian selang-seling → `is_semi_weak_key`.

`check_key(key)` melempar `WeakKeyError` untuk keduanya. `DESX.__init__` memanggil `check_key(k)` sehingga **semua 16 kunci ditolak di varian modifikasi**. Sebaliknya kelas `DES` tidak memeriksa kunci, sehingga DES-16 tetap menerima kunci tersebut dan propertinya terbukti di test:

- `tests/test_variant.py::test_weak_keys_are_involutions`: untuk setiap weak key, `E_K(E_K(P)) = P` dan `D_K(E_K(P)) = P`.
- `tests/test_variant.py::test_semi_weak_pairs_encrypt_decrypt_equivalence`: untuk setiap pasangan, `E_{K1}(P) = D_{K2}(P)` dan sebaliknya.

Di halaman tool Streamlit (`ui/crypto.py::_build_cipher`), `des16` menerima semua kunci; varian lain (`des20`, `desx20`) memanggil `check_key` (atau konstruktor `DESX`) dan menampilkan pesan penolakan `WEAK_KEY_MESSAGE` bila `WeakKeyError` dilempar. Penolakan kunci oleh `DESX` diuji di `tests/test_variant.py::test_desx_rejects_weak_and_semi_weak_keys`. Hanya `DESX` yang juga mengaktifkan round constants.

### 3.6 Derivasi kunci dari master

`derive_keys_from_master(master)` (`des_mod/variant.py`):

```
digest = SHA-256(master_bytes).digest()
K, K1, K2 = digest[0:8], digest[8:16], digest[16:24]
```

- Bila `master` berupa `str`, dienkode UTF-8; bila `bytes`, dipakai apa adanya. **Master key selalu diperlakukan sebagai teks/byte mentah** — string 32 karakter hex tidak didekode sebagai hex pada jalur ini.
- Deterministik dan diuji di `tests/test_variant.py::test_derive_keys_from_master_deterministic`.
- Karena `K` turunan hash, kemungkinan `K` jatuh ke weak/semi-weak sangat kecil, tetapi tetap diperiksa oleh `DESX.__init__` (dan oleh `metrics.key_sensitivity`, yang mengulang pengambilan master bila `K` tidak valid).

### 3.7 Ruang kunci: nominal vs estimasi efektif

| Varian | Nominal | Estimasi efektif | Dasar |
|---|---|---|---|
| DES-16 | 56 bit | ~55 bit | 8 bit parity dibuang PC-1; faktor 2 dari simetri komplementasi (`K` ↔ `~K`) |
| DES-X20+ | 184 bit (`56 + 64 + 64`) | ~120 bit | Perkiraan literatur untuk DES-X (lihat catatan) |

Catatan penting (sesuai `key_space` di `results/experiments.json`):

- **184 bit nominal** = 56 bit `K` efektif (dari 64 bit dengan 8 bit parity) + 64 bit `K1` + 64 bit `K2`. Angka ini **bukan** berarti keamanan 184-bit.
- **~120 bit** adalah **perkiraan literatur untuk DES-X**, dipakai secara indikatif untuk DES-X20+ dan **bukan bukti untuk varian ini**; tidak ada analisis kriptanalitik yang dilakukan di proyek ini untuk memverifikasinya.

### 3.8 Temuan desain: mengapa DES-X murni perlu diperbaiki

Bagian ini dicatat jujur sebagai bagian dari analisis desain (dirangkum dari catatan `meta.notes` di `results/experiments.json`):

1. **Komplementasi tidak terputus pada DES-X murni.** Whitening XOR mempertahankan `E_{~K}(~P) = ~E_K(P)` — sifat ini berasal dari DES dan tetap berlaku karena komplemen menukar dengan XOR konstanta (secara analitis 100%, sesuai `meta.notes`) — sehingga target "komplementasi terputus" gagal. Perbaikannya adalah **round constants 48-bit** pada subkey (aditif mod 2^48), yang secara terukur menurunkan kecocokan menjadi **0/200**.
2. **`K2` tidak berdifusi pada DES-X murni.** Karena `K2` hanya di-XOR-kan pada output, sensitivitasnya **1 bit dari 64 = 1,5625%** (angka analitis yang tercatat di `meta.notes`; eksperimen `key_sensitivity` hanya mengukur varian bermixing). Perbaikannya adalah **key mixing** `W1 = K1 XOR K2`, `W2 = K2` sehingga `K2` juga masuk sebelum DES dan sensitivitasnya terukur **49,38%**.
3. **Flip bit `K` harus memakai bit non-parity.** Delapan bit parity diabaikan DES, sehingga bit flip pada posisi parity tidak mengubah apa pun; eksperimen memilih posisi dari `NON_PARITY_BIT_POSITIONS_64` (56 posisi).
4. **DES klasik 16 putaran tidak memakai round constants** dan tetap memenuhi komplementasi 200/200 — dipertahankan sebagai pembanding.

---

## 4. Metodologi Eksperimen

Suite dijalankan oleh `scripts/run_experiments.py` → `des_mod/metrics.py`, dengan:

| Parameter | Nilai |
|---|---|
| Seed RNG | `20261227` (Python `random.Random`) |
| Sampel SAC | 200 per titik (9 titik putaran) |
| Sampel sensitivitas kunci | 200 per target (K, K1, K2) |
| Sampel komplementasi | 200 per varian |
| Blok timing | 1000 per varian, 9 repetisi bergantian |
| Putaran SAC | 4, 6, 8, 10, 12, 14, 16, 20, 24 |
| Validasi skrip | assert regresi lulus, round-trip lulus, rate sesuai, weak key ditolak, 9 titik SAC, `mean_percent` ∈ [40, 60] |

Hasil ditulis ke `results/experiments.json`. Karena seed tetap, seluruh angka pengukuran non-waktu deterministik; **timing bergantung pada mesin dan beban CPU** sehingga dapat berbeda antar eksekusi.

### 4.1 Definisi metrik

1. **Regresi** (`metrics.regression`): enkripsi `DES("133457799BBCDFF1", 16)("COMPUTER")` dibandingkan dengan `56f1d5c852af813f`.
2. **Round-trip** (`metrics.roundtrip`): untuk `des16`, `des20`, `desx20`, 8 plaintext acak, kunci acak valid (bukan weak/semi-weak); memeriksa `D(E(P)) = P`.
3. **SAC / avalanche** (`metrics.sac_vs_rounds`): untuk tiap jumlah putaran, satu kunci valid acak; 200 kali: ambil plaintext acak, balik **1 bit acak dari 64 bit** (`flip_bit(pt, rng.randrange(64))`), enkripsi kedua plaintext, hitung **jarak Hamming** ciphertext (jumlah bit berbeda dari 64 bit). Metrik: rata-rata (`fmean`) dan simpangan baku populasi (`pstdev`). **Ideal = 32/64 bit.**
4. **Sensitivitas kunci** (`metrics.key_sensitivity`): 200 percobaan per target. Master = 16 byte acak dalam bentuk 32 karakter hex; `derive_keys_from_master(master)` menghasilkan `K, K1, K2` (diulang bila `K` lemah). Satu bit dibalik:
   - `K`: satu posisi non-parity acak (56 posisi), diulang bila `K'` lemah;
   - `K1` dan `K2`: satu posisi acak dari 64 bit.
   Lalu enkripsi plaintext yang sama dengan kunci asli dan kunci termodifikasi via `DESX(..., rounds=20)`, hitung jarak Hamming ciphertext. Metrik: rata-rata bit dan persentase terhadap 64 bit. **Ideal = 50%.**
5. **Komplementasi** (`metrics.complementation`): 200 percobaan per varian.
   - DES-16: kunci acak 8 byte dan plaintext acak; bandingkan `DES(~K).encrypt_block(~P)` dengan `~DES(K).encrypt_block(P)`.
   - DES-X20+: `K` valid acak, `K1`, `K2` acak (tetap), plaintext acak; bandingkan `DESX(~K, K1, K2, 20)(~P)` dengan `~DESX(K, K1, K2, 20)(P)`. Yang dikomplemen hanya `K`.
   Laju = jumlah cocok / 200.
6. **Timing** (`metrics.timing`, dipanggil dengan `blocks=1000, repeats=9`): 1000 plaintext acak dienkripsi per varian; warm-up 200 blok; 9 repetisi dengan urutan varian dibalik tiap repetisi (interleaved) untuk mengurangi bias drift CPU; waktu terbaik (minimum) per varian dipakai. Dilaporkan `blocks_per_sec` dan `relative = bps(DES-16) / bps(varian)`.
7. **Weak key** (`metrics.weak_key_check`): 16 kunci (4 weak + 12 semi-weak); untuk DES-16 diperiksa sifat involusi (`E_K(E_K(P)) = P`) atau pasangan (`E_{K1}(P) = D_{K2}(P)`); untuk varian modifikasi dicatat apakah konstruksi `DESX(K, ...)` melempar `WeakKeyError`.
8. **Ruang kunci** (`metrics.key_space`): tabel nominal vs estimasi efektif (statis, bukan hasil pengukuran).

---

## 5. Hasil dan Pembahasan

Semua angka di bawah disalin dari `results/experiments.json`.

### 5.1 Regresi dan round-trip

| Uji | Nilai |
|---|---|
| Plaintext | `COMPUTER` |
| Kunci | `133457799BBCDFF1` |
| Ciphertext diharapkan | `56f1d5c852af813f` |
| Ciphertext aktual | `56f1d5c852af813f` |
| Status regresi | **Lulus** (`pass = true`) |

| Round-trip | Status |
|---|---|
| `des16` | lulus |
| `des20` | lulus |
| `desx20` | lulus |

Interpretasi: implementasi DES klasik cocok dengan vektor slide acuan, dan struktur enkripsi/dekripsi (termasuk pembalikan urutan subkunci, jadwal 20 putaran, whitening, serta round constants) konsisten dua arah.

### 5.2 Sifat komplementasi

| Varian | Sampel | Cocok | Laju |
|---|---|---|---|
| DES-16 | 200 | 200 | 1,0 |
| DES-X20+ | 200 | 0 | 0,0 |

Pembahasan:

- DES-16 memenuhi `E_{~K}(~P) = ~E_K(P)` pada **seluruh** 200 percobaan, sesuai teori.
- DES-X20+ memberi **0 dari 200** kecocokan — konsisten dengan analisis 3.4: round constants aditif tidak kompatibel dengan komplemen, sehingga sifat komplementasi terputus total pada pengukuran ini.
- Komplementasi yang terputus berarti simetri `K ↔ ~K` yang "membuang" satu bit keamanan DES tidak lagi berlaku untuk `K` pada varian ini. Namun hati-hati: memutus komplementasi **bukan** dengan sendirinya menambah kekuatan kriptografis; dalam proyek ini ia adalah target uji desain, bukan bukti keamanan.

### 5.3 Kunci lemah dan semi-lemah

- Jumlah kunci diperiksa: **16** (4 `weak`, 12 `semi-weak`).
- `des16_involution_or_pair = true` untuk **seluruh 16** kunci: DES-16 memperlihatkan sifat aslinya (weak key sebagai involusi, semi-weak sebagai pasangan enkripsi–dekripsi).
- `modified_rejected = true` untuk **seluruh 16** kunci; `all_modified_rejected = true`.

Pembahasan: penolakan dilakukan di tingkat derivasi `C/D` (bukan daftar hex) sehingga mencakup keempat weak key dan keduabelas semi-weak key DES. Untuk `K` yang diturunkan dari master key, probabilitas jatuh ke salah satu dari 16 kunci ini sangat kecil, tetapi validasi tetap dijalankan. Daftar lengkap 16 kunci ada di Lampiran 9.5.

### 5.4 SAC (avalanche) terhadap jumlah putaran

| Putaran | Rata-rata bit berubah (dari 64) | Simpangan baku | Sampel | Galat baku perkiraan* |
|---:|---:|---:|---:|---:|
| 4 | 30,045 | 5,059 | 200 | 0,358 |
| 6 | 31,72 | 3,910 | 200 | 0,277 |
| 8 | 31,8 | 4,061 | 200 | 0,287 |
| 10 | 31,9 | 4,153 | 200 | 0,294 |
| 12 | 31,93 | 4,022 | 200 | 0,284 |
| 14 | 31,975 | 3,570 | 200 | 0,252 |
| 16 | 32,265 | 4,190 | 200 | 0,296 |
| 20 | 32,22 | 4,109 | 200 | 0,291 |
| 24 | 31,855 | 3,676 | 200 | 0,260 |

\* Galat baku perkiraan = `std / sqrt(200)`; angka ini turunan dari kolom `std`, bukan field terpisah di JSON. Nilai ideal = 32 bit.

Pembahasan:

- Pada **4 putaran** rata-rata baru 30,045 bit (sekitar 46,9% dari 64 bit), jelas di bawah ideal; selisih ~1,96 bit ≈ 5,5× galat baku, sehingga berbeda nyata secara statistik.
- Mulai **6 putaran** nilainya 31,72 bit dan terus mendekati 32; pada **16 putaran** 32,265, **20 putaran** 32,22, **24 putaran** 31,855.
- Peningkatan **16 → 20 putaran bersifat marginal**: selisih −0,045 bit, jauh lebih kecil dari galat baku (~0,3 bit). Bahkan titik tertinggi (16 putaran, 32,265) dan titik terendah di kelompok atas (24 putaran, 31,855) berselisih 0,41 bit — masih dalam orde satu galat baku per titik (~0,3 bit). Dengan 200 sampel, **tidak dapat disimpulkan** ada perbedaan nyata antar 16, 20, dan 24 putaran. Secara jujur: data ini hanya menunjukkan bahwa ketiganya sudah berada di sekitar ideal 32/64, bukan bahwa 20 putaran "lebih baik" dari 16.
- Kaitan teori: satu bit plaintext menyebar melalui ekspansi `E`, S-box non-linear, dan permutasi `P`; setelah beberapa putaran efeknya mencapai hampir seluruh 64 bit sehingga ciphertext berbeda ~32 bit. Ini sesuai dengan fungsi avalanche yang diharapkan dari cipher blok.

### 5.5 Sensitivitas kunci DES-X20+

| Target | Rata-rata bit berubah | Persentase | Ideal | Percobaan |
|---|---:|---:|---:|---:|
| K | 31,45 | 49,14% | 50% | 200 |
| K1 | 32,225 | 50,35% | 50% | 200 |
| K2 | 31,6 | 49,38% | 50% | 200 |

Pembahasan:

- Ketiga komponen berada dalam kisaran ~1–2% dari ideal 50%. Dengan asumsi jarak Hamming per percobaan mendekati Binomial(64, ½) (simpangan ~4 bit), galat baku rata-rata 200 percobaan sekitar 4/√200 ≈ 0,28 bit ≈ 0,44%; maka K (49,14%) berjarak ~2 galat baku, K1 (50,35%) ~0,8, K2 (49,38%) ~1,4. Semuanya masih konsisten dengan 50% dalam batas sampel.
- Hasil ini membuktikan efek **key mixing**: `K2` yang pada DES-X murni hanya menggeser 1 bit output (1,5625%) kini mengubah ~49% bit ciphertext karena masuk lewat `W1 = K1 XOR K2` sebelum DES (dan lewat `W2 = K2` sesudahnya).
- Untuk `K`, bit yang dibalik dibatasi ke posisi non-parity (56 posisi) karena 8 bit parity tidak dipakai PC-1; jika bit parity yang dibalik, sensitivitas akan terukur 0%.

### 5.6 Timing

Pengukuran: 1000 blok per varian, 9 repetisi interleaved, waktu terbaik (minimum) dipakai.

| Varian | Waktu terbaik (detik) | Blok/detik | Relatif terhadap DES-16 |
|---|---:|---:|---:|
| DES-16 | 0,090872 | 11.004,50 | 1,000× |
| DES-20 | 0,110955 | 9.012,68 | 1,221× |
| DES-X20 | 0,111457 | 8.972,03 | 1,227× |

Pembahasan:

- Rasio nominal 20/16 = 1,25; terukur 1,221× (DES-20) dan 1,227× (DES-X20), **sedikit di bawah 1,25**. Penyebab yang wajar: biaya tetap per blok (permutasi `IP` dan `IP^-1`, pemanggilan fungsi Python, unpacking state) tidak ikut bertambah ketika putaran bertambah, sehingga rasionya teredam ke bawah.
- DES-X20+ hanya sekitar 0,45% lebih lambat dari DES-20 (rasio 1,227/1,221 ≈ 1,0045; 8.972,0 vs 9.012,7 blok/detik); dua XOR 64-bit per blok untuk whitening hampir tidak terasa dibanding biaya satu putaran. Selisih sekecil ini berada dalam orde noise pengukuran, sehingga tidak dapat ditafsirkan sebagai perbedaan bermakna.
- Angka absolut (blok/detik) bergantung pada mesin dan implementasi Python murni; yang dapat dibandingkan hanyalah rasionya pada mesin yang sama. Timing juga tidak deterministik antar eksekusi, berbeda dengan metrik lain.

### 5.7 Ruang kunci

| Varian | Nominal | Estimasi efektif | Catatan |
|---|---:|---:|---|
| DES-16 | 56 bit | ~55 bit | Efektif ~55 bit karena faktor 2 komplementasi |
| DES-X20+ | 184 bit | ~120 bit | Estimasi literatur ~120 bit untuk DES-X (perkiraan indikatif untuk DES-X20+, bukan bukti untuk varian ini); 184 bit nominal **bukan** berarti keamanan 184-bit |

Pembahasan: 184 bit = 56 (K efektif) + 64 (K1) + 64 (K2). Angka ~120 bit adalah perkiraan literatur untuk konstruksi DES-X (dengan ruang kunci 56 + 64 + 64), yang memperhitungkan kriptanalisis yang diketahui terhadap DES dan struktur whitening; proyek ini **tidak** melakukan serangan atau pembuktian sendiri, sehingga angka itu harus dibaca sebagai indikatif. Yang dapat disimpulkan dari kode: kunci `K` tetap dibatasi 56 bit efektif (dengan 8 bit parity diabaikan), dan `K1`/`K2` masing-masing 64 bit penuh.

### 5.8 Pembahasan keterkaitan hasil dengan teori

1. **Regresi lulus** karena implementasi memakai tabel standar (`IP`, `IP^-1`, `PC-1`, `PC-2`, `E`, `P`, 8 S-box) dan urutan langkah yang benar (termasuk preoutput `R16 || L16`); vektor slide `COMPUTER` dan state `L0/R0` terverifikasi.
2. **Komplementasi DES-16 = 100%** sesuai sifat matematis DES; **DES-X20+ = 0%** sesuai perhitungan `2·RC_i mod 2^48 ≠ 0` untuk round constants yang dipakai.
3. **SAC mendekati 32** pada putaran cukup karena difusi ekspansi + S-box + P; nilai 4 putaran yang lebih rendah (30,045) menunjukkan difusi belum penuh, dan perbedaan 16/20/24 tidak terbedakan karena keterbatasan sampel.
4. **Sensitivitas kunci ~50% untuk K, K1, K2** sesuai harapan cipher blok yang baik dan merupakan konsekuensi langsung key mixing `W1 = K1 XOR K2`.
5. **Timing ~1,22–1,23×** konsisten dengan pertambahan 4 putaran (25% lebih banyak putaran) dikurangi porsi biaya tetap per blok.
6. **Penolakan kunci lemah** menutup kelemahan struktural DES pada kunci `K`; tetap perlu dicatat bahwa ini tidak memperbaiki blok 64-bit maupun S-box asli.

---

## 6. Demo Web "DES Lab"

Demo web adalah aplikasi **Streamlit** (`streamlit_app.py`) yang menyajikan lima variasi desain bergaya design system Raycast (`ui/raycast.css`, `ui/variations.css`, `ui/streamlit.css`). Halaman dirakit oleh paket `ui/` (`theme.py`, `data.py`, `crypto.py`, `dashboard.py`, `landing.py`, `tool.py`); enkripsi/dekripsi memanggil `des_mod` langsung di proses Python.

### 6.1 Cara menjalankan

```bash
conda activate des-mods
streamlit run streamlit_app.py
```

Buka `http://localhost:8501`. Port lain dapat dipakai lewat opsi `--server.port`, misalnya `streamlit run streamlit_app.py --server.port 8502`. Jika environment `des-mods` belum ada, buat dari definisi dengan `conda env create -f environment.yml` lalu `conda activate des-mods` (alternatif pip: `pip install -r requirements.txt`).

### 6.2 Desain baru bergaya Raycast dan lima variasi

Desain mengikuti referensi design system Raycast: background `#07080a`, surface `#434345`, primary `#56c2ff` (on-primary `#ffffff`; pada implementasi, teks di atas isian brand memakai `#07080a` agar kontras terjaga), font Inter untuk display/heading, SF Pro Text (font sistem, fallback Inter) untuk body, dan Geist Mono untuk hex/angka. Font Inter dan Geist Mono disematkan sebagai data URI base64 oleh `ui/theme.py` dari `assets/fonts/` sehingga tidak ada request eksternal. Tema gelap Streamlit diatur di `.streamlit/config.toml`. Semua variasi memakai merek "DES Lab"; switcher V1–V5 di topbar tersedia di semua halaman.

Terdapat **lima variasi** dengan route landing dan route tool masing-masing:

| Variasi | Route landing | Route tool | Penekanan |
|---|---|---|---|
| V1 Launcher | `/v1` | `/v1-tool` | Hero berpusat dengan jendela launcher berisi vektor uji statis, grid bento hasil, dashboard |
| V2 Split Workbench | `/v2` | `/v2-tool` | Hero dua kolom + panel konsol, dashboard panel padat |
| V3 Data-first | `/v3` | `/v3-tool` | Dashboard eksperimen memimpin (regresi, komplementasi, SAC, sensitivitas, timing), tautan tool menonjol |
| V4 Editorial | `/v4` | `/v4-tool` | Tipografi besar, narasi mengapa DES dimodifikasi, tool sebagai tautan/bagian, dashboard naratif |
| V5 Spotlight | `/v5` | `/v5-tool` | Minimal satu kolom, kartu spotlight dengan baris tool dan pintasan, dashboard kolom sempit |

Aturan route dan pemisahan halaman:

- `/` menyajikan landing **V1 Launcher** (default; sama dengan `/v1`), didaftarkan lewat `st.navigation` + `st.Page` di `streamlit_app.py`.
- Landing (`/v1`–`/v5`) **tidak memuat formulir input**. Isinya adalah vektor uji DES klasik yang statis (`COMPUTER`, kunci `133457799BBCDFF1`, ciphertext `56F1D5C852AF813F`, dibaca dari `results/experiments.json`), tautan ke halaman tool, dan dashboard hasil eksperimen.
- Formulir input ada di halaman tool terpisah (`/v1-tool`–`/v5-tool`): pilihan varian **DES-16 / DES-20 / DES-X20**, input plaintext (nilai awal `COMPUTER`), **Kunci (8 byte)** teks bebas tepat 8 byte UTF-8 (nilai awal `kunci-16`) atau *Master key* (DES-X20, nilai awal `des-x20-demo`), input ciphertext, tombol **Enkripsi** dan **Dekripsi**, serta area hasil berisi ciphertext + biner (atau plaintext + hex), kunci turunan `K, K1, K2`, pre-whitening untuk DES-X20, dan tabel proses per putaran (`L`/`R` hex, blok pertama) dalam expander. Di bawah kolom kunci ada umpan balik live yang diperbarui saat mengetik: penghitung byte, label status, dan pesan validasi (rincian di bagian 6.3).

Dashboard pada semua variasi memuat uji regresi DES-16 dan sifat komplementasi, grafik SAC SVG + tabel per putaran, sensitivitas kunci, waktu komputasi, kunci lemah, ruang kunci, serta metode dan batasan. Semua angka dashboard dibaca dari `results/experiments.json` lewat `ui/data.py` (berkas divalidasi kunci wajibnya); tidak ada angka cadangan/karangan di kode UI. Grafik SAC dirender sebagai SVG di `ui/dashboard.py`. Bila `results/experiments.json` tidak ada, rusak, atau tidak lengkap, dashboard menampilkan pesan kesalahan yang menyarankan menjalankan `python scripts/run_experiments.py`.

### 6.3 Aturan input halaman tool

Enkripsi/dekripsi halaman tool dijalankan oleh `ui/crypto.py` yang memanggil `des_mod` langsung di proses Python (tidak ada server atau HTTP API internal).

| Aspek | Aturan |
|---|---|
| Varian di UI | `des16`, `des20`, `desx20` |
| Kunci DES-16 / DES-20 | Label **Kunci (8 byte)**: teks bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol; nilai awal `kunci-16`); bit parity diabaikan |
| Kunci DES-X20 | *Master key* teks bebas (nilai awal `des-x20-demo`) yang diturunkan menjadi `K, K1, K2` lewat SHA-256 |
| Plaintext | Teks UTF-8; padding PKCS#7 hanya bila panjang byte bukan kelipatan 8; bila sudah kelipatan 8 tidak ditambah padding |
| Ciphertext | Wajib kelipatan 16 karakter hex (8 byte) |
| Dekripsi | Padding PKCS#7 dilepas bila valid; bila tidak, byte mentah dicoba dibaca sebagai UTF-8. `plaintext_hex` selalu berisi byte mentah; bila bukan UTF-8 valid, hex mentah yang ditampilkan |
| Weak/semi-weak key | `des20` dan `desx20` menolak `K` yang weak/semi-weak dan menampilkan pesan penolakan; `des16` menerima semua kunci |
| Validasi live kunci | Di bawah kolom kunci, `ui/crypto.py::key_feedback` menghitung keadaan kunci saat mengetik; `ui/tool.py::_render_key_field` merendernya sebagai `@st.fragment` dengan `st.text_input(..., live=True)` (Streamlit 1.69, tanpa JS/komponen kustom). Penghitung byte `X / 8 byte` (DES-16/DES-20) atau `X byte` (master key DES-X20); label `Kosong`, `Kurang`, `Lebih`, `Kuat`, `Lemah (weak)`, `Lemah (semi-weak)`; memeriksa weak/semi-weak key DES, DES-X20 memeriksa `K` turunan; state `valid` mengikuti validasi submit |
| Hasil enkripsi | Ciphertext hex, biner, kunci turunan `K, K1, K2` (DES-X20), pre-whitening (DES-X20), trace `L`/`R` per putaran blok pertama |
| Hasil dekripsi | Plaintext (atau hex mentah), plaintext hex, catatan padding, kunci turunan |
| Kesalahan input | Ditampilkan inline di panel hasil halaman tool |

Validasi kunci DES-16/DES-20 berbasis byte, bukan jumlah karakter: kunci kosong ditolak dengan pesan "Kunci tidak boleh kosong.", sedangkan panjang yang bukan tepat 8 byte UTF-8 ditolak dengan pesan "Kunci harus tepat 8 byte UTF-8 (saat ini N byte)." Simbol ASCII seperti `?!><` masing-masing 1 byte (misalnya `?!><abcd` valid), sedangkan karakter beraksen atau emoji dapat memakan 2–4 byte sehingga 8 byte tidak selalu sama dengan 8 karakter. Teks bantuan kolom: "Teks bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol); bit parity diabaikan."

Umpan balik live di bawah kolom kunci memakai label `Kosong`, `Kurang`, `Lebih`, `Kuat`, `Lemah (weak)`, dan `Lemah (semi-weak)` (serta `Tidak valid` bila master key DES-X20 gagal diderivasi), dengan tone `ok`/`warn`/`bad`/`muted` dan simbol sesuai tone (`✓` ok, `!` warn, `×` bad, `·` muted) yang selalu disertai teks; markup memakai `role="status" aria-live="polite"` dan kelas `.st-key-field-key .field__status*` di `ui/theme.py`. Untuk DES-16/DES-20 penghitung byte berbentuk `X / 8 byte` dengan pesan seperti "Kunci belum diisi; isi tepat 8 byte UTF-8.", "Baru {n} dari 8 byte; kunci harus tepat 8 byte UTF-8.", "Kelebihan {n-8} byte; kunci harus tepat 8 byte UTF-8.", dan "Kuat: 8 byte UTF-8 dan bukan weak/semi-weak key DES."; kunci weak/semi-weak DES-16 dilabeli `Lemah` dengan pesan "Weak key DES; DES-16 tetap menerima, tapi kuncinya lemah." (atau semi-weak) karena DES-16 tetap menerima, sedangkan DES-20 menampilkan "Weak key DES; akan ditolak oleh DES-20." (atau semi-weak). DES-X20 memakai penghitung `X byte` (master key bebas panjang) dan memeriksa `K` hasil derivasi SHA-256: "Master key tidak boleh kosong.", "Kuat: K turunan bukan weak/semi-weak key DES.", "K turunan termasuk weak key DES; akan ditolak oleh DES-X20." / "... semi-weak ...", serta pesan defensif "Master key tidak dapat diproses." bila derivasi gagal.

`key_feedback` memakai aturan validasi yang sama dengan submit (`_parse_text_key`, `_resolve_keys`, `_build_cipher`), sehingga state `valid`-nya cocok dengan hasil tombol Enkripsi/Dekripsi. Kunci yang sengaja dikosongkan tetap kosong pada rerun penuh (misalnya menekan Enkripsi menampilkan "Kunci tidak boleh kosong." alih-alih kembali ke default), sedangkan berpindah varian mengembalikan kunci ke default varian (`kunci-16` atau `des-x20-demo`). Implementasi live memakai fragmen Streamlit (`@st.fragment`) dengan `st.text_input(..., live=True)` bawaan Streamlit 1.69; tidak ada JavaScript atau komponen kustom.

---

## 7. Keterbatasan dan Catatan Keamanan

1. **Bukan untuk produksi.** Seluruh kode ditulis untuk pembelajaran; Python murni, tanpa hardening, tanpa mode operasi aman (antarmuka memproses blok secara independen/ECB).
2. **Blok tetap 64-bit.** Dengan blok 64-bit, untuk mode ECB generik birthday bound sekitar 2^32 blok; ini batas struktural DES yang tidak diubah oleh varian.
3. **S-box dan permutasi asli DES.** Varian hanya mengubah jumlah putaran, jadwal shift, round constants, dan whitening; ketahanan terhadap kriptanalisis diferensial/linear mengikuti DES asli dan **tidak dianalisis secara formal** dalam proyek ini.
4. **Uji statistik bersampel terbatas (200).** SAC, sensitivitas kunci, dan komplementasi diukur dengan 200 sampel; galat baku SAC ~0,26–0,36 bit dan sensitivitas kunci ~0,44%, sehingga perbedaan kecil (mis. 16 vs 20 putaran) tidak dapat disimpulkan.
5. **Estimasi ~120 bit bukan bukti.** Angka itu adalah perkiraan literatur untuk DES-X; tidak ada serangan atau pembuktian yang dilakukan untuk DES-X20+. 184 bit nominal tidak berarti keamanan 184-bit.
6. **Timing tidak deterministik.** Bergantung pada mesin, versi Python, dan beban; hanya rasio relatif pada eksekusi yang sama yang bermakna, dan selisih DES-20 vs DES-X20 (~0,45%) berada dalam noise.
7. **Round constants dan key mixing adalah modifikasi edukatif.** Keduanya memenuhi target uji (komplementasi terputus, K1/K2 berdifusi ~50%), tetapi tidak dapat ditafsirkan sebagai jaminan kekuatan kriptografis.
8. **Untuk keamanan nyata** gunakan algoritma terstandar dan terawat seperti **AES-GCM** atau **ChaCha20-Poly1305** (dengan manajemen kunci dan nonce yang benar), bukan DES maupun varian ini.

---

## 8. Kesimpulan

1. Implementasi DES klasik 16 putaran **benar** menurut vektor slide: `COMPUTER` dengan kunci `133457799BBCDFF1` menghasilkan `56F1D5C852AF813F`, state setelah IP `L0 = FFB87657`, `R0 = 00000683`, dan seluruh test lulus, mencakup tabel, key schedule, round-trip, varian, metrik, serta antarmuka Streamlit.
2. Varian **DES-X20+** berhasil memenuhi target desain yang ditetapkan:
   - 20 putaran dengan offset kumulatif unik `3, 5, 7, 9` sehingga tidak ada subkunci berulang;
   - round constants 48-bit memutus sifat komplementasi (**200/200 → 0/200**);
   - key mixing `W1 = K1 XOR K2` membuat `K, K1, K2` sama-sama berdifusi (**49,14% / 50,35% / 49,38%**);
   - seluruh 16 weak/semi-weak key ditolak pada `K`, sementara DES-16 tetap memperlihatkan sifat aslinya.
3. Kinerja: DES-X20+ sekitar **1,227×** waktu DES-16 (DES-20 **1,221×**), atau ~8.972 blok/detik vs ~11.005 blok/detik pada mesin pengukuran — biaya tambahan 4 putaran dan whitening wajar dan dekat dengan rasio nominal 1,25×.
4. SAC menunjukkan difusi yang baik setelah beberapa putaran (30,045 bit pada 4 putaran → ~32 bit pada 12–24 putaran), dengan catatan bahwa perbedaan antar 16/20/24 putaran **tidak signifikan** pada 200 sampel.
5. Ruang kunci DES-X20+ 184 bit nominal dengan estimasi literatur ~120 bit; angka itu indikatif dan bukan bukti. Varian ini **edukatif**, bukan untuk produksi.

---

## 9. Lampiran

### 9.1 Daftar file utama

| File | Peran |
|---|---|
| `des_mod/tables.py` | Tabel standar DES: `IP`, `IP_INV`, `PC1`, `PC2`, `E`, `P`, `S_BOXES`, `STANDARD_SHIFTS_16`, `EXTRA_SHIFTS_20 = [3,2,2,2]`, `EXTRA_SHIFTS_24 = [3,2,2,2,2,2,3,2]`, `SHIFTS_20`, `SHIFTS_24` |
| `des_mod/core.py` | Kelas `DES` (rounds, shifts, `use_round_constants`), `_f_function`, `round_constant`, `default_shifts`, `offsets_unique`, `has_duplicate_round_keys`, `assert_unique_round_keys`, enkripsi/dekripsi blok dan trace |
| `des_mod/variant.py` | Kelas `DESX`, `WeakKeyError`, `WEAK_KEYS` (4), `SEMI_WEAK_KEYS` (12), `SEMI_WEAK_PAIRS` (6), `is_weak_key`, `is_semi_weak_key`, `check_key`, `derive_keys_from_master`, padding PKCS#7 multi-blok |
| `des_mod/metrics.py` | `regression`, `roundtrip`, `key_space`, `complementation`, `weak_key_check`, `sac_vs_rounds`, `key_sensitivity`, `timing`, `hamming_distance`, `flip_bit`, `random_valid_key` |
| `scripts/run_experiments.py` | Membangkitkan dan memvalidasi `results/experiments.json` (seed `20261227`) |
| `results/experiments.json` | Data hasil eksperimen (sumber seluruh angka laporan) |
| `streamlit_app.py` | Entry Streamlit: `st.set_page_config`, injeksi CSS tema, dan `st.navigation` 11 halaman (`/`, `/v1`–`/v5`, `/v1-tool`–`/v5-tool`) |
| `ui/theme.py` | Bundel CSS (font Inter + Geist Mono sebagai data URI base64), topbar + switcher V1–V5, footer |
| `ui/data.py` | Loader/validator `results/experiments.json` (kunci wajib) dan formatter angka gaya Indonesia |
| `ui/crypto.py` | Enkripsi/dekripsi yang memanggil `des_mod` langsung, aturan padding PKCS#7, pesan penolakan weak key, umpan balik live kunci (`key_feedback`) |
| `ui/dashboard.py` | Panel dashboard eksperimen, grafik SAC SVG, dan tabel |
| `ui/landing.py` | Lima landing page bergaya Raycast (V1 Launcher, V2 Split Workbench, V3 Data-first, V4 Editorial, V5 Spotlight) tanpa form input |
| `ui/tool.py` | Widget halaman tool enkripsi/dekripsi (termasuk field kunci live `@st.fragment`), hasil, dan trace per putaran |
| `ui/raycast.css`, `ui/variations.css`, `ui/streamlit.css` | Design system Raycast, penyesuaian per variasi, dan override DOM/widget Streamlit |
| `.streamlit/config.toml` | Tema gelap Raycast untuk Streamlit |
| `assets/favicon.svg`, `assets/fonts/` | Favicon dan font `inter-latin.woff2`, `geist-mono-latin.woff2` |
| `tests/test_tables.py` | Bentuk tabel, S-box, jadwal shift, pasangan `IP`/`IP_INV` |
| `tests/test_des.py` | Regresi slide, state `L0/R0`, vektor standar, round-trip 16/20/24, keunikan offset, tidak ada round key duplikat, input invalid |
| `tests/test_variant.py` | Daftar weak/semi-weak, sifat involusi/pasangan, derivasi master, formula whitening & mixing, round constants, komplementasi terputus, penolakan kunci, PKCS#7 |
| `tests/test_metrics.py` | Metrik Hamming/flip bit, regresi, round-trip, komplementasi, weak key, SAC, sensitivitas, ruang kunci, timing |
| `tests/test_ui_crypto.py` | Test logika `ui.crypto` dan `ui.data`: vektor regresi DES-16, padding PKCS#7, round-trip DES-16/20/X20, derivasi kunci & pre-whitening DES-X20, trace, penolakan weak/semi-weak key, `key_feedback` (validasi live), input tidak valid, dekripsi teks 8-byte non-padded, validasi `results/experiments.json` |
| `tests/test_ui.py` | Test antarmuka Streamlit via `streamlit.testing.v1.AppTest`: landing tanpa form input/widget, halaman tool memiliki widget (3 input teks, radio varian, tombol Enkripsi/Dekripsi), umpan balik live kunci, round-trip DES-16 dan DES-X20 (master key `des-x20-demo`), serta pesan penolakan weak key |
| `environment.yml`, `requirements.txt` | Definisi lingkungan (`des-mods`: python 3.11, numpy, pytest, streamlit 1.69.0 via pip) dan pin pip (streamlit 1.69.0, numpy 2.4.6, pytest 9.2.0) |

### 9.2 Perintah reproduksi

```bash
# 1. (opsional) buat lalu aktivasi lingkungan dari definisi
conda env create -f environment.yml
conda activate des-mods

# 2. jalankan test (pytest)
pytest -q

# 3. bangkitkan ulang hasil eksperimen -> results/experiments.json
python scripts/run_experiments.py

# 4. jalankan web demo -> http://localhost:8501 (V1 default; /v1../v5, /vN-tool)
streamlit run streamlit_app.py
```

### 9.3 Ringkasan halaman dan alur tool

| Route | Isi | Sumber data |
|---|---|---|
| `/` | Landing V1 Launcher (default) | `results/experiments.json` |
| `/v1` … `/v5` | Landing lima variasi (tanpa form input), vektor uji statis, dashboard | `results/experiments.json` lewat `ui/data.py` |
| `/v1-tool` … `/v5-tool` | Tool enkripsi/dekripsi, hasil, dan trace | `ui/crypto.py` → `des_mod` (di proses Python) |

Aturan input halaman tool dirangkum di bagian 6.3. Kesalahan validasi (kunci DES-16/DES-20 kosong atau bukan tepat 8 byte UTF-8, plaintext kosong, ciphertext bukan kelipatan 16 karakter hex, master key kosong, weak/semi-weak key ditolak) ditampilkan sebagai pesan inline di panel hasil halaman tool, bukan kode status HTTP; umpan balik live di bawah kolom kunci sudah menunjukkan penghitung byte, label status, dan peringatan sebelum tombol ditekan.

### 9.4 Vektor uji

| Plaintext | Kunci | Ciphertext / hasil | Sumber |
|---|---|---|---|
| `COMPUTER` (`434f4d5055544552`) | `133457799BBCDFF1` | `56f1d5c852af813f` | Regresi slide; `tests/test_des.py`, `tests/test_metrics.py` |
| `COMPUTER` (trace) | `133457799BBCDFF1` | `L0 = ffb87657`, `R0 = 00000683`, 17 state (0..16) | `tests/test_des.py::test_intermediate_l0_r0_matches_slide` |
| `0123456789ABCDEF` | `133457799BBCDFF1` | `85e813540f0ab405` | `tests/test_des.py::test_standard_vector_0123456789abcdef` |
| `COMPUTER` (DES-X20, trace) | `K = 133457799BBCDFF1`, `K1 = 1111111111111111`, `K2 = 2222222222222222` | `W1 = 3333333333333333`; pre-whitening `707c7e6366677661` (= `P XOR W1`); trace 21 state (0..20); `post_whitening_hex = cipher_hex` | `des_mod/variant.py::DESX.encrypt_block_with_trace`; ditampilkan di halaman tool (`ui/crypto.py`) |
| `abc` (teks, padding) | `133457799BBCDFF1` | `plaintext_hex = 6162630505050505`, `padded = true` | Aturan padding `ui/crypto.py::encrypt_text` |
| `0000000000000000` (dekripsi) | `133457799BBCDFF1` | `9efdfc5c2b5cd585`, `plaintext_text = null` | Aturan dekripsi `ui/crypto.py::decrypt_text` |

### 9.5 Daftar 16 kunci weak dan semi-weak yang diuji

| No | Hex kunci | Label | Sifat DES-16 | Ditolak varian modifikasi |
|---:|---|---|---|---|
| 1 | `0101010101010101` | weak | involusi | ya |
| 2 | `fefefefefefefefe` | weak | involusi | ya |
| 3 | `e0e0e0e0f1f1f1f1` | weak | involusi | ya |
| 4 | `1f1f1f1f0e0e0e0e` | weak | involusi | ya |
| 5 | `01fe01fe01fe01fe` | semi-weak | pasangan `fe01…` | ya |
| 6 | `fe01fe01fe01fe01` | semi-weak | pasangan `01fe…` | ya |
| 7 | `1fe01fe00ef10ef1` | semi-weak | pasangan `e01f…` | ya |
| 8 | `e01fe01ff10ef10e` | semi-weak | pasangan `1fe0…` | ya |
| 9 | `01e001e001f101f1` | semi-weak | pasangan `e001…` | ya |
| 10 | `e001e001f101f101` | semi-weak | pasangan `01e0…` | ya |
| 11 | `1ffe1ffe0efe0efe` | semi-weak | pasangan `fe1f…` | ya |
| 12 | `fe1ffe1ffe0efe0e` | semi-weak | pasangan `1ffe…` | ya |
| 13 | `011f011f010e010e` | semi-weak | pasangan `1f01…` | ya |
| 14 | `1f011f010e010e01` | semi-weak | pasangan `011f…` | ya |
| 15 | `e0fee0fef1fef1fe` | semi-weak | pasangan `fee0…` | ya |
| 16 | `fee0fee0fef1fef1` | semi-weak | pasangan `e0fe…` | ya |

(Data dari `weak_key.checked` di `results/experiments.json`; semua `des16_involution_or_pair = true` dan `modified_rejected = true`.)
