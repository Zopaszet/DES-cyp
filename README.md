# DES Lab: DES klasik dan varian DES-X20+

Repositori ini berisi implementasi Python **DES klasik** (16 putaran) dan **varian modifikasi DES-X20+**
(DES-X dengan 20 putaran, round constants 48-bit, whitening key mixing, dan penolakan weak/semi-weak key),
beserta suite eksperimen, test, dan aplikasi web **Streamlit** bernama **DES Lab**.

Proyek ini bersifat **edukatif**: dipakai untuk mempelajari struktur internal DES, menguji sifat-sifat
statistiknya, dan membandingkan perilakunya dengan varian modifikasi. **Bukan untuk produksi.**

## Ringkasan fitur

- Implementasi DES murni Python dengan jumlah putaran dan jadwal rotasi kunci yang dapat dikonfigurasi
  (16, 20, 24 putaran) dan tabel standar `IP`, `IP^-1`, `PC-1`, `PC-2`, `E`, `P`, delapan S-box
  (`des_mod/tables.py`, `des_mod/core.py`).
- Varian **DES-X20+** (`des_mod/variant.py`): whitening `W1 = K1 XOR K2`, `W2 = K2`,
  `C = DES_RC_K(P XOR W1) XOR W2`, `P = DES_RC_K^-1(C XOR W2) XOR W1`; 20 putaran dengan jadwal
  `STANDARD_SHIFTS_16 + [3, 2, 2, 2]`; round constants 48-bit pada subkey; penolakan 4 weak key + 12
  semi-weak key DES; derivasi `K, K1, K2` dari master key lewat SHA-256.
- Suite eksperimen deterministik (`scripts/run_experiments.py`): uji regresi vektor slide, round-trip,
  sifat komplementasi, SAC terhadap jumlah putaran, sensitivitas kunci, timing, weak key, ruang kunci.
  Hasil ditulis ke `results/experiments.json`.
- Test pytest untuk inti DES, tabel, varian, metrik eksperimen, dan antarmuka Streamlit (`tests/`).
- Aplikasi web **DES Lab** berbasis **Streamlit** (`streamlit_app.py` + paket `ui/`): satu halaman tool
  bergaya design system Raycast dengan pemilih varian **DES-16 / DES-20 / DES-X20** berupa tombol
  tersegmentasi, input plaintext, kunci dengan umpan balik live, input ciphertext, tombol
  Enkripsi/Dekripsi, hasil, dan trace per putaran. Suite eksperimen dan `results/experiments.json`
  tetap ada, tetapi tidak ditampilkan di UI. Lima variasi desain lama (V1–V5) diarsipkan di
  [`VERSI-DESAIN.md`](VERSI-DESAIN.md).

## Struktur folder

```
DES/
├── des_mod/                 # pustaka inti
│   ├── tables.py            # tabel standar DES: IP, IP^-1, PC-1, PC-2, E, P, S-box, jadwal shift
│   ├── core.py              # kelas DES: key schedule, fungsi f, enkripsi/dekripsi blok, round constants
│   ├── variant.py           # DESX (DES-X20+), weak/semi-weak key, derivasi kunci dari master
│   ├── metrics.py           # fungsi metrik eksperimen (SAC, timing, komplementasi, dll.)
│   └── __init__.py
├── scripts/
│   └── run_experiments.py   # bangkitkan results/experiments.json
├── results/
│   └── experiments.json     # hasil eksperimen terakhir (dibangkitkan skrip di atas)
├── streamlit_app.py         # entry Streamlit: set_page_config + inject CSS + render tool tunggal
├── ui/
│   ├── __init__.py
│   ├── theme.py             # bundel CSS (font base64, raycast.css, streamlit.css, CSS tool), masthead, inject_css
│   ├── crypto.py            # enkripsi/dekripsi (memanggil des_mod langsung), aturan padding PKCS#7, key_feedback
│   ├── tool.py              # satu halaman tool: toggle varian, input, umpan balik live, hasil, trace
│   ├── raycast.css          # token & komponen design system Raycast
│   └── streamlit.css        # override DOM/widget Streamlit
├── .streamlit/
│   └── config.toml          # tema gelap Raycast untuk Streamlit
├── assets/
│   ├── favicon.svg
│   └── fonts/
│       ├── inter-latin.woff2
│       └── geist-mono-latin.woff2
├── tests/
│   ├── conftest.py
│   ├── test_tables.py       # tabel, S-box, jadwal shift
│   ├── test_des.py          # regresi slide, vektor standar, round-trip, keunikan offset
│   ├── test_variant.py      # DES-X20+, weak/semi-weak key, derivasi kunci, round constants
│   ├── test_metrics.py      # metrik eksperimen
│   ├── test_ui_crypto.py    # logika ui.crypto: vektor regresi, roundtrip, trace, weak key, key_feedback, error input
│   └── test_ui.py           # antarmuka Streamlit (AppTest): satu halaman tool, toggle varian, live feedback, roundtrip
├── environment.yml          # conda env `des-mods` (python 3.11, numpy, pytest, streamlit 1.69.0)
├── requirements.txt         # pin versi pip: streamlit 1.69.0, numpy 2.4.6, pytest 9.2.0
├── VERSI-DESAIN.md          # arsip lima variasi desain V1–V5 (tidak dipakai UI)
├── LAPORAN.md               # laporan akademik (Bahasa Indonesia)
└── README.md
```

## Prasyarat

- Conda dengan environment bernama `des-mods` yang berisi Python 3.11, Streamlit 1.69.0, NumPy, dan
  pytest. Definisinya ada di `environment.yml`. Untuk membuat environment dari definisi (dari akar
  proyek):

  ```bash
  conda env create -f environment.yml
  conda activate des-mods
  ```

- Alternatif pip (tanpa conda): `pip install -r requirements.txt`.

Semua perintah di bawah dijalankan dari akar proyek setelah `conda activate des-mods`.

```bash
conda activate des-mods
```

## Menjalankan web demo (DES Lab)

```bash
conda activate des-mods
streamlit run streamlit_app.py
```

Buka **http://localhost:8501** di browser. Untuk memakai port lain:

```bash
streamlit run streamlit_app.py --server.port 8502
```

Aplikasi berjalan langsung ke satu halaman tool di root `/`; tidak ada `st.navigation`, route
tambahan, landing page, maupun halaman dashboard. Tema memakai design system bergaya Raycast: token
referensi background `#07080a`, surface `#434345`, primary `#56c2ff` (on-primary `#ffffff`; teks di
atas isian brand memakai `#07080a` demi kontras), font Inter untuk display/heading, SF Pro Text
(sistem, fallback Inter) untuk body, dan Geist Mono untuk hex/angka. Font Inter dan Geist Mono
disematkan sebagai data URI base64 oleh `ui/theme.py` dari `assets/fonts/` sehingga tidak ada request
eksternal. Tema gelap Streamlit diatur di `.streamlit/config.toml`.

Halaman tool (`ui/tool.py`) memuat:

- Header masthead minimal "DES Lab" (tanpa tautan navigasi), judul **Enkripsi dan dekripsi DES**, dan
  lead "Pilih varian, isi plaintext dan kunci, lalu baca hasilnya."
- Tata letak dua kolom `[5, 8]`: kontrol di kiri (menempel/sticky di desktop) dan output di kanan.
- Pemilih varian **DES-16 / DES-20 / DES-X20** berupa tombol tersegmentasi
  (`st.segmented_control`, satu pilihan wajib). Teks deskripsi singkat varian tampil di bawah
  pemilih. Mengganti varian mengembalikan kunci ke nilai awal varian (`kunci-16` untuk DES-16/DES-20,
  `des-x20-demo` untuk DES-X20).
- Input plaintext (nilai awal `COMPUTER`), kolom kunci dengan umpan balik live (rincian di bawah),
  input ciphertext, tombol **Enkripsi** / **Dekripsi**, dan panel hasil.
- Area hasil berisi ciphertext + biner (atau plaintext + hex), kunci turunan `K, K1, K2`,
  pre-whitening untuk DES-X20, pesan kesalahan inline, dan tabel proses per putaran (`L`/`R` hex,
  blok pertama) dalam expander.

Halaman tool memilih varian **DES-16**, **DES-20**, atau **DES-X20**; isi plaintext (teks UTF-8,
padding PKCS#7 per blok 8 byte) dan kunci. DES-16/DES-20 memakai kolom **Kunci (8 byte)**: teks bebas
tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol; bit parity diabaikan), nilai awal `kunci-16`;
DES-X20 memakai kolom *Master key* (teks bebas, nilai awal `des-x20-demo`) yang diturunkan menjadi
`K, K1, K2`. Di bawah kolom kunci ada umpan balik langsung yang diperbarui saat mengetik: penghitung
byte, label status (`Kosong`, `Kurang`, `Lebih`, `Kuat`, `Lemah (weak)`, `Lemah (semi-weak)`), dan
pesan validasi.

Catatan penting:

- Semua konten dan angka eksperimen tetap tersedia di `results/experiments.json` dan dapat
  dibangkitkan ulang lewat `scripts/run_experiments.py`, tetapi **UI tidak lagi memuat maupun
  menampilkan dashboard hasil eksperimen**.
- Lima variasi desain lama (V1–V5) dengan landing page, switcher, dan route `/v1`–`/v5` /
  `/v1-tool`–`/v5-tool` sudah tidak ada di aplikasi; konsep dan perbandingan algoritmanya diarsipkan di
  [`VERSI-DESAIN.md`](VERSI-DESAIN.md).
- Enkripsi/dekripsi memanggil `des_mod` langsung di proses Python (`ui/crypto.py`); tidak ada server
  atau HTTP API internal.

## Menjalankan test

```bash
pytest -q
```

Seluruh test lulus (84 test). Cakupannya: tabel dan permutasi, vektor regresi slide, round-trip
16/20/24 putaran, keunikan offset kumulatif dan round key, varian DES-X20+ (whitening, round
constants, penolakan weak/semi-weak key, derivasi kunci), metrik eksperimen, serta antarmuka
Streamlit (`tests/test_ui_crypto.py` menguji `ui.crypto`: vektor regresi, round-trip, derivasi kunci
dan pre-whitening DES-X20, trace, penolakan weak key, `key_feedback`, dan input tidak valid;
`tests/test_ui.py` memakai `streamlit.testing.v1.AppTest`: aplikasi boot langsung ke satu halaman
tool dengan 3 input teks dan 1 segmented control (tanpa radio), toggle varian dan reset kunci
default, umpan balik live kunci, round-trip enkripsi/dekripsi, pesan penolakan weak key, kunci
kosong yang tetap kosong, expander trace, dan tidak ada teks landing/dashboard lama).

## Membangkitkan ulang hasil eksperimen

```bash
python scripts/run_experiments.py
```

Skrip menulis `results/experiments.json` dengan seed `20261227` dan parameter sampel: SAC 200,
sensitivitas kunci 200, komplementasi 200, timing 1000 blok per varian (9 repetisi bergantian).
Seluruh metrik non-timing deterministik untuk seed tersebut; angka timing bergantung pada mesin dan
beban CPU sehingga dapat berbeda antar eksekusi. Skrip memvalidasi skema dan kewajaran hasil sebelum
menulis berkas. UI aplikasi saat ini tidak membaca berkas hasil ini; data tetap tersedia untuk
analisis dan untuk [`LAPORAN.md`](LAPORAN.md).

## Alur halaman tool (enkripsi/dekripsi)

Logika tool ada di `ui/crypto.py` dan memanggil `des_mod` langsung:

- Varian yang ditampilkan UI: `des16`, `des20`, `desx20`.
- Kunci: DES-16 dan DES-20 memakai teks bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk
  simbol; bit parity diabaikan, nilai awal `kunci-16`); kunci kosong atau panjang yang bukan tepat
  8 byte ditolak dengan pesan di panel hasil. DES-X20 memakai *master key* teks tidak
  kosong yang diturunkan menjadi `K, K1, K2` lewat SHA-256.
- Plaintext teks UTF-8: bila panjang byte bukan kelipatan 8, ditambah padding PKCS#7; bila sudah
  kelipatan 8, tidak ada padding tambahan.
- Dekripsi: ciphertext harus kelipatan 16 karakter hex (8 byte). Padding PKCS#7 dilepas bila valid;
  bila tidak valid, byte mentah dicoba dibaca sebagai UTF-8. `plaintext_hex` selalu berisi byte
  mentah hasil dekripsi; bila tidak dapat didekode UTF-8, hex mentah yang ditampilkan.
- Varian modifikasi (`des20`, `desx20`) menolak weak/semi-weak key pada `K` dan menampilkan pesan
  penolakan di panel hasil; `des16` klasik menerima semua kunci.
- Validasi kunci berlangsung langsung (live) di bawah kolom kunci dan diperbarui saat mengetik:
  `ui/crypto.py::key_feedback` menghitung keadaan kunci, lalu `ui/tool.py::_render_key_field`
  (`@st.fragment` dengan `st.text_input(..., live=True)` bawaan Streamlit 1.69; tanpa JS atau
  komponen kustom) menampilkannya dengan `role="status" aria-live="polite"`. Penghitung byte:
  `X / 8 byte` untuk DES-16/DES-20 dan `X byte` untuk master key DES-X20; label status `Kosong`,
  `Kurang`, `Lebih`, `Kuat`, `Lemah (weak)`, `Lemah (semi-weak)`. Pemeriksaan kekuatan memakai
  `is_weak_key`/`is_semi_weak_key`; DES-16 menerima weak/semi-weak tetapi melabelinya `Lemah`,
  sedangkan DES-20/DES-X20 menyatakan kunci akan ditolak (DES-X20 memeriksa `K` turunan).
- State `valid` pada `key_feedback` mencerminkan validasi submit (`_parse_text_key`, `_resolve_keys`,
  `_build_cipher`). Kunci yang sengaja dikosongkan tetap kosong pada rerun penuh (mis. klik Enkripsi
  menampilkan "Kunci tidak boleh kosong."), sedangkan mengganti varian mengembalikan kunci ke default
  varian (`kunci-16`/`des-x20-demo`).
- Hasil enkripsi memuat ciphertext hex, biner, kunci turunan (DES-X20), pre-whitening (DES-X20),
  dan trace state `L`/`R` tiap putaran blok pertama. Hasil dekripsi memuat plaintext, plaintext hex,
  catatan padding, dan kunci turunan.

## Ringkasan hasil kunci

Angka berikut diambil dari `results/experiments.json` (dibangkitkan `2026-12-27T13:01:40+07:00`,
seed `20261227`).

| Eksperimen | Hasil |
|---|---|
| Regresi DES-16 (`COMPUTER`, kunci `133457799BBCDFF1`) | `56f1d5c852af813f` = nilai harapan, lulus |
| Round-trip DES-16 / DES-20 / DES-X20 | ketiganya lulus |
| Komplementasi DES-16 | 200/200 cocok (rate 1,0) |
| Komplementasi DES-X20+ | 0/200 cocok (rate 0,0): sifat komplementasi terputus |
| Kunci weak/semi-weak | 16 kunci diperiksa; semua ditolak varian modifikasi |
| SAC (rata-rata bit berubah dari 64) | 4 putaran 30,045 → 16 putaran 32,265 → 20 putaran 32,22 → 24 putaran 31,855 (ideal 32) |
| Sensitivitas kunci DES-X20+ (1 bit dibalik) | K 49,14%; K1 50,35%; K2 49,38% (ideal 50%; 200 percobaan) |
| Timing (1000 blok, 9 repetisi) | DES-16 11.004,5 blok/detik (1,0×); DES-20 9.012,7 blok/detik (1,221×); DES-X20 8.972,0 blok/detik (1,227×) |
| Ruang kunci | DES-16: 56 bit nominal, estimasi efektif ~55 bit; DES-X20+: 184 bit nominal, estimasi literatur ~120 bit |

Catatan penting: estimasi efektif ~120 bit untuk DES-X20+ adalah **perkiraan literatur untuk DES-X**,
bukan bukti keamanan untuk varian ini; 184 bit nominal tidak berarti keamanan 184-bit. Metrik SAC dan
sensitivitas kunci adalah statistik empiris dengan sampel terbatas (200), bukan klaim keamanan formal.

Rincian lengkap, metodologi, tabel, dan pembahasan ada di [`LAPORAN.md`](LAPORAN.md).

## Keamanan dan batasan

- Proyek ini **edukatif dan tidak untuk produksi**.
- Blok tetap 64-bit (generik birthday bound sekitar 2^32 blok untuk mode ECB yang dipakai antarmuka).
- S-box, permutasi, dan jumlah putaran mengikuti DES asli; tidak ada analisis formal
  differential/linear untuk varian modifikasi.
- Varian DES-X20+ memakai round constants agar komplementasi terputus dan key mixing agar K1/K2
  berdifusi, tetapi keamanan struktural DES tetap menjadi batas atas.
- Untuk kebutuhan keamanan nyata gunakan algoritma terstandar dan terawat seperti AES-GCM atau
  ChaCha20-Poly1305.
