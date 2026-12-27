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
- Aplikasi web **DES Lab** berbasis **Streamlit** (`streamlit_app.py` + paket `ui/`): lima variasi
  tampilan bergaya design system Raycast (V1–V5), masing-masing dengan landing page dan halaman tool
  enkripsi/dekripsi terpisah, serta dashboard hasil eksperimen dari `results/experiments.json`.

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
├── streamlit_app.py         # entry Streamlit: set_page_config + st.navigation (11 halaman)
├── ui/
│   ├── __init__.py
│   ├── theme.py             # bundel CSS (font base64), topbar + switcher V1–V5, footer
│   ├── data.py              # loader/validator results/experiments.json + formatter angka
│   ├── crypto.py            # enkripsi/dekripsi (memanggil des_mod langsung), aturan padding PKCS#7
│   ├── dashboard.py         # panel dashboard + grafik SAC SVG + tabel
│   ├── landing.py           # lima landing page (tanpa form input)
│   ├── tool.py              # widget halaman tool enkripsi/dekripsi + hasil + trace
│   ├── raycast.css          # token & komponen design system Raycast
│   ├── variations.css       # penyesuaian per variasi (V1–V5)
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
│   ├── test_ui_crypto.py    # logika ui.crypto/ui.data: vektor regresi, roundtrip, trace, weak key, error input
│   └── test_ui.py           # antarmuka Streamlit (AppTest): landing tanpa form, tool, enkripsi/dekripsi
├── environment.yml          # conda env `des-mods` (python 3.11, numpy, pytest, streamlit 1.69.0)
├── requirements.txt         # pin versi pip: streamlit 1.69.0, numpy 2.4.6, pytest 9.2.0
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

Route halaman (didaftarkan lewat `st.navigation` + `st.Page` di `streamlit_app.py`):

| Route | Isi |
|---|---|
| `/` | Landing V1 Launcher (default) |
| `/v1` … `/v5` | Landing lima variasi desain (tanpa formulir input) |
| `/v1-tool` … `/v5-tool` | Halaman tool enkripsi/dekripsi untuk variasi yang sesuai |

Lima variasi memakai design system bergaya Raycast yang sama: token referensi background
`#07080a`, surface `#434345`, primary `#56c2ff` (on-primary `#ffffff`; teks di atas isian brand
memakai `#07080a` demi kontras), font Inter untuk display/heading, SF Pro Text (sistem, fallback
Inter) untuk body, dan Geist Mono untuk hex/angka. Font Inter dan Geist Mono disematkan sebagai data
URI base64 oleh `ui/theme.py` dari `assets/fonts/` sehingga tidak ada request eksternal. Tema gelap
Streamlit diatur di `.streamlit/config.toml`. Switcher V1–V5 di topbar tersedia di semua halaman.

### Lima variasi tampilan

| Variasi | Landing | Tool | Penekanan |
|---|---|---|---|
| V1 Launcher | `/v1` | `/v1-tool` | Hero berpusat dengan jendela launcher berisi vektor uji statis, grid bento hasil, dashboard |
| V2 Split Workbench | `/v2` | `/v2-tool` | Hero dua kolom + panel konsol, dashboard panel padat |
| V3 Data-first | `/v3` | `/v3-tool` | Dashboard eksperimen memimpin (regresi, komplementasi, SAC, sensitivitas, timing), tautan tool menonjol |
| V4 Editorial | `/v4` | `/v4-tool` | Tipografi besar, narasi mengapa DES dimodifikasi, tool sebagai tautan/bagian, dashboard naratif |
| V5 Spotlight | `/v5` | `/v5-tool` | Minimal satu kolom, kartu spotlight dengan baris tool dan pintasan, dashboard kolom sempit |

Catatan penting:

- **Formulir input tidak ada di landing page.** Semua landing (`/v1`–`/v5`) hanya memuat vektor uji
  statis, tautan ke tool, dan dashboard. Formulir plaintext, kunci/master key, ciphertext, pilihan
  varian, tombol Enkripsi/Dekripsi, hasil, dan trace ada di halaman tool terpisah
  (`/v1-tool`–`/v5-tool`).
- Semua variasi memakai merek "DES Lab" dan mengambil konten serta angka dari
  `results/experiments.json` (lewat `ui/data.py`) — tidak ada angka cadangan/karangan di kode UI.
  Bila berkas hasil tidak ada, rusak, atau tidak lengkap, dashboard menampilkan pesan kesalahan dan
  saran membangkitkan ulang berkas. Grafik SAC dirender sebagai SVG di `ui/dashboard.py`.
- Halaman tool memilih varian **DES-16**, **DES-20**, atau **DES-X20**; isi plaintext (teks UTF-8,
  padding PKCS#7 per blok 8 byte) dan kunci. DES-16/DES-20 memakai kolom **Kunci (8 byte)**: teks
  bebas tepat 8 byte UTF-8 (karakter apa saja, termasuk simbol; bit parity diabaikan), nilai awal
  `kunci-16`; DES-X20 memakai kolom *Master key* (teks bebas, nilai awal
  `des-x20-demo`) yang diturunkan menjadi `K, K1, K2`. Di bawah kolom kunci ada umpan balik
  langsung yang diperbarui saat mengetik: penghitung byte, label status (`Kosong`, `Kurang`,
  `Lebih`, `Kuat`, `Lemah (weak)`, `Lemah (semi-weak)`), dan pesan validasi. Tombol **Enkripsi** /
  **Dekripsi** menampilkan ciphertext, biner, kunci turunan, pre-whitening (untuk DES-X20), dan
  tabel proses per putaran (`L`/`R` hex, blok pertama).
- Enkripsi/dekripsi memanggil `des_mod` langsung di proses Python (`ui/crypto.py`); tidak ada server
  atau HTTP API internal.

## Menjalankan test

```bash
pytest -q
```

Seluruh test lulus. Cakupannya: tabel dan permutasi, vektor regresi slide, round-trip 16/20/24
putaran, keunikan offset kumulatif dan round key, varian DES-X20+ (whitening, round constants,
penolakan weak/semi-weak key, derivasi kunci), metrik eksperimen, serta antarmuka Streamlit
(`tests/test_ui_crypto.py` menguji penolakan weak key dan `key_feedback`; `tests/test_ui.py` memakai
`streamlit.testing.v1.AppTest`: landing tanpa form input, widget halaman tool, umpan balik live
kunci, round-trip enkripsi/dekripsi, dan pesan penolakan weak key).

## Membangkitkan ulang hasil eksperimen

```bash
python scripts/run_experiments.py
```

Skrip menulis `results/experiments.json` dengan seed `20261227` dan parameter sampel: SAC 200,
sensitivitas kunci 200, komplementasi 200, timing 1000 blok per varian (9 repetisi bergantian).
Seluruh metrik non-timing deterministik untuk seed tersebut; angka timing bergantung pada mesin dan
beban CPU sehingga dapat berbeda antar eksekusi. Skrip memvalidasi skema dan kewajaran hasil sebelum
menulis berkas.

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
