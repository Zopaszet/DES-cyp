# Versi Desain DES Lab (V1–V5)

Dokumen ini menjelaskan lima eksplorasi desain antarmuka bergaya design system Raycast untuk aplikasi web Streamlit **DES Lab**. Kelima versi tersebut merupakan lima komposisi dari konten yang sama: masing-masing punya **landing page** (tanpa formulir input) dan **halaman tool** terpisah (formulir enkripsi/dekripsi + hasil). Semua versi memakai merek "DES Lab".

Alasan ada lima versi adalah untuk membandingkan lima arah desain yang berbeda — setiap landing mengedepankan objek utama yang berbeda: catatan launcher (V1), strip metrik (V2), angka/figure SAC (V3), kepala naratif editorial (V4), dan bar spotlight (V5). Kelimanya berbagi token, komponen, data, dan logika tool yang sama, termasuk logika kriptografi yang sama (`des_mod` lewat `ui/crypto.py`), sehingga perbedaannya hanya pada komposisi dan penekanan halaman.

**V1–V5 adalah versi desain/tampilan, bukan versi algoritma.** Semua V1–V5 memakai algoritma yang sama: varian DES-16, DES-20, dan DES-X20 (dipilih lewat kontrol varian di halaman tool). Tidak ada perbedaan algoritma antar-V1–V5; perbedaan algoritma yang sebenarnya ada di antara ketiga varian DES-16, DES-20, dan DES-X20 (lihat bagian "Perbedaan algoritma: DES-16 vs DES-20 vs DES-X20").

## Ringkasan variasi dan route

Pada versi lima variasi ini, route didaftarkan lewat `st.navigation` + `st.Page` di `streamlit_app.py`:

| Variasi | Route landing | Route tool | Chrome tool | Kolom tool | Penekanan |
|---|---|---|---|---|---|
| V1 Launcher | `/` (default) dan `/v1` | `/v1-tool` | `window` | 1:1 | Hero berpusat dengan jendela launcher berisi vektor uji statis, grid bento hasil, dashboard |
| V2 Split Workbench | `/v2` | `/v2-tool` | `plain` | 5:8 | Hero dua kolom + panel konsol, dashboard panel padat |
| V3 Data-first | `/v3` | `/v3-tool` | `panel` | 1:1 | Dashboard eksperimen memimpin (regresi, komplementasi, SAC, sensitivitas, timing), tautan tool menonjol |
| V4 Editorial | `/v4` | `/v4-tool` | `frame` | 1:1 | Tipografi besar, narasi mengapa DES dimodifikasi, tool sebagai tautan/bagian, dashboard naratif |
| V5 Spotlight | `/v5` | `/v5-tool` | `shell` | 1:1 | Minimal satu kolom, kartu spotlight dengan baris tool dan pintasan, dashboard kolom sempit |

Semua baris pada tabel di atas memakai himpunan varian algoritma yang sama — DES-16, DES-20, dan DES-X20. V1–V5 hanya menentukan tampilan/komposisi halaman; varian algoritma dipilih di kontrol **Varian** pada halaman tool yang bersangkutan.

Landing (`/v1`–`/v5`) tidak memuat formulir input; isinya adalah vektor uji DES klasik statis (`COMPUTER`, kunci `133457799BBCDFF1`, ciphertext `56F1D5C852AF813F`, dibaca dari `results/experiments.json`), tautan ke halaman tool, dan dashboard hasil eksperimen. Formulir input, tombol Enkripsi/Dekripsi, hasil, dan trace per putaran ada di halaman tool terpisah (`/v1-tool`–`/v5-tool`).

## Perbedaan algoritma: DES-16 vs DES-20 vs DES-X20

V1–V5 tidak mengubah algoritma. Ketiga varian di bawah ini dipilih lewat radio **Varian** di halaman tool (nilai awal `des16`) dan semuanya dijalankan oleh `des_mod` lewat `ui/crypto.py`. Di laporan, varian ketiga disebut **DES-X20+**; label UI-nya **DES-X20**.

### Dasar yang sama

- DES adalah block cipher Feistel dengan blok 64 bit (8 byte). Plaintext dan ciphertext diproses per blok 8 byte; dekripsi memakai struktur yang sama dengan urutan subkunci dibalik.
- Kunci eksternal 64 bit (8 byte). Delapan bit parity (bit terakhir tiap byte) dibuang oleh `PC-1`, sehingga kunci efektif 56 bit. `PC-1` menghasilkan `C0`/`D0` masing-masing 28 bit; setiap putaran `C` dan `D` digeser kiri melingkar mod 28 sesuai jadwal shift, lalu `PC-2` mengambil 48 bit sebagai subkunci.
- Fungsi putaran `f` memakai tabel standar DES: ekspansi `E`, XOR subkunci, delapan S-box, permutasi `P`; blok memakai `IP` dan `IP^-1`.
- Aturan UI: DES-16/DES-20 memakai kolom **Kunci (8 byte)** berupa teks bebas tepat 8 byte UTF-8 (bit parity diabaikan, nilai awal `kunci-16`). DES-X20 memakai **Master key** teks bebas (nilai awal `des-x20-demo`) yang diturunkan lewat SHA-256.
- Plaintext teks UTF-8: padding PKCS#7 ditambahkan hanya bila panjang byte bukan kelipatan 8; bila sudah kelipatan 8 tidak ada padding tambahan. Ciphertext wajib kelipatan 16 karakter hex (8 byte). Dekripsi melepas PKCS#7 bila valid; bila tidak, byte mentah dicoba dibaca sebagai UTF-8.

### Ringkasan perbandingan

| Aspek | DES-16 | DES-20 | DES-X20 (DES-X20+) |
|---|---|---|---|
| Putaran | 16 | 20 | 20 |
| Jadwal shift | `STANDARD_SHIFTS_16` | `STANDARD_SHIFTS_16 + EXTRA_SHIFTS_20` (`[3, 2, 2, 2]`) | `SHIFTS_20` (sama dengan DES-20) |
| Round constants 48-bit | Tidak (`use_round_constants=False`) | Tidak (`use_round_constants=False`) | Ya (`use_round_constants=True`) |
| Whitening | Tidak | Tidak | `W1 = K1 XOR K2`, `W2 = K2` |
| Kunci di UI | Kunci (8 byte) teks bebas | Kunci (8 byte) teks bebas | Master key teks bebas → `K, K1, K2` lewat SHA-256 |
| Weak/semi-weak key `K` | Diterima (hanya ditandai `Lemah` di umpan balik) | Ditolak (`check_key`/`WeakKeyError`) | Ditolak (`check_key`/`WeakKeyError` pada `K` turunan) |
| Sifat komplementasi | Terjaga (200/200 cocok) | Tidak ada entri komplementasi terpisah di results | Terputus (0/200 cocok) |

### DES-16

- DES klasik 16 putaran dengan jadwal standar `STANDARD_SHIFTS_16 = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]`.
- Tidak memakai round constants (`use_round_constants=False`).
- Tidak ada whitening; konstruksi yang dipakai adalah `DES(K, rounds=16, shifts=STANDARD_SHIFTS_16)`.
- Menerima weak/semi-weak key; `ui/crypto.py::key_feedback` hanya melabelinya `Lemah (weak)` atau `Lemah (semi-weak)`.
- Sifat komplementasi `E_{~K}(~P) = ~E_K(P)` tetap berlaku; hasil eksperimen 200/200 cocok.

### DES-20

- 20 putaran dengan jadwal `SHIFTS_20 = STANDARD_SHIFTS_16 + EXTRA_SHIFTS_20`; `EXTRA_SHIFTS_20 = [3, 2, 2, 2]`. Offset kumulatif putaran 17–20 menjadi 3, 5, 7, 9 (offset standar kembali ke 0 di putaran 16), sehingga tidak ada subkunci berulang.
- Tanpa whitening dan tanpa round constants (`use_round_constants=False`); konstruksi yang dipakai adalah `DES(K, rounds=20, shifts=SHIFTS_20)`.
- Weak/semi-weak key pada `K` ditolak lewat `check_key` (`WeakKeyError`); UI menampilkan pesan penolakan.
- `results/experiments.json` mencatat komplementasi untuk DES-16 dan DES-X20; tidak ada entri komplementasi terpisah untuk DES-20.

### DES-X20 (DES-X20+)

- Kunci: `digest = SHA-256(master)` (master string dienkode UTF-8), lalu 24 byte pertama dipecah 8/8/8 menjadi `K`, `K1`, `K2`: `K = digest[0:8]`, `K1 = digest[8:16]`, `K2 = digest[16:24]`.
- Whitening dengan key mixing: `W1 = K1 XOR K2`, `W2 = K2`.

  ```
  C = DES_RC_K(P XOR W1) XOR W2
  P = DES_RC_K^{-1}(C XOR W2) XOR W1
  ```

- `DES_RC_K` adalah `DES(K, rounds=20, shifts=SHIFTS_20, use_round_constants=True)`.
- Round constants 48-bit: untuk putaran `i` mulai 1, `RC_i = int.from_bytes(SHA-256("DES-X20-ROUND-{i}")[:6], "big")` dan subkunci menjadi `RK_i' = (RK_i + RC_i) mod 2^48`. Penambahan hanya dilakukan saat `use_round_constants=True` (`DES._key_schedule`).
- Weak/semi-weak key pada `K` turunan ditolak oleh `check_key`/`DESX.__init__` (`WeakKeyError`); UI menampilkan pesan penolakan. `W1 = K1 XOR K2`, `W2 = K2` merupakan reparameterisasi bijektif dari `K1`/`K2` sehingga `K1` dan `K2` sama-sama berdifusi melalui DES.
- Round constants memutus sifat komplementasi DES: DES-16 cocok 200/200, sedangkan DES-X20 cocok 0/200 di `results/experiments.json`. Ini target uji desain, bukan bukti kekuatan kriptografis.
- Ruang kunci nominal DES-X20+ 184 bit (56 + 64 + 64); estimasi efektif ~120 bit hanyalah perkiraan literatur untuk DES-X, bukan bukti keamanan varian ini.

Implementasi algoritma ada di `des_mod/tables.py` (tabel DES, jadwal shift, `EXTRA_SHIFTS_20`, `SHIFTS_20`), `des_mod/core.py` (kelas `DES`, key schedule, `round_constant`, `use_round_constants`), dan `des_mod/variant.py` (kelas `DESX`, `check_key`, `derive_keys_from_master`, `WeakKeyError`). Aturan UI-nya ada di `ui/crypto.py`.

## V1 — Launcher

**Algoritma:** sama dengan semua versi lain — varian DES-16, DES-20, dan DES-X20; yang berbeda hanya tampilan.

- **Konsep:** titik berat pada satu jendela launcher yang berisi vektor uji DES klasik, dengan latar biru lembut di belakang hero.
- **Landing (`/v1`, default `/`):** hero berpusat (centered) dengan judul besar dan ajakan membuka tool; di bawahnya jendela launcher menampilkan plaintext `COMPUTER`, kunci `133457799BBCDFF1`, dan ciphertext `56F1D5C852AF813F` dari `results/experiments.json`. Tautan "Buka tool" menuju `/v1-tool` dan tautan jangkar "Lihat hasil" menuju dashboard.
- **Dashboard:** grid bento hasil — regresi, komplementasi, dan kunci lemah pada baris pertama; grafik SAC dan sensitivitas kunci pada baris kedua; waktu komputasi dan ruang kunci pada baris ketiga; ditutup panel metode dan batasan.
- **Tool (`/v1-tool`):** memakai chrome `window`, yaitu satu bingkai jendela launcher (maks. 920px) yang membungkus bar launcher dan isi tool. Dua kolom sama lebar (`[1, 1]`): kontrol di kiri, hasil/trace di kanan. Di layar sempit kontrol dan hasil menumpuk dengan pembatas garis.

## V2 — Split Workbench

**Algoritma:** sama dengan semua versi lain — varian DES-16, DES-20, dan DES-X20; yang berbeda hanya tampilan.

- **Konsep:** meja kerja kerja terbelah (split workbench), dengan salinan di kiri dan panel bacaan data di kanan.
- **Landing (`/v2`):** hero dua kolom: kolom kiri berisi judul, lead, dan tautan "Buka tool"/"Ringkasan"; kolom kanan berupa panel readout vektor uji DES klasik (plaintext, kunci, ciphertext, dan biner). Di layar lebar proporsinya sekitar 1.1fr : 0.9fr.
- **Dashboard:** strip metrik ringkas di atas, lalu panel padat dua kolom bergaya konsol (`console__row`): regresi + komplementasi, grafik SAC penuh, sensitivitas kunci + waktu komputasi, kunci lemah + ruang kunci, lalu metode dan batasan.
- **Tool (`/v2-tool`):** memakai chrome `plain` tanpa bingkai luar; kolom `[5, 8]` — kontrol di kiri dan hasil/trace di kanan. Di layar lebar kontrol menempel (sticky) di kiri dan hasil menempati kolom lebih lebar.

## V3 — Data-first

**Algoritma:** sama dengan semua versi lain — varian DES-16, DES-20, dan DES-X20; yang berbeda hanya tampilan.

- **Konsep:** data lebih dulu; pengunjung langsung diarahkan ke hasil eksperimen sebelum detail lain.
- **Landing (`/v3`):** hero menekankan "Hasil eksperimen lebih dulu." dengan ringkasan cakupan (regresi, komplementasi, SAC, sensitivitas kunci, waktu komputasi). Sebuah panel tautan (`dock__panel`) "Coba sendiri di panel alat" dibuat menonjol dan mengarah ke `/v3-tool`.
- **Dashboard:** bagian-bagian eksperimen memimpin: uji regresi dan komplementasi, longsoran per putaran (figure row + grafik SAC SVG + tabel), sensitivitas kunci dan waktu, kunci lemah dan ruang kunci, lalu metode dan batasan. Bagian alternatif memakai latar `dsection--well`.
- **Tool (`/v3-tool`):** memakai chrome `panel` dengan kolom `[1, 1]`. Kontrol dan result berada dalam satu panel; di layar lebar dipisahkan garis vertikal, dan judul hasil diperbesar.

## V4 — Editorial

**Algoritma:** sama dengan semua versi lain — varian DES-16, DES-20, dan DES-X20; yang berbeda hanya tampilan.

- **Konsep:** editorial bernaratif dengan tipografi besar; halaman dibaca seperti catatan/cerita eksperimen.
- **Landing (`/v4`):** hero besar "Mengapa DES dimodifikasi?" dengan cap vektor uji DES klasik. Dilanjutkan bagian cerita "Tiga varian, satu blok 64-bit." berisi paragraf naratif dan daftar `ed-list`: **DES-16** (16 putaran, kunci 8 byte teks bebas), **DES-20** (20 putaran; menolak kunci weak dan semi-weak), dan **DES-X20** (kunci turunan K, K1, K2 lewat SHA-256, plus whitening). Bagian "Coba sendiri di panel alat." menautkan ke `/v4-tool` sekaligus menampilkan vektor uji.
- **Dashboard:** disusun sebagai bagian-bagian naratif (`story`) dengan angka besar (`ed-figure`) untuk regresi, komplementasi, SAC, sensitivitas kunci, waktu, kunci lemah, ruang kunci, dan metode.
- **Tool (`/v4-tool`):** memakai chrome `frame`, yaitu bingkai editorial di sekeliling tool, dengan kolom `[1, 1]`. Judul tool "Coba enkripsi, lihat setiap putaran.".
- **Catatan aturan kunci:** dokumen ini memakai aturan kunci yang berlaku: kunci DES-16/DES-20 adalah teks bebas tepat 8 byte UTF-8 (bukan "hex 16 karakter"), sedangkan DES-X20 memakai master key teks bebas.

## V5 — Spotlight

**Algoritma:** sama dengan semua versi lain — varian DES-16, DES-20, dan DES-X20; yang berbeda hanya tampilan.

- **Konsep:** minimal dan satu kolom; fokus pada satu baris aksi ala spotlight/command bar.
- **Landing (`/v5`):** hero berpusat satu kolom dengan judul "Satu baris untuk mencoba DES." dan kartu spotlight: baris utama "Buka tool enkripsi DES" menuju `/v5-tool`, diikuti daftar pintasan (`spotlist`) ke hasil eksperimen, metode dan batasan, serta vektor uji DES klasik. Di bawahnya tertulis cakupan varian DES-16, DES-20, dan DES-X20.
- **Dashboard:** kolom sempit (maks. 46rem) berupa ledger berisi item lipat (`details`) untuk regresi, komplementasi, SAC, ruang kunci, dan metode.
- **Tool (`/v5-tool`):** memakai chrome `shell` dengan kolom `[1, 1]`. Wadah tool dibatasi 46rem pada layar sempit dan melebar menjadi 64rem pada layar ≥64rem; kontrol dan hasil dipisahkan garis.

## Struktur dan komponen bersama

- **Topbar:** merek "DES Lab" di kiri dan switcher V1–V5 di kanan. Di halaman landing switcher mengarah ke `/v1`–`/v5`; di halaman tool mengarah ke `/v1-tool`–`/v5-tool`. Tautan merek mengarah ke landing variasi aktif (di landing: jangkar `#atas`). Tautan internal dibuka di tab yang sama (`target="_self"`).
- **Footer:** nama "DES Lab", satu baris deskripsi ("Alat bantu belajar DES klasik, DES-20, dan DES-X20. Bukan untuk produksi."), dan tiga tautan navigasi sesuai halaman.
- **Design system Raycast:** token referensi background `#07080a`, surface `#434345`, primary `#56c2ff`, on-primary `#ffffff` (implementasi memakai `#07080a` untuk teks di atas isian brand demi kontras). Font Inter untuk display/heading, SF Pro Text (font sistem, fallback Inter) untuk body, dan Geist Mono untuk hex/angka. Font Inter dan Geist Mono disematkan sebagai data URI base64 oleh `ui/theme.py` dari `assets/fonts/` sehingga tidak ada request eksternal. Tema gelap Streamlit diatur di `.streamlit/config.toml`.
- **CSS:** `ui/theme.py` merangkai `raycast.css` → `streamlit.css` → `variations.css` (didahului `@font-face` base64 dan ditambah CSS umpan balik kunci) lalu menyuntikkannya sebelum navigasi sehingga berlaku di semua halaman. `ui/variations.css` memuat penyesuaian komposisi per variasi V1–V5.
- **Data dashboard dan landing:** seluruh angka dan vektor statis dibaca dari `results/experiments.json` lewat `ui/data.py`; tidak ada angka cadangan di kode UI. Grafik SAC dirender sebagai SVG di `ui/dashboard.py`. Bila berkas hasil tidak ada, rusak, atau tidak lengkap, dashboard menampilkan pesan kesalahan dan saran menjalankan ulang skrip eksperimen.
- **Halaman tool bersama:** `ui/tool.py` memakai metadata `TOOL_META` per variasi (judul, lead, chrome, kolom, dan bar launcher khusus V1) dengan widget yang sama: pilihan varian **DES-16 / DES-20 / DES-X20**, plaintext (nilai awal `COMPUTER`), **Kunci (8 byte)** teks bebas tepat 8 byte UTF-8 (nilai awal `kunci-16`) atau **Master key** (DES-X20, nilai awal `des-x20-demo`), ciphertext, tombol **Enkripsi** dan **Dekripsi**, umpan balik live kunci, hasil, serta trace per putaran. Logika enkripsi/dekripsi ada di `ui/crypto.py` yang memanggil `des_mod` langsung di proses Python; logika ini identik untuk semua V1–V5 — yang berbeda hanya tampilan, sedangkan varian algoritmanya tetap DES-16, DES-20, dan DES-X20.
- **Pemisahan halaman:** landing sengaja tidak memiliki `<form>`, `<input>`, `<textarea>`, atau `<select>`; seluruh formulir berada di halaman tool. Ini juga diuji di `tests/test_ui.py`.

### Berkas sumber historis

Penjelasan di dokumen ini dirangkum dari berkas-berkas versi lima variasi (sebelum penyederhanaan menjadi satu halaman tool):

| Berkas | Peran historis |
|---|---|
| `streamlit_app.py` | Entry Streamlit: `st.set_page_config`, injeksi CSS tema, dan `st.navigation` untuk route `/`, `/v1`–`/v5`, `/v1-tool`–`/v5-tool` |
| `ui/landing.py` | Lima landing page (V1 Launcher, V2 Split Workbench, V3 Data-first, V4 Editorial, V5 Spotlight) tanpa form input |
| `ui/theme.py` | Bundel CSS (font Inter + Geist Mono data URI base64), topbar + switcher V1–V5, footer, shell landing |
| `ui/variations.css` | Penyesuaian komposisi dan chrome per variasi V1–V5 |
| `ui/tool.py` | Metadata `TOOL_META` dan widget halaman tool (kontrol, hasil, trace, umpan balik live kunci) |
| `ui/dashboard.py` | Dashboard per variasi, grafik SAC SVG, dan tabel |
| `ui/data.py` | Loader/validator `results/experiments.json` dan formatter angka |
| `ui/crypto.py` | Enkripsi/dekripsi yang memanggil `des_mod` langsung, aturan padding, validasi kunci |
| `ui/raycast.css`, `ui/streamlit.css` | Token/design system Raycast dan override DOM/widget Streamlit |
| `.streamlit/config.toml` | Tema gelap Streamlit |

## Catatan status

Catatan status: dalam penyederhanaan aplikasi menjadi satu halaman tool Streamlit (toggle varian DES-16/DES-20/DES-X20, tanpa landing/dashboard), lima variasi desain ini tidak lagi dipakai di UI; dokumen ini disimpan sebagai arsip penjelasan konsep desainnya.
