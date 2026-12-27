"""Lima landing page DES Lab (tanpa form input): hero, vektor uji statis, dashboard."""

from __future__ import annotations

from typing import Any

from . import dashboard as DASH
from . import theme
from .dashboard import esc, up


def _regression_bits(data: dict[str, Any]) -> str:
    reg = data.get("regression") or {}
    cipher_hex = str(reg.get("actual_cipher_hex") or "")
    try:
        raw = bytes.fromhex(cipher_hex)
    except ValueError:
        return "tidak tersedia"
    if len(raw) == 0:
        return "tidak tersedia"
    return " ".join(f"{b:08b}" for b in raw)


def _vector(data: dict[str, Any]) -> dict[str, str]:
    reg = data.get("regression") or {}
    return {
        "plaintext": str(reg.get("plaintext") or "tidak tersedia"),
        "key": up(reg.get("key_hex") or "tidak tersedia"),
        "cipher": up(reg.get("actual_cipher_hex") or "tidak tersedia"),
        "bits": _regression_bits(data),
    }


def _hero_v1(data: dict[str, Any]) -> str:
    v = _vector(data)
    return f"""
<section class="hero hero--v1" id="atas" aria-labelledby="judul">
  <div class="container hero__center">
    <h1 id="judul">Enkripsi DES, dilihat dari dalam.</h1>
    <p class="lead">Uji DES klasik, DES-20, dan DES-X20 dengan data nyata.</p>
    <div class="pair hero__actions">
      <a class="btn btn--primary" href="/v1-tool">Buka tool</a>
      <a class="btn" href="#hasil">Lihat hasil</a>
    </div>
    <div class="launcher" role="group" aria-label="Vektor uji DES klasik">
      <div class="launcher__bar">
        <span class="launcher__icon" aria-hidden="true"><svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg></span>
        <span class="launcher__title">Vektor uji DES klasik</span>
        <span class="chip">16 putaran</span>
      </div>
      <div class="launcher__row"><span class="launcher__key">Plaintext</span><span class="mono">{esc(v["plaintext"])}</span></div>
      <div class="launcher__row"><span class="launcher__key">Kunci</span><span class="mono">{esc(v["key"])}</span></div>
      <div class="launcher__out">
        <span class="launcher__key">Ciphertext</span>
        <p class="reading">{esc(v["cipher"])}</p>
      </div>
      <p class="launcher__foot">Vektor baku DES, diuji ulang di bawah.</p>
    </div>
  </div>
</section>"""


def _hero_v2(data: dict[str, Any]) -> str:
    v = _vector(data)
    return f"""
<section class="hero hero--v2" id="atas" aria-labelledby="judul">
  <div class="container">
    <div class="hero__split">
      <div class="hero__copy">
        <h1 id="judul">Meja kerja untuk menguji DES.</h1>
        <p class="lead">Panel enkripsi, dekripsi, dan hasil eksperimen dalam satu tampilan.</p>
        <div class="pair hero__actions">
          <a class="btn btn--primary" href="/v2-tool">Buka tool</a>
          <a class="btn" href="#hasil">Ringkasan</a>
        </div>
      </div>
      <aside class="readout" role="group" aria-label="Vektor uji DES klasik">
        <div class="readout__top">
          <span class="readout__name">Vektor uji DES klasik</span>
          <span class="chip">16 putaran</span>
        </div>
        <dl class="kv">
          <div class="kv__row"><dt>Plaintext</dt><dd><span class="mono mono--wrap">{esc(v["plaintext"])}</span></dd></div>
          <div class="kv__row"><dt>Kunci</dt><dd><span class="mono mono--wrap">{esc(v["key"])}</span></dd></div>
          <div class="kv__row"><dt>Ciphertext</dt><dd><span class="reading reading--sm">{esc(v["cipher"])}</span></dd></div>
          <div class="kv__row"><dt>Biner</dt><dd><span class="mono readout__bits">{esc(v["bits"])}</span></dd></div>
        </dl>
        <p class="readout__foot">Hasil eksperimen lengkap ada di bawah.</p>
      </aside>
    </div>
  </div>
</section>"""


def _hero_v3() -> str:
    return """
<section class="hero hero--v3" id="atas" aria-labelledby="judul">
  <div class="container">
    <div class="hero__copy">
      <h1 id="judul">Hasil eksperimen lebih dulu.</h1>
      <p class="lead">Regresi, komplementasi, SAC, sensitivitas kunci, dan waktu komputasi.</p>
      <div class="pair hero__actions">
        <a class="btn btn--primary" href="/v3-tool">Buka tool</a>
        <a class="btn" href="#metode">Baca metode</a>
      </div>
    </div>
    <a class="dock__panel" href="/v3-tool">
      <span class="dock__body">
        <span class="dock__title">Coba sendiri di panel alat</span>
        <span class="dock__text">Enkripsi dan dekripsi DES-16, DES-20, atau DES-X20 di halaman tool, lengkap dengan trace per putaran.</span>
      </span>
      <svg class="icon dock__arrow" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>
    </a>
  </div>
</section>"""


def _hero_v4(data: dict[str, Any]) -> str:
    v = _vector(data)
    return f"""
<section class="hero hero--v4" id="atas" aria-labelledby="judul">
  <div class="container">
    <div class="hero__copy">
      <h1 id="judul">Mengapa DES dimodifikasi?</h1>
      <p class="lead">Catatan eksperimen DES klasik, DES-20, dan DES-X20.</p>
      <div class="pair hero__actions">
        <a class="btn btn--primary" href="/v4-tool">Buka tool</a>
        <a class="btn btn--quiet" href="#cerita">Baca catatan</a>
      </div>
      <div class="hero__stamp" role="group" aria-label="Vektor uji DES klasik">
        <span class="readout__name">Vektor uji DES klasik</span>
        <span class="mono">{esc(v["plaintext"])}</span>
        <span class="mono">{esc(v["key"])}</span>
        <span class="reading reading--sm">{esc(v["cipher"])}</span>
      </div>
    </div>
  </div>
</section>
<section class="story" id="cerita" aria-labelledby="cerita-title">
  <div class="container">
    <div class="sechead">
      <h2 id="cerita-title">Tiga varian, satu blok 64-bit.</h2>
      <p class="lead">Apa yang berubah dari DES klasik ke DES-X20.</p>
    </div>
    <div class="story__grid story__frame">
      <div class="story__prose">
        <p>DES klasik memakai 16 putaran dan kunci efektif 56 bit.</p>
        <p>DES-20 menambah empat putaran dengan pergeseran kunci tambahan. DES-X20 membungkusnya dengan K, K1, K2, plus round constants 48-bit.</p>
      </div>
      <div class="story__prose">
        <ul class="ed-list">
          <li><strong>DES-16</strong><span>16 putaran, kunci 8 byte teks bebas.</span></li>
          <li><strong>DES-20</strong><span>20 putaran; menolak kunci weak dan semi-weak.</span></li>
          <li><strong>DES-X20</strong><span>Kunci turunan K, K1, K2 lewat SHA-256, plus whitening.</span></li>
        </ul>
      </div>
    </div>
  </div>
</section>
<section class="feature" id="alat" aria-labelledby="alat-title">
  <div class="container">
    <div class="feature__frame">
      <div class="story__prose">
        <h2 id="alat-title">Coba sendiri di panel alat.</h2>
        <p>Pilih varian, isi plaintext dan kunci, lalu baca hasilnya.</p>
        <div class="pair"><a class="btn btn--primary" href="/v4-tool">Buka tool</a></div>
      </div>
      <div class="feature__vector" role="group" aria-label="Vektor uji DES klasik">
        <span class="readout__name">Vektor uji DES klasik</span>
        <span class="mono">{esc(v["plaintext"])}</span>
        <span class="mono">{esc(v["key"])}</span>
        <span class="reading">{esc(v["cipher"])}</span>
      </div>
    </div>
  </div>
</section>"""


def _hero_v5(data: dict[str, Any]) -> str:
    v = _vector(data)
    return f"""
<section class="hero hero--v5" id="atas" aria-labelledby="judul">
  <div class="container">
    <div class="hero__center">
      <h1 id="judul">Satu baris untuk mencoba DES.</h1>
      <p class="lead">Tekan bar di bawah untuk membuka panel alat.</p>
      <div class="spotcard">
        <a class="spotlight" href="/v5-tool">
          <span class="launcher__icon" aria-hidden="true"><svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg></span>
          <span class="spotlight__text">Buka tool enkripsi DES</span>
          <span class="spotlight__go">Coba</span>
        </a>
        <ul class="spotlist">
          <li><a class="spotlist__row" href="#hasil"><span class="spotlist__name">Hasil eksperimen</span><span class="spotlist__meta">longsoran, kunci, waktu</span></a></li>
          <li><a class="spotlist__row" href="#metode"><span class="spotlist__name">Metode dan batasan</span><span class="spotlist__meta">cara angka dibaca</span></a></li>
          <li><a class="spotlist__row" href="#hasil"><span class="spotlist__name">Vektor uji DES klasik</span><span class="spotlist__meta mono">{esc(v["cipher"])}</span></a></li>
        </ul>
      </div>
      <p class="spotlight__sub">DES-16, DES-20, dan DES-X20</p>
    </div>
  </div>
</section>"""


def render_landing(variant: int) -> str:
    """Kembalikan dokumen HTML lengkap untuk landing variasi ``variant`` (1..5)."""
    data, error = DASH.D.load_experiments()
    heroes = {1: _hero_v1, 2: _hero_v2, 3: lambda _d: _hero_v3(), 4: _hero_v4, 5: _hero_v5}
    hero_html = heroes[variant](data)
    if error:
        dash_html = DASH.dashboard_error(error)
    else:
        dash_html = DASH.RENDERERS[variant](data)
    return theme.landing_shell(variant, hero_html + "\n" + dash_html)
