"""Tema Raycast untuk Streamlit: bundel CSS (font self-host base64), topbar, footer."""

from __future__ import annotations

import base64
import functools
import re
from pathlib import Path

import streamlit as st

UI_DIR = Path(__file__).resolve().parent
ROOT_DIR = UI_DIR.parent
FONT_DIR = ROOT_DIR / "assets" / "fonts"

VARIANT_NAMES = {1: "Launcher", 2: "Split Workbench", 3: "Data-first", 4: "Editorial", 5: "Spotlight"}

_LINK_RE = re.compile(r"<a (?![^>]*\btarget=)")


def self_targets(html_text: str) -> str:
    """Paksa tautan internal terbuka di tab yang sama.

    Streamlit menambahkan ``target="_blank"`` pada setiap ``<a>`` di dalam
    ``st.markdown``; dengan ``target="_self"`` eksplisit, perilaku itu tidak dipakai.
    """
    return _LINK_RE.sub('<a target="_self" ', html_text)


@functools.lru_cache(maxsize=1)
def _font_faces() -> str:
    """Font Inter + Geist Mono disematkan sebagai data URI (tanpa request eksternal)."""
    rules = []
    for family, filename in (("Inter", "inter-latin.woff2"), ("Geist Mono", "geist-mono-latin.woff2")):
        raw = (FONT_DIR / filename).read_bytes()
        data = base64.b64encode(raw).decode("ascii")
        rules.append(
            f'@font-face {{ font-family: "{family}"; src: url(data:font/woff2;base64,{data}) format("woff2"); '
            "font-weight: 100 900; font-style: normal; font-display: swap; }"
        )
    return "\n".join(rules)


@functools.lru_cache(maxsize=1)
def css_bundle() -> str:
    """raycast.css → streamlit.css → variations.css, didahului @font-face base64."""
    ray = (UI_DIR / "raycast.css").read_text(encoding="utf-8")
    ray = re.sub(r"@font-face\s*\{[^}]*\}", "", ray)
    shell = (UI_DIR / "streamlit.css").read_text(encoding="utf-8")
    variations = (UI_DIR / "variations.css").read_text(encoding="utf-8")
    return "<style>\n" + _font_faces() + "\n" + ray + "\n" + shell + "\n" + variations + "\n</style>"


def inject_css() -> None:
    st.markdown(css_bundle(), unsafe_allow_html=True)


def topbar(variant: int, page: str) -> str:
    links = []
    for n in range(1, 6):
        href = f"/v{n}-tool" if page == "tool" else f"/v{n}"
        current = ' aria-current="page"' if n == variant else ""
        label = f"V{n} {VARIANT_NAMES[n]}" + (", variasi aktif" if n == variant else "")
        links.append(f'<a class="switch__link" href="{href}"{current} aria-label="{label}">V{n}</a>')
    if page == "tool":
        brand = (
            f'<a class="brand" href="/v{variant}" aria-label="DES Lab, kembali ke landing">'
            '<span class="brand__mark" aria-hidden="true"></span>DES Lab</a>'
        )
        nav_label = "Variasi desain halaman tool"
    else:
        brand = (
            '<a class="brand" href="#atas" aria-label="DES Lab">'
            '<span class="brand__mark" aria-hidden="true"></span>DES Lab</a>'
        )
        nav_label = "Variasi desain"
    return self_targets(
        '<div class="des-page des-chrome">'
        f'<header class="topbar"><div class="container topbar__in">{brand}'
        f'<nav class="switch" aria-label="{nav_label}">{"".join(links)}</nav>'
        "</div></header></div>"
    )


def footer(variant: int, page: str) -> str:
    if page == "tool":
        nav = (
            f'<a href="/v{variant}">Kembali ke landing</a>'
            f'<a href="/v{variant}#hasil">Hasil eksperimen</a>'
            f'<a href="/v{variant}#metode">Metode</a>'
        )
    else:
        nav = (
            f'<a href="/v{variant}-tool">Coba enkripsi</a>'
            '<a href="#hasil">Hasil eksperimen</a>'
            '<a href="#metode">Metode</a>'
        )
    return self_targets(
        '<footer class="footer"><div class="container footer__in">'
        '<div class="footer__brand"><p class="footer__name">DES Lab</p>'
        '<p class="footer__line">Alat bantu belajar DES klasik, DES-20, dan DES-X20. Bukan untuk produksi.</p></div>'
        f'<nav class="footer__nav" aria-label="Tautan halaman">{nav}</nav>'
        "</div></footer>"
    )


def landing_shell(variant: int, inner_html: str) -> str:
    """Bungkus konten landing menjadi satu dokumen HTML lengkap untuk st.markdown."""
    return self_targets(
        f'<div class="des-page" data-variant="v{variant}" data-page="landing">'
        f"{topbar(variant, 'landing')}"
        f'<main id="konten">{inner_html}</main>'
        f"{footer(variant, 'landing')}"
        "</div>"
    )
