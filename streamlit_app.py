"""DES Lab · Streamlit edition.

Jalankan dengan:

    streamlit run streamlit_app.py

Satu halaman tool: pilih varian (DES-16, DES-20, DES-X20) lewat tombol
tersegmentasi, isi plaintext dan kunci, lalu enkripsi atau dekripsi.
Semua perhitungan enkripsi/dekripsi memanggil `des_mod` langsung di proses Python.
"""

from __future__ import annotations

import streamlit as st

from ui import theme, tool

st.set_page_config(
    layout="wide",
    initial_sidebar_state="collapsed",
    page_title="DES Lab · Enkripsi DES klasik, DES-20, dan DES-X20",
    page_icon="assets/favicon.svg",
)

# CSS Raycast (font Inter + Geist Mono disematkan base64) dirender sebelum tool
# sehingga berlaku untuk seluruh halaman.
theme.inject_css()

tool.render_tool()
