"""DES Lab · Streamlit edition.

Jalankan dengan:

    streamlit run streamlit_app.py

Lima variasi desain bergaya Raycast (V1–V5), masing-masing dengan landing page
tanpa form input (`/`, `/v1`–`/v5`) dan halaman tool terpisah (`/v1-tool`–`/v5-tool`).
Semua perhitungan enkripsi/dekripsi memanggil `des_mod` langsung di proses Python.
"""

from __future__ import annotations

import streamlit as st

from ui import landing, theme, tool

st.set_page_config(
    layout="wide",
    initial_sidebar_state="collapsed",
    page_title="DES Lab · Enkripsi DES klasik, DES-20, dan DES-X20",
    page_icon="assets/favicon.svg",
)

# CSS Raycast (font Inter + Geist Mono disematkan base64) dirender sebelum navigasi
# sehingga berlaku di semua halaman.
theme.inject_css()


def _show_landing(variant: int) -> None:
    st.markdown(landing.render_landing(variant), unsafe_allow_html=True)


# --------------------------------------------------------------------------
# Fungsi halaman landing (tanpa form input)
# --------------------------------------------------------------------------


def landing_beranda() -> None:
    """Halaman default di `/`: landing V1 Launcher."""
    _show_landing(1)


def landing_v1() -> None:
    _show_landing(1)


def landing_v2() -> None:
    _show_landing(2)


def landing_v3() -> None:
    _show_landing(3)


def landing_v4() -> None:
    _show_landing(4)


def landing_v5() -> None:
    _show_landing(5)


# --------------------------------------------------------------------------
# Fungsi halaman tool (form input + hasil)
# --------------------------------------------------------------------------


def tool_v1() -> None:
    tool.render_tool(1)


def tool_v2() -> None:
    tool.render_tool(2)


def tool_v3() -> None:
    tool.render_tool(3)


def tool_v4() -> None:
    tool.render_tool(4)


def tool_v5() -> None:
    tool.render_tool(5)


# --------------------------------------------------------------------------
# Navigasi: `/` default V1 landing, `/v1`–`/v5`, `/v1-tool`–`/v5-tool`
# --------------------------------------------------------------------------

NAV = st.navigation(
    [
        st.Page(landing_beranda, title="DES Lab · V1 Launcher", url_path="beranda", default=True),
        st.Page(landing_v1, title="V1 Launcher", url_path="v1"),
        st.Page(landing_v2, title="V2 Split Workbench", url_path="v2"),
        st.Page(landing_v3, title="V3 Data-first", url_path="v3"),
        st.Page(landing_v4, title="V4 Editorial", url_path="v4"),
        st.Page(landing_v5, title="V5 Spotlight", url_path="v5"),
        st.Page(tool_v1, title="V1 Tool · Panel alat", url_path="v1-tool"),
        st.Page(tool_v2, title="V2 Tool · Meja kerja", url_path="v2-tool"),
        st.Page(tool_v3, title="V3 Tool · Panel alat", url_path="v3-tool"),
        st.Page(tool_v4, title="V4 Tool · Panel alat", url_path="v4-tool"),
        st.Page(tool_v5, title="V5 Tool · Panel alat", url_path="v5-tool"),
    ],
    position="hidden",
)

NAV.run()
