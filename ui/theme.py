"""Tema Raycast untuk Streamlit: bundel CSS (font self-host base64), masthead, CSS kontrol varian."""

from __future__ import annotations

import base64
import functools
import re
from pathlib import Path

import streamlit as st

UI_DIR = Path(__file__).resolve().parent
ROOT_DIR = UI_DIR.parent
FONT_DIR = ROOT_DIR / "assets" / "fonts"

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


_KEY_FEEDBACK_CSS = """
/* Status kunci langsung di bawah input kunci (fragment live) */
.st-key-field-key .field__status { display: grid; gap: 4px; margin-top: 6px; }
.st-key-field-key .field__status-row { display: flex; flex-wrap: wrap; align-items: center; gap: 4px var(--space-xs); }
.st-key-field-key .field__status-count {
  color: var(--color-ink-2); font-family: var(--font-mono); font-size: var(--text-xs);
  font-variant-numeric: tabular-nums; line-height: 1.4;
}
.st-key-field-key .field__status-chip {
  display: inline-flex; align-items: center; gap: 4px; min-height: 22px; padding: 0 var(--space-xs);
  border: var(--rule-hair) solid var(--color-line-strong); border-radius: var(--radius-pill);
  background: var(--color-well); color: var(--color-ink-2);
  font-size: var(--text-xs); font-weight: 500; line-height: 1.2; white-space: nowrap;
}
.st-key-field-key .field__status-chip--ok { background: var(--color-ok-soft); border-color: var(--color-ok-soft); color: var(--color-ok); }
.st-key-field-key .field__status-chip--warn { background: var(--color-brand-soft); border-color: var(--color-brand-soft); color: var(--color-brand-strong); }
.st-key-field-key .field__status-chip--bad { background: var(--color-bad-soft); border-color: var(--color-bad-soft); color: var(--color-bad); }
.st-key-field-key .field__status-mark { font-size: var(--text-2xs); line-height: 1; }
.st-key-field-key .field__status-note { color: var(--color-ink-2); font-size: var(--text-sm); line-height: 1.4; }
"""

_TOOL_CSS = """
/* Satu halaman tool: layout dua kolom dan kontrol varian (segmented control) */
.st-key-tool-root { max-width: 1120px; padding-top: var(--space-lg); }
.st-key-tool-root .tool-intro { margin-bottom: var(--space-lg); }
.st-key-tool-root .tool-intro h1 { font-size: clamp(1.75rem, 1.4rem + 1.6vw, 2.5rem); max-width: 24ch; }
.st-key-tool-root .tool-intro .lead { max-width: 46ch; }

.st-key-variant { margin: 0; }
.st-key-variant [data-testid="stButtonGroup"] { width: 100%; margin: 0; }
.st-key-variant [data-testid="stButtonGroup"] > div:last-child,
.st-key-variant [data-testid="stButtonGroup"] [role="group"] {
  display: flex !important; gap: 4px; align-items: stretch; width: 100%; box-sizing: border-box;
  padding: 4px; border: 1px solid var(--color-line); border-radius: var(--radius-pill);
  background: var(--color-well);
}
.st-key-variant button[data-variant="segmented_control"] {
  display: flex !important; flex: 1 1 0; align-items: center; justify-content: center; min-width: 0;
  min-height: 44px; padding: 0 var(--space-xs) !important;
  border: 1px solid transparent !important; border-radius: var(--radius-md) !important;
  background: transparent !important; color: var(--color-ink-2) !important;
  font-family: var(--font-body) !important; font-size: var(--text-sm) !important; font-weight: 500 !important;
  line-height: 1.2; white-space: nowrap; cursor: pointer; box-shadow: none !important;
  transition: background-color var(--dur-short) var(--ease-out), color var(--dur-short) var(--ease-out),
    border-color var(--dur-short) var(--ease-out);
}
.st-key-variant button[data-variant="segmented_control"] * { color: inherit !important; font: inherit !important; }
@media (hover: hover) {
  .st-key-variant button[data-variant="segmented_control"]:hover {
    background: var(--color-panel) !important; color: var(--color-ink) !important;
  }
}
.st-key-variant button[data-variant="segmented_control"]:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 2px; }
.st-key-variant button[data-variant="segmented_control"][data-selected="true"],
.st-key-variant button[data-variant="segmented_control"][aria-pressed="true"] {
  background: var(--color-brand-soft) !important; border-color: var(--color-brand) !important;
  color: var(--color-brand-strong) !important;
}
"""


@functools.lru_cache(maxsize=1)
def css_bundle() -> str:
    """raycast.css → streamlit.css, didahului @font-face base64 dan CSS tool."""
    ray = (UI_DIR / "raycast.css").read_text(encoding="utf-8")
    ray = re.sub(r"@font-face\s*\{[^}]*\}", "", ray)
    shell = (UI_DIR / "streamlit.css").read_text(encoding="utf-8")
    return (
        "<style>\n"
        + _font_faces()
        + "\n"
        + ray
        + "\n"
        + shell
        + "\n"
        + _TOOL_CSS
        + "\n"
        + _KEY_FEEDBACK_CSS
        + "\n</style>"
    )


def inject_css() -> None:
    st.markdown(css_bundle(), unsafe_allow_html=True)


def masthead() -> str:
    """Header minimal: wordmark DES Lab tanpa tautan navigasi."""
    return self_targets(
        '<div class="des-page des-chrome">'
        '<header class="topbar"><div class="container topbar__in">'
        '<span class="brand"><span class="brand__mark" aria-hidden="true"></span>DES Lab</span>'
        "</div></header></div>"
    )
