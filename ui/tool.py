"""Halaman tool enkripsi/dekripsi DES Lab (Streamlit widgets + des_mod langsung)."""

from __future__ import annotations

from typing import Any, Callable

import streamlit as st

from . import theme
from .crypto import VARIANTS, chunk_bits, decrypt_text, encrypt_text, key_feedback
from .dashboard import esc, up

TOOL_META: dict[int, dict[str, Any]] = {
    1: {
        "h1": "Panel alat DES Lab.",
        "lead": "Pilih varian, isi plaintext dan kunci, lalu baca hasilnya.",
        "chrome": "window",
        "bar": True,
        "cols": [1, 1],
    },
    2: {
        "h1": "Meja kerja enkripsi DES.",
        "lead": "Panel alat di kiri, hasil dan trace di kanan.",
        "chrome": "plain",
        "bar": False,
        "cols": [5, 8],
    },
    3: {
        "h1": "Panel alat enkripsi DES.",
        "lead": "Isi plaintext dan kunci, lalu baca hasilnya.",
        "chrome": "panel",
        "bar": False,
        "cols": [1, 1],
    },
    4: {
        "h1": "Coba enkripsi, lihat setiap putaran.",
        "lead": "Satu panel untuk DES-16, DES-20, dan DES-X20.",
        "chrome": "frame",
        "bar": False,
        "cols": [1, 1],
    },
    5: {
        "h1": "Panel alat DES.",
        "lead": "Enkripsi, dekripsi, dan trace dalam satu kolom.",
        "chrome": "shell",
        "bar": False,
        "cols": [1, 1],
    },
}

def _wrap(html_text: str) -> str:
    """Bungkus potongan HTML tool dengan .des-page agar aturan tipografi Raycast berlaku."""
    return theme.self_targets(f'<div class="des-page des-wrap">{html_text}</div>')


_LAUNCHER_BAR = (
    '<div class="launcher__bar">'
    '<span class="launcher__icon" aria-hidden="true"><svg class="icon" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/>'
    '<path d="m20 20-3.5-3.5"/></svg></span>'
    '<span class="launcher__title">Enkripsi dan dekripsi DES</span>'
    '<span class="chip chip--brand">16 sampai 20 putaran</span>'
    "</div>"
)


# --------------------------------------------------------------------------
# Callback tombol (hasil disimpan di session_state agar tidak hilang saat rerun)
# --------------------------------------------------------------------------


def _k(name: str, page_no: int) -> str:
    """Kunci session_state per halaman tool agar tiap varian mulai dari default."""
    return f"{name}_{page_no}"


def _on_variant_change(page_no: int) -> None:
    variant = st.session_state.get(_k("variant", page_no), "des16")
    if variant not in VARIANTS:
        variant = "des16"
    st.session_state[_k("keyval", page_no)] = VARIANTS[variant]["keyDefault"]


def _encrypt_cb(page_no: int) -> Callable[[], None]:
    def cb() -> None:
        variant = st.session_state.get(_k("variant", page_no), "des16")
        plaintext = st.session_state.get(_k("plaintext", page_no), "")
        keyval = st.session_state.get(_k("keyval", page_no), "")
        result = encrypt_text(variant, plaintext, keyval)
        st.session_state[f"result_{page_no}"] = result
        if result.get("ok"):
            st.session_state[_k("ciphertext", page_no)] = result["cipher_hex"]

    return cb


def _decrypt_cb(page_no: int) -> Callable[[], None]:
    def cb() -> None:
        variant = st.session_state.get(_k("variant", page_no), "des16")
        keyval = st.session_state.get(_k("keyval", page_no), "")
        ciphertext = st.session_state.get(_k("ciphertext", page_no), "") or ""
        st.session_state[f"result_{page_no}"] = decrypt_text(variant, ciphertext, keyval)

    return cb


# --------------------------------------------------------------------------
# Potongan HTML hasil
# --------------------------------------------------------------------------


def _keys_group(res: dict[str, Any], encrypt: bool = False) -> str:
    dk = res.get("derived_keys")
    if not dk:
        return ""
    rows = "".join(
        f'<div class="kv__inline"><span class="kv__key">{label}</span>'
        f'<span class="mono mono--wrap">{esc(up(dk.get(prop)))}</span></div>'
        for label, prop in (("K", "k_hex"), ("K1", "k1_hex"), ("K2", "k2_hex"))
    )
    pre = ""
    if encrypt and res.get("pre_whitening_hex"):
        pre = (
            '<div class="kv__inline"><span class="kv__key">Pre-whitening</span>'
            f'<span class="mono mono--wrap">{esc(up(res.get("pre_whitening_hex")))}</span></div>'
        )
    return f'<div class="kv__group"><p class="kv__label">Kunci turunan</p>{rows}{pre}</div>'


def _trace_html(res: dict[str, Any]) -> str:
    trace = res.get("trace") or []
    rows = "".join(
        f'<tr><td class="num">{esc(t.get("round"))}</td>'
        f'<td class="num">{esc(up(t.get("l_hex")))}</td>'
        f'<td class="num">{esc(up(t.get("r_hex")))}</td></tr>'
        for t in trace
    )
    note = f'<p class="trace__note">Blok pertama, putaran 0 sampai {esc(res.get("rounds"))}.</p>'
    return (
        note
        + '<div class="trace__wrap" tabindex="0" role="region" aria-label="Tabel proses per putaran">'
        '<table class="trace__table"><thead><tr><th scope="col">Putaran</th>'
        '<th scope="col">L (hex)</th><th scope="col">R (hex)</th></tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    )


def _result_head(title: str, res: dict[str, Any]) -> str:
    return (
        '<div class="result__head">'
        f'<h3 class="result__title">{esc(title)}</h3>'
        f'<span class="chip chip--brand">{esc(res.get("label"))}</span>'
        f'<span class="chip">{esc(res.get("rounds"))} putaran</span>'
        "</div>"
    )


def _render_output(page_no: int) -> None:
    res = st.session_state.get(f"result_{page_no}")
    if not res:
        st.markdown(
            _wrap(
                '<div class="tool__empty"><p class="tool__empty-title">Hasil</p>'
                "<p>Tekan Enkripsi atau Dekripsi untuk melihat ciphertext, biner, dan kunci turunan.</p></div>"
            ),
            unsafe_allow_html=True,
        )
        return
    if not res.get("ok"):
        st.markdown(
            _wrap(
                '<div class="msg msg--bad" role="alert">'
                f'<p class="msg__title">{esc(res.get("title"))}</p>'
                f'<p class="msg__body">{esc(res.get("message"))}</p></div>'
            ),
            unsafe_allow_html=True,
        )
        return

    if res.get("mode") == "encrypt":
        st.markdown(
            _wrap(_result_head("Hasil enkripsi", res) + '<p class="kv__label result__label">Ciphertext</p>'),
            unsafe_allow_html=True,
        )
        st.code(str(res.get("cipher_hex", "")).upper(), language=None)
        st.markdown(
            _wrap(
                '<div class="result__rest">'
                '<dl class="kv"><div class="kv__row"><dt>Biner</dt><dd>'
                f'<pre class="bits">{esc(chunk_bits(res.get("cipher_bin", "")))}</pre>'
                "</dd></div></dl>"
                f'{_keys_group(res, encrypt=True)}</div>'
            ),
            unsafe_allow_html=True,
        )
        if res.get("trace"):
            with st.expander("Lihat proses per putaran", expanded=False):
                st.markdown(_wrap(_trace_html(res)), unsafe_allow_html=True)
        return

    # Dekripsi
    text = res.get("plaintext_text")
    plaintext_hex = str(res.get("plaintext_hex", ""))
    if text is None:
        code_value = plaintext_hex.upper()
    elif text == "":
        code_value = "Teks kosong."
    else:
        code_value = text
    st.markdown(
        _wrap(_result_head("Hasil dekripsi", res) + '<p class="kv__label result__label">Plaintext</p>'),
        unsafe_allow_html=True,
    )
    st.code(code_value, language=None)
    note = ""
    if res.get("unpadded") is False:
        if text is None:
            note = "Tanpa padding PKCS#7 dan bukan UTF-8; hex mentah ditampilkan."
        else:
            note = "Tanpa padding PKCS#7; teks dibaca langsung dari byte mentah."
    note_html = f'<p class="panel__note">{esc(note)}</p>' if note else ""
    st.markdown(
        _wrap(
            '<div class="result__rest">'
            '<dl class="kv"><div class="kv__row"><dt>Plaintext hex</dt><dd>'
            f'<span class="mono mono--wrap">{esc(plaintext_hex.upper())}</span>'
            f"</dd></div></dl>{note_html}{_keys_group(res, encrypt=False)}</div>"
        ),
        unsafe_allow_html=True,
    )


_STATUS_MARK = {"ok": "✓", "warn": "!", "bad": "×", "muted": "·"}


def _key_feedback_html(fb: dict[str, Any]) -> str:
    tone = fb.get("tone", "muted")
    mark = _STATUS_MARK.get(tone, "·")
    return (
        '<div class="field__status" role="status" aria-live="polite" aria-atomic="true">'
        '<div class="field__status-row">'
        f'<span class="field__status-count">{esc(fb.get("count"))}</span>'
        f'<span class="field__status-chip field__status-chip--{esc(tone)}">'
        f'<span class="field__status-mark" aria-hidden="true">{mark}</span>'
        f'{esc(fb.get("label"))}</span>'
        "</div>"
        f'<p class="field__status-note">{esc(fb.get("message"))}</p>'
        "</div>"
    )


@st.fragment
def _render_key_field(page_no: int, variant: str) -> None:
    spec = VARIANTS.get(variant, VARIANTS["des16"])
    st.markdown(
        _wrap(f'<p class="st-field-label">{esc(spec["keyLabel"])}</p>'),
        unsafe_allow_html=True,
    )
    value = st.text_input(
        spec["keyLabel"],
        key=_k("keyval", page_no),
        label_visibility="collapsed",
        live=True,
    )
    if not isinstance(value, str):
        value = st.session_state.get(_k("keyval", page_no), "")
    st.markdown(
        _wrap(_key_feedback_html(key_feedback(variant, value))),
        unsafe_allow_html=True,
    )
    st.markdown(
        _wrap(f'<p class="field__help">{esc(spec["keyHelp"])}</p>'),
        unsafe_allow_html=True,
    )


def _render_controls(page_no: int) -> None:
    st.markdown(_wrap('<p class="st-legend">Varian</p>'), unsafe_allow_html=True)
    st.radio(
        "Varian",
        options=list(VARIANTS.keys()),
        format_func=lambda key: VARIANTS[key]["label"],
        key=_k("variant", page_no),
        horizontal=True,
        label_visibility="collapsed",
        on_change=_on_variant_change,
        args=(page_no,),
    )
    variant = st.session_state.get(_k("variant", page_no), "des16")
    if variant not in VARIANTS:
        variant = "des16"
    spec = VARIANTS[variant]
    # Hanya isi default bila kunci belum ada; string kosong "" adalah pilihan pengguna.
    if st.session_state.get(_k("keyval", page_no)) is None:
        st.session_state[_k("keyval", page_no)] = spec["keyDefault"]
    st.markdown(_wrap(f'<p class="tool__desc">{esc(spec["desc"])}</p>'), unsafe_allow_html=True)

    with st.container(key="field-plaintext"):
        st.markdown(_wrap('<p class="st-field-label">Plaintext</p>'), unsafe_allow_html=True)
        st.text_input(
            "Plaintext", key=_k("plaintext", page_no), label_visibility="collapsed", placeholder="COMPUTER"
        )
        st.markdown(
            _wrap('<p class="field__help">Teks UTF-8, padding PKCS#7 per blok 8 byte.</p>'),
            unsafe_allow_html=True,
        )

    with st.container(key="field-key"):
        _render_key_field(page_no, variant)

    with st.container(key="field-ciphertext"):
        st.markdown(_wrap('<p class="st-field-label">Ciphertext (hex)</p>'), unsafe_allow_html=True)
        st.text_input(
            "Ciphertext (hex)",
            key=_k("ciphertext", page_no),
            label_visibility="collapsed",
            placeholder="56f1d5c852af813f",
        )
        st.markdown(
            _wrap('<p class="field__help">Terisi otomatis setelah enkripsi, atau tempel sendiri.</p>'),
            unsafe_allow_html=True,
        )

    with st.container(key="tool-actions"):
        col_enc, col_dec = st.columns(2, gap="small")
        with col_enc:
            st.button(
                "Enkripsi",
                key=f"btn-encrypt-{page_no}",
                type="primary",
                width="stretch",
                on_click=_encrypt_cb(page_no),
            )
        with col_dec:
            st.button(
                "Dekripsi",
                key=f"btn-decrypt-{page_no}",
                width="stretch",
                on_click=_decrypt_cb(page_no),
            )


# --------------------------------------------------------------------------
# Halaman tool
# --------------------------------------------------------------------------


def render_tool(page_no: int) -> None:
    meta = TOOL_META[page_no]

    # Nilai awal widget per halaman (hanya bila belum ada di session_state)
    if st.session_state.get(_k("variant", page_no)) not in VARIANTS:
        st.session_state[_k("variant", page_no)] = "des16"
    if _k("plaintext", page_no) not in st.session_state:
        st.session_state[_k("plaintext", page_no)] = "COMPUTER"
    if _k("keyval", page_no) not in st.session_state:
        st.session_state[_k("keyval", page_no)] = VARIANTS[st.session_state[_k("variant", page_no)]]["keyDefault"]
    if _k("ciphertext", page_no) not in st.session_state:
        st.session_state[_k("ciphertext", page_no)] = ""

    st.markdown(theme.topbar(page_no, "tool"), unsafe_allow_html=True)

    with st.container(key="tool-root"):
        with st.container(key=f"tool-page-{page_no}"):
            st.markdown(
                _wrap(
                    '<div class="tool-intro">'
                    f'<a class="back" href="/v{page_no}">Kembali ke landing</a>'
                    f'<h1 id="tool-title">{esc(meta["h1"])}</h1>'
                    f'<p class="lead">{esc(meta["lead"])}</p>'
                    "</div>"
                ),
                unsafe_allow_html=True,
            )
            with st.container(key=f"tool-{meta['chrome']}"):
                if meta["bar"]:
                    st.markdown(_wrap(_LAUNCHER_BAR), unsafe_allow_html=True)
                col_controls, col_output = st.columns(meta["cols"], gap="small")
                with col_controls:
                    with st.container(key="tool-controls"):
                        _render_controls(page_no)
                with col_output:
                    with st.container(key="tool-output"):
                        _render_output(page_no)

    st.markdown(theme.footer(page_no, "tool"), unsafe_allow_html=True)
