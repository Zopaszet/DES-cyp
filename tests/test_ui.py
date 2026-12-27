"""Test UI Streamlit DES Lab memakai ``streamlit.testing.v1.AppTest``.

Halaman diuji lewat fungsi render landing/tool (karena navigasi ``st.navigation``
multipage di streamlit_app.py tidak dijalankan langsung oleh AppTest).
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from ui import landing, tool

FORBIDDEN_HTML = ("<form", "<input", "<textarea", "<select")
APP_PATH = Path(__file__).resolve().parents[1] / "streamlit_app.py"


def _key_feedback_html(at) -> str:
    matches = [m.value for m in at.markdown if "field__status" in m.value]
    assert len(matches) == 1, matches
    return matches[0]


def _landing_app(variant: int) -> None:
    import streamlit as st
    from ui import landing as landing_mod

    st.markdown(landing_mod.render_landing(variant), unsafe_allow_html=True)


def _tool_app(page_no: int) -> None:
    from ui import tool as tool_mod

    tool_mod.render_tool(page_no)


def test_app_boots_to_landing_without_widgets():
    at = AppTest.from_file(str(APP_PATH), default_timeout=60)
    at.run(timeout=60)
    assert not at.exception
    assert any("DES Lab" in m.value for m in at.markdown)
    assert len(at.text_input) == 0
    assert len(at.radio) == 0
    assert len(at.button) == 0


def test_landing_html_has_no_form_inputs():
    for n in range(1, 6):
        html = landing.render_landing(n)
        assert "DES Lab" in html, n
        assert f'href="/v{n}-tool"' in html, n
        lowered = html.lower()
        for tag in FORBIDDEN_HTML:
            assert tag not in lowered, (n, tag)


def test_landing_variants_render_without_widgets():
    for n in range(1, 6):
        at = AppTest.from_function(_landing_app, args=(n,), default_timeout=30)
        at.run(timeout=30)
        assert not at.exception, (n, at.exception)
        assert len(at.markdown) >= 1
        assert any("DES Lab" in m.value for m in at.markdown), n
        assert len(at.text_input) == 0
        assert len(at.radio) == 0
        assert len(at.button) == 0
        assert len(at.form) == 0
        assert len(at.selectbox) == 0
        assert len(at.text_area) == 0


def test_tool_pages_have_form_widgets():
    for n in range(1, 6):
        at = AppTest.from_function(_tool_app, args=(n,), default_timeout=30)
        at.run(timeout=30)
        assert not at.exception, (n, at.exception)
        assert len(at.text_input) == 3
        assert len(at.radio) == 1
        labels = [b.label for b in at.button]
        assert "Enkripsi" in labels and "Dekripsi" in labels
        assert any("DES Lab" in m.value for m in at.markdown)


def test_tool_encrypt_decrypt_roundtrip():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    assert at.session_state["keyval_1"] == "kunci-16"
    at.text_input[0].set_value("COMPUTER")
    at.button[0].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["D3AEBF956A2F6856"]
    result = at.session_state["result_1"]
    assert result["ok"] is True
    assert result["cipher_hex"] == "d3aebf956a2f6856"

    at.button[1].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["COMPUTER"]


def test_tool_desx20_master_key_roundtrip():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    at.radio[0].set_value("desx20").run(timeout=30)
    assert at.session_state["keyval_1"] == "des-x20-demo"
    at.text_input[0].set_value("rahasia")
    at.button[0].click().run(timeout=30)
    assert not at.exception
    enc = at.session_state["result_1"]
    assert enc["ok"] is True
    assert enc["derived_keys"] is not None
    assert [c.value for c in at.code] == [enc["cipher_hex"].upper()]

    at.button[1].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["rahasia"]


def test_tool_key_feedback_default_all_pages():
    for n in range(1, 6):
        at = AppTest.from_function(_tool_app, args=(n,), default_timeout=30)
        at.run(timeout=30)
        assert not at.exception, (n, at.exception)
        html = _key_feedback_html(at)
        assert "8 / 8 byte" in html, (n, html)
        assert "Kuat" in html, (n, html)
        assert 'role="status"' in html, n
        assert "field__status-chip--ok" in html, n


def test_tool_key_feedback_updates_while_typing():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    assert "8 / 8 byte" in _key_feedback_html(at)

    # Teks terlalu pendek: penghitung dan status ikut berubah tanpa klik tombol.
    at.text_input[1].set_value("1234").run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval_1"] == "1234"
    html = _key_feedback_html(at)
    assert "4 / 8 byte" in html
    assert "Kurang" in html
    assert "Kuat" not in html
    assert "field__status-chip--warn" in html

    # Tepat 8 byte lagi -> kembali valid dan kuat.
    at.text_input[1].set_value("?!><abcd").run(timeout=30)
    assert not at.exception
    html = _key_feedback_html(at)
    assert "8 / 8 byte" in html
    assert "Kuat" in html
    assert at.session_state["keyval_1"] == "?!><abcd"


def test_tool_key_feedback_weak_key_des20_rejected():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    at.radio[0].set_value("des20").run(timeout=30)
    assert "8 / 8 byte" in _key_feedback_html(at)
    assert "Kuat" in _key_feedback_html(at)

    at.text_input[1].set_value("\x01" * 8).run(timeout=30)
    assert not at.exception
    html = _key_feedback_html(at)
    assert "8 / 8 byte" in html
    assert "Lemah (weak)" in html
    assert "ditolak oleh DES-20" in html
    assert "Kuat" not in html
    assert "field__status-chip--bad" in html
    # Kunci tetap tersimpan untuk tombol Enkripsi/Dekripsi yang akan menolaknya.
    assert at.session_state["keyval_1"] == "\x01" * 8


def test_tool_key_feedback_desx20_master_key():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    at.radio[0].set_value("desx20").run(timeout=30)
    html = _key_feedback_html(at)
    assert "12 byte" in html
    assert "/ 8 byte" not in html
    assert "Kuat" in html
    assert "K turunan" in html

    at.text_input[1].set_value("rahasia").run(timeout=30)
    assert not at.exception
    html = _key_feedback_html(at)
    assert "7 byte" in html
    assert "Kuat" in html


def test_tool_cleared_key_stays_empty_and_encrypt_errors():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    assert not at.exception

    # Kosongkan kunci: nilai "" harus dipertahankan, bukan dianggap belum diisi.
    at.text_input[1].set_value("").run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval_1"] == ""
    html = _key_feedback_html(at)
    assert "0 / 8 byte" in html
    assert "Kosong" in html

    # Menekan Enkripsi dengan kunci kosong tidak boleh memakai kunci default.
    at.button[0].click().run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval_1"] == ""
    result = at.session_state["result_1"]
    assert result["ok"] is False
    assert result["message"] == "Kunci tidak boleh kosong."
    assert any("Kunci tidak boleh kosong." in m.value for m in at.markdown)
    assert any("Kosong" in m.value and "0 / 8 byte" in m.value for m in at.markdown)


def test_tool_weak_key_shows_friendly_error():
    at = AppTest.from_function(_tool_app, args=(1,), default_timeout=30)
    at.run(timeout=30)
    at.radio[0].set_value("des20").run(timeout=30)
    at.text_input[0].set_value("COMPUTER")
    at.text_input[1].set_value("\x01" * 8)
    at.button[0].click().run(timeout=30)
    assert not at.exception
    result = at.session_state["result_1"]
    assert result["ok"] is False
    assert result["message"] == (
        "Kunci K termasuk weak/semi-weak key DES; ditolak oleh varian modifikasi."
    )
    assert any("weak/semi-weak" in m.value for m in at.markdown)
