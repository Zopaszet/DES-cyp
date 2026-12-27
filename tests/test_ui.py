"""Test UI Streamlit DES Lab memakai ``streamlit.testing.v1.AppTest``.

Aplikasi sekarang satu halaman tool: pemilih varian memakai tombol
tersegmentasi (``st.segmented_control``), bukan radio.
"""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from ui import tool

APP_PATH = Path(__file__).resolve().parents[1] / "streamlit_app.py"


def _tool_app() -> None:
    from ui import tool as tool_mod

    tool_mod.render_tool()


def _start() -> AppTest:
    at = AppTest.from_function(_tool_app, default_timeout=30)
    at.run(timeout=30)
    assert not at.exception, at.exception
    return at


def _key_feedback_html(at) -> str:
    matches = [m.value for m in at.markdown if "field__status" in m.value]
    assert len(matches) == 1, matches
    return matches[0]


def _all_markdown(at) -> str:
    return "\n".join(m.value for m in at.markdown)


def test_app_boots_directly_to_single_tool_page():
    at = AppTest.from_file(str(APP_PATH), default_timeout=60)
    at.run(timeout=60)
    assert not at.exception, at.exception
    assert any("DES Lab" in m.value for m in at.markdown)
    assert len(at.text_input) == 3
    assert len(at.segmented_control) == 1
    assert len(at.radio) == 0
    assert sorted(at.segmented_control[0].options) == ["DES-16", "DES-20", "DES-X20"]
    labels = [b.label for b in at.button]
    assert "Enkripsi" in labels and "Dekripsi" in labels


def test_single_tool_page_has_no_landing_or_dashboard_copy():
    at = _start()
    text = _all_markdown(at)
    for stale in ("Kembali ke landing", "Hasil eksperimen", "V1 Launcher", "V5 Spotlight", "Tautan halaman"):
        assert stale not in text, stale


def test_variant_toggle_switches_and_resets_default_key():
    at = _start()
    assert at.session_state["variant"] == "des16"
    assert at.session_state["keyval"] == "kunci-16"
    assert "Kunci (8 byte)" in _all_markdown(at)
    assert "16 putaran" in _all_markdown(at)

    at.segmented_control[0].set_value("des20").run(timeout=30)
    assert not at.exception, at.exception
    assert at.session_state["variant"] == "des20"
    assert at.session_state["keyval"] == "kunci-16"
    html = _key_feedback_html(at)
    assert "8 / 8 byte" in html and "Kuat" in html
    assert "Kunci (8 byte)" in _all_markdown(at)
    assert "20 putaran" in _all_markdown(at)

    at.segmented_control[0].set_value("desx20").run(timeout=30)
    assert not at.exception, at.exception
    assert at.session_state["variant"] == "desx20"
    assert at.session_state["keyval"] == "des-x20-demo"
    text = _all_markdown(at)
    assert "Master key" in text
    assert "Kunci (8 byte)" not in text
    assert "K, K1, dan K2" in text
    html = _key_feedback_html(at)
    assert "12 byte" in html
    assert "/ 8 byte" not in html

    at.segmented_control[0].set_value("des16").run(timeout=30)
    assert not at.exception, at.exception
    assert at.session_state["variant"] == "des16"
    assert at.session_state["keyval"] == "kunci-16"
    assert "Kunci (8 byte)" in _all_markdown(at)


def test_tool_encrypt_decrypt_roundtrip():
    at = _start()
    assert at.session_state["keyval"] == "kunci-16"
    at.button[0].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["D3AEBF956A2F6856"]
    result = at.session_state["result"]
    assert result["ok"] is True
    assert result["cipher_hex"] == "d3aebf956a2f6856"
    # Expander trace muncul setelah enkripsi.
    assert len(at.expander) == 1
    assert at.expander[0].label == "Lihat proses per putaran"

    at.button[1].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["COMPUTER"]


def test_tool_desx20_master_key_roundtrip():
    at = _start()
    at.segmented_control[0].set_value("desx20").run(timeout=30)
    assert at.session_state["keyval"] == "des-x20-demo"
    at.text_input[0].set_value("rahasia")
    at.button[0].click().run(timeout=30)
    assert not at.exception
    enc = at.session_state["result"]
    assert enc["ok"] is True
    assert enc["derived_keys"] is not None
    assert [c.value for c in at.code] == [enc["cipher_hex"].upper()]

    at.button[1].click().run(timeout=30)
    assert not at.exception
    assert [c.value for c in at.code] == ["rahasia"]


def test_tool_key_feedback_default():
    at = _start()
    html = _key_feedback_html(at)
    assert "8 / 8 byte" in html
    assert "Kuat" in html
    assert 'role="status"' in html
    assert "field__status-chip--ok" in html


def test_tool_key_feedback_updates_while_typing():
    at = _start()
    assert "8 / 8 byte" in _key_feedback_html(at)

    # Teks terlalu pendek: penghitung dan status ikut berubah tanpa klik tombol.
    at.text_input[1].set_value("1234").run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval"] == "1234"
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
    assert at.session_state["keyval"] == "?!><abcd"


def test_tool_key_feedback_weak_key_des20_rejected():
    at = _start()
    at.segmented_control[0].set_value("des20").run(timeout=30)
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
    assert at.session_state["keyval"] == "\x01" * 8


def test_tool_key_feedback_desx20_master_key():
    at = _start()
    at.segmented_control[0].set_value("desx20").run(timeout=30)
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
    at = _start()

    # Kosongkan kunci: nilai "" harus dipertahankan, bukan dianggap belum diisi.
    at.text_input[1].set_value("").run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval"] == ""
    html = _key_feedback_html(at)
    assert "0 / 8 byte" in html
    assert "Kosong" in html

    # Menekan Enkripsi dengan kunci kosong tidak boleh memakai kunci default.
    at.button[0].click().run(timeout=30)
    assert not at.exception
    assert at.session_state["keyval"] == ""
    result = at.session_state["result"]
    assert result["ok"] is False
    assert result["message"] == "Kunci tidak boleh kosong."
    assert any("Kunci tidak boleh kosong." in m.value for m in at.markdown)
    assert any("Kosong" in m.value and "0 / 8 byte" in m.value for m in at.markdown)


def test_tool_weak_key_shows_friendly_error():
    at = _start()
    at.segmented_control[0].set_value("des20").run(timeout=30)
    at.text_input[0].set_value("COMPUTER")
    at.text_input[1].set_value("\x01" * 8)
    at.button[0].click().run(timeout=30)
    assert not at.exception
    result = at.session_state["result"]
    assert result["ok"] is False
    assert result["message"] == (
        "Kunci K termasuk weak/semi-weak key DES; ditolak oleh varian modifikasi."
    )
    assert any("weak/semi-weak" in m.value for m in at.markdown)
