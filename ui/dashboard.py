"""Komponen HTML dashboard eksperimen (port dari app.js Raycast lama).

Semua komponen menerima ``data`` hasil ``load_experiments`` dan mengembalikan
string HTML. Angka diformat dengan helper di ``ui.data``.
"""

from __future__ import annotations

import html
from typing import Any, Iterable

from . import data as D

SAC_LEAD = "Rata-rata bit ciphertext yang berubah saat satu bit plaintext dibalik."
VARIANT_LABEL = {
    "des16": "DES-16",
    "des20": "DES-20",
    "des24": "DES-24",
    "desx16": "DES-X16",
    "desx20": "DES-X20",
    "desx24": "DES-X24",
}


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def up(value: Any) -> str:
    return ("" if value is None else str(value)).upper()


def _join_id(items: Iterable[str]) -> str:
    arr = [x for x in items if x]
    if len(arr) <= 1:
        return "".join(arr)
    if len(arr) == 2:
        return arr[0] + " dan " + arr[1]
    return ", ".join(arr[:-1]) + ", dan " + arr[-1]


def _kv_row(label: str, value_html: str) -> str:
    return f'<div class="kv__row"><dt>{esc(label)}</dt><dd>{value_html}</dd></div>'


# --------------------------------------------------------------------------
# Panel bersama
# --------------------------------------------------------------------------


def roundtrip_line(data: dict[str, Any]) -> str:
    rt = data.get("roundtrip") or []
    if not rt:
        return ""
    all_pass = all(r.get("pass") is True for r in rt)
    names = [VARIANT_LABEL.get(r.get("variant"), up(r.get("variant"))) for r in rt]
    status = "lulus" if all_pass else "belum lulus semua"
    return f"Roundtrip {_join_id(names)} {status}."


def regression_panel(data: dict[str, Any], id: str = "reg-title", head: bool = True) -> str:
    reg = data.get("regression") or {}
    passed = reg.get("pass") is True
    rows = [
        _kv_row("Plaintext", f'<span class="mono mono--wrap">{esc(reg.get("plaintext"))}</span>'),
        _kv_row("Kunci", f'<span class="mono mono--wrap">{esc(up(reg.get("key_hex")))}</span>'),
        _kv_row(
            "Ciphertext",
            f'<span class="reading reading--sm">{esc(up(reg.get("actual_cipher_hex")))}</span>',
        ),
    ]
    expected = up(reg.get("expected_cipher_hex"))
    if not passed and expected and expected != up(reg.get("actual_cipher_hex")):
        rows.append(_kv_row("Diharapkan", f'<span class="mono mono--wrap">{esc(expected)}</span>'))
    rt = roundtrip_line(data)
    header = (
        ""
        if not head
        else (
            f'<header class="panel__head"><h3 id="{esc(id)}">Regresi DES-16</h3>'
            f'<span class="chip {"chip--ok" if passed else "chip--bad"}">'
            f'{"Lulus" if passed else "Gagal"}</span></header>'
        )
    )
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    note = f'<p class="panel__note">{esc(rt)}</p>' if rt else ""
    return (
        f'<article class="panel"{aria}>{header}'
        f'<dl class="kv">{"".join(rows)}</dl>{note}</article>'
    )


def comp_parts(data: dict[str, Any]) -> list[dict[str, Any]]:
    comp = data.get("complementation") or {}
    out = []
    for key, label in (("des16", "DES-16"), ("desx20", "DES-X20")):
        if comp.get(key):
            c = comp[key]
            out.append({"key": key, "label": label, "c": c, "matches": D._num(c.get("matches")), "trials": D._num(c.get("trials")), "rate": D._num(c.get("rate"))})
    return out


def comp_line(data: dict[str, Any]) -> str:
    comp = data.get("complementation") or {}
    dx = comp.get("desx20")
    if not dx:
        return ""
    if D._num(dx.get("matches")) == 0:
        return "Komplementasi DES-X20 terputus."
    if D._num(dx.get("rate")) >= 0.995:
        return f"DES-X20 tetap memenuhi sifat komplementasi pada {D.fmt_int(dx.get('trials'))} percobaan."
    return f"DES-X20 cocok pada {D.fmt_int(dx.get('matches'))} dari {D.fmt_int(dx.get('trials'))} percobaan."


def comp_bar(key: str, label: str, c: dict[str, Any]) -> str:
    pct = max(0.0, min(100.0, D._num(c.get("rate")) * 100))
    muted = " bars__fill--muted" if key == "desx20" else ""
    value = f"{D.fmt_int(c.get('matches'))} dari {D.fmt_int(c.get('trials'))} cocok, {D.fmt_rate(c.get('rate'))}"
    return (
        '<li class="bars__row">'
        f'<div class="bars__head"><span class="bars__label">{esc(label)}</span>'
        f'<span class="bars__value mono">{esc(value)}</span></div>'
        f'<div class="bars__track" aria-hidden="true"><span class="bars__fill{muted}" style="width:{pct:.2f}%"></span></div>'
        "</li>"
    )


def comp_bars(data: dict[str, Any]) -> str:
    return "".join(comp_bar(p["key"], p["label"], p["c"]) for p in comp_parts(data))


def comp_panel(data: dict[str, Any], id: str = "comp-title", head: bool = True) -> str:
    parts = comp_parts(data)
    trials = D.fmt_int(parts[0]["c"].get("trials")) if parts else ""
    line = comp_line(data)
    header = (
        ""
        if not head
        else (
            f'<header class="panel__head"><h3 id="{esc(id)}">Sifat komplementasi</h3>'
            + (f'<span class="chip">{esc(trials)} percobaan</span>' if trials else "")
            + "</header>"
        )
    )
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    note = f'<p class="panel__note">{esc(line)}</p>' if line else ""
    return (
        f'<article class="panel"{aria}>{header}'
        f'<ul class="bars">{comp_bars(data)}</ul>{note}</article>'
    )


# --------------------------------------------------------------------------
# SAC: grafik SVG + tabel
# --------------------------------------------------------------------------


def sac_caption(data: dict[str, Any]) -> str:
    rows = data.get("sac_vs_rounds") or []
    samples = None
    if rows and rows[0].get("samples") is not None:
        samples = rows[0].get("samples")
    elif isinstance((data.get("meta") or {}).get("samples"), dict):
        samples = data["meta"]["samples"].get("sac")
    tail = "."
    if samples is not None:
        tail = f", {D.fmt_int(samples)} sampel per titik."
    return "Garis putus-putus adalah ideal 32 bit" + tail


def sac_svg(data: dict[str, Any], width: int, height: int) -> str:
    rows = data.get("sac_vs_rounds") or []
    if not rows:
        return ""
    narrow = width < 560
    m = {"top": 28, "right": 16 if narrow else 22, "bottom": 44, "left": 40}
    plot_w = width - m["left"] - m["right"]
    plot_h = height - m["top"] - m["bottom"]
    x_min = D._num(rows[0].get("rounds"))
    x_max = D._num(rows[-1].get("rounds"))
    ideal = D._num(rows[0].get("ideal")) or 32.0
    y_min = max(0.0, ((ideal - 8) // 4) * 4)
    y_max = -((-(ideal + 8)) // 4) * 4

    def x_of(v: float) -> float:
        return m["left"] + ((D._num(v) - x_min) / max(1.0, x_max - x_min)) * plot_w

    def y_of(v: float) -> float:
        return m["top"] + (1 - ((D._num(v) - y_min) / max(1.0, y_max - y_min))) * plot_h

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" focusable="false" '
        f'aria-label="Grafik garis SAC: rata-rata bit ciphertext yang berubah per jumlah putaran, '
        f'dari {D.fmt_dec(rows[0].get("mean_hamming"), 2)} bit pada putaran {esc(rows[0].get("rounds"))} '
        f'menjadi {D.fmt_dec(rows[-1].get("mean_hamming"), 2)} bit pada putaran {esc(rows[-1].get("rounds"))}. '
        f'Garis ideal {D.fmt_auto(ideal)} bit.">'
    ]
    v = y_min
    while v <= y_max + 1e-9:
        y = y_of(v)
        parts.append(f'<line class="chart__grid" x1="{m["left"]}" x2="{m["left"] + plot_w}" y1="{y:.1f}" y2="{y:.1f}"/>')
        parts.append(f'<text x="{m["left"] - 8}" y="{y + 4:.1f}" text-anchor="end">{D.fmt_auto(v)}</text>')
        v += 4
    for r in rows:
        parts.append(
            f'<text x="{x_of(r.get("rounds")):.1f}" y="{m["top"] + plot_h + 20}" text-anchor="middle">{esc(r.get("rounds"))}</text>'
        )
    parts.append(
        f'<text x="{m["left"] + plot_w / 2:.1f}" y="{height - 6}" text-anchor="middle">putaran</text>'
    )
    y_ideal = y_of(ideal)
    parts.append(
        f'<line class="chart__ideal" x1="{m["left"]}" x2="{m["left"] + plot_w}" y1="{y_ideal:.1f}" y2="{y_ideal:.1f}"/>'
    )
    parts.append(
        f'<text class="chart__label" x="{m["left"] + plot_w}" y="{y_ideal - 8:.1f}" text-anchor="end">ideal {D.fmt_auto(ideal)}</text>'
    )
    pts = " ".join(f'{x_of(r.get("rounds")):.1f},{y_of(r.get("mean_hamming")):.1f}' for r in rows)
    parts.append(f'<polyline class="chart__line" points="{pts}" fill="none"/>')
    per = plot_w / max(1, len(rows) - 1)
    show_all = per >= 44
    for i, r in enumerate(rows):
        cx = x_of(r.get("rounds"))
        cy = y_of(r.get("mean_hamming"))
        parts.append(f'<circle class="chart__dot" cx="{cx:.1f}" cy="{cy:.1f}" r="4"/>')
        is_first = i == 0
        is_last = i == len(rows) - 1
        if show_all or is_first or is_last:
            anchor = "start" if is_first else ("end" if is_last else "middle")
            lx = cx - 2 if is_first else (cx + 2 if is_last else cx)
            parts.append(
                f'<text class="chart__label" x="{lx:.1f}" y="{cy + 19:.1f}" text-anchor="{anchor}">{D.fmt_dec(r.get("mean_hamming"), 2)}</text>'
            )
    parts.append("</svg>")
    return "".join(parts)


def sac_figure(data: dict[str, Any]) -> str:
    return (
        '<figure class="chart sac">'
        f'<div class="chart__frame sac-narrow">{sac_svg(data, 300, 300)}</div>'
        f'<div class="chart__frame sac-wide">{sac_svg(data, 640, 330)}</div>'
        f"<figcaption>{esc(sac_caption(data))}</figcaption>"
        "</figure>"
    )


def sac_table(data: dict[str, Any]) -> str:
    rows = data.get("sac_vs_rounds") or []
    body = "".join(
        "<tr>"
        f'<td class="num" data-label="Putaran">{esc(r.get("rounds"))}</td>'
        f'<td class="num" data-label="Rata-rata bit">{D.fmt_dec(r.get("mean_hamming"), 3)}</td>'
        f'<td class="num" data-label="Simpangan baku">{D.fmt_dec(r.get("std"), 3)}</td>'
        f'<td class="num" data-label="Sampel">{D.fmt_int(r.get("samples"))}</td>'
        "</tr>"
        for r in rows
    )
    return (
        '<details class="data-table"><summary>Tabel data SAC</summary>'
        '<div class="table-wrap" tabindex="0" role="region" aria-label="Tabel data SAC">'
        '<table class="table table--stack"><thead><tr><th scope="col">Putaran</th>'
        '<th class="num" scope="col">Rata-rata bit</th>'
        '<th class="num" scope="col">Simpangan baku</th>'
        '<th class="num" scope="col">Sampel</th></tr></thead>'
        f"<tbody>{body}</tbody></table></div></details>"
    )


def sac_panel(
    data: dict[str, Any], id: str = "sac-title", title: str | None = None, lead: str | None = None, head: bool = True
) -> str:
    rows = data.get("sac_vs_rounds") or []
    header = (
        ""
        if not head
        else (
            f'<header class="panel__head"><h3 id="{esc(id)}">{esc(title or "Longsoran per putaran")}</h3>'
            f'<span class="chip chip--brand">{D.fmt_int(len(rows))} titik</span></header>'
        )
    )
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    lead_html = f'<p class="panel__lead">{esc(lead)}</p>' if lead else ""
    return (
        f'<article class="panel"{aria}>{header}{lead_html}'
        f"{sac_figure(data)}{sac_table(data)}</article>"
    )


# --------------------------------------------------------------------------
# Sensitivitas kunci, timing, kunci lemah, ruang kunci
# --------------------------------------------------------------------------


def keysens_bars(data: dict[str, Any]) -> str:
    out = []
    for r in data.get("key_sensitivity") or []:
        pct = max(0.0, min(100.0, D._num(r.get("mean_percent"))))
        ideal = r.get("ideal_percent")
        if ideal is None or ideal == "":
            ideal = 50
        ideal = max(0.0, min(100.0, D._num(ideal)))
        out.append(
            '<li class="bars__row">'
            f'<div class="bars__head"><span class="bars__label">{esc(r.get("target"))}</span>'
            f'<span class="bars__value mono">{esc(D.fmt_pct(r.get("mean_percent")))}</span></div>'
            f'<div class="bars__track" aria-hidden="true"><span class="bars__fill" style="width:{pct:.2f}%"></span>'
            f'<span class="bars__ideal" style="inset-inline-start:{ideal:.2f}%"></span></div>'
            "</li>"
        )
    return "".join(out)


def keysens_panel(data: dict[str, Any], id: str = "ks-title", head: bool = True) -> str:
    ks = data.get("key_sensitivity") or []
    k2 = next((r for r in ks if r.get("target") == "K2"), None)
    note = ""
    if k2 is not None and D._num(k2.get("mean_percent")) < 10:
        note = f"K2 di-XOR langsung pada output, jadi hanya mengubah {D.fmt_auto(k2.get('mean_hamming'))} bit ciphertext."
    header = "" if not head else f'<header class="panel__head"><h3 id="{esc(id)}">Sensitivitas kunci</h3></header>'
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    note_html = f'<p class="panel__note">{esc(note)}</p>' if note else ""
    return (
        f'<article class="panel"{aria}>{header}'
        '<p class="panel__lead">Satu bit kunci dibalik; garis menandai ideal 50%.</p>'
        f'<ul class="bars">{keysens_bars(data)}</ul>{note_html}</article>'
    )


def timing_bars(data: dict[str, Any]) -> str:
    timing = data.get("timing") or []
    max_bps = max([D._num(t.get("blocks_per_sec")) for t in timing] + [1.0])
    out = []
    for t in timing:
        pct = max(0.0, min(100.0, (D._num(t.get("blocks_per_sec")) / max_bps) * 100))
        value = f"{D.fmt_int(t.get('blocks_per_sec'))} blok/detik, {D.fmt_rel(t.get('relative'))}"
        out.append(
            '<li class="bars__row">'
            f'<div class="bars__head"><span class="bars__label">{esc(t.get("variant"))}</span>'
            f'<span class="bars__value mono">{esc(value)}</span></div>'
            f'<div class="bars__track" aria-hidden="true"><span class="bars__fill" style="width:{pct:.2f}%"></span></div>'
            "</li>"
        )
    return "".join(out)


def timing_panel(data: dict[str, Any], id: str = "tm-title", head: bool = True) -> str:
    timing = data.get("timing") or []
    blocks = D.fmt_int(timing[0].get("blocks")) if timing else ""
    header = "" if not head else f'<header class="panel__head"><h3 id="{esc(id)}">Waktu komputasi</h3></header>'
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    prefix = (blocks + " blok per varian, ") if blocks else ""
    return (
        f'<article class="panel"{aria}>{header}'
        f'<p class="panel__lead">{esc(prefix)}relatif terhadap DES-16.</p>'
        f'<ul class="bars">{timing_bars(data)}</ul></article>'
    )


def weak_info(data: dict[str, Any]) -> dict[str, Any]:
    wk = data.get("weak_key") or {}
    checked = wk.get("checked") if isinstance(wk.get("checked"), list) else []
    rejected = sum(1 for k in checked if k.get("modified_rejected") is True)
    return {"wk": wk, "checked": checked, "rejected": rejected, "all": wk.get("all_modified_rejected") is True}


def weak_panel(data: dict[str, Any], id: str = "wk-title", head: bool = True) -> str:
    info = weak_info(data)
    checked = info["checked"]
    rejected = info["rejected"]
    all_rej = info["all"]
    line = (
        f"{D.fmt_int(rejected)} dari {D.fmt_int(len(checked))} kunci weak ditolak varian modifikasi."
        if checked
        else "Daftar kunci lemah tidak tersedia."
    )
    hex_list = "".join(
        f'<li><span class="mono">{esc(up(k.get("hex")))}</span>'
        f'<span class="hexlist__tag">{esc(k.get("label"))}</span></li>'
        for k in checked
    )
    header = (
        ""
        if not head
        else (
            f'<header class="panel__head"><h3 id="{esc(id)}">Kunci lemah</h3>'
            f'<span class="chip {"chip--ok" if all_rej else "chip--bad"}">'
            f'{"Semua ditolak" if all_rej else "Ada yang lolos"}</span></header>'
        )
    )
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    details = (
        f'<details class="data-table"><summary>Daftar kunci yang diuji</summary><ul class="hexlist">{hex_list}</ul></details>'
        if checked
        else ""
    )
    return (
        f'<article class="panel"{aria}>{header}'
        f'<p class="panel__lead">{esc(line)}</p>{details}</article>'
    )


def keyspace_sorted(data: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(data.get("key_space") or [], key=lambda k: D._num(k.get("nominal_bits")))


def keyspace_panel(data: dict[str, Any], id: str = "ksp-title", head: bool = True) -> str:
    ks = keyspace_sorted(data)
    rows = "".join(
        "<tr>"
        f'<td data-label="Varian">{esc(k.get("variant"))}</td>'
        f'<td class="num" data-label="Nominal">{D.fmt_int(k.get("nominal_bits"))} bit</td>'
        f'<td class="num" data-label="Estimasi efektif">~{D.fmt_int(k.get("effective_estimate_bits"))} bit</td>'
        "</tr>"
        for k in ks
    )
    notes = "".join(
        f'<li><strong>{esc(k.get("variant"))}</strong> <span>{esc(k.get("note"))}</span></li>' for k in ks
    )
    top = ks[-1] if ks else None
    nominal_note = (
        f'{D.fmt_int(top.get("nominal_bits"))} bit nominal bukan berarti aman {D.fmt_int(top.get("nominal_bits"))}-bit.'
        if top
        else ""
    )
    header = "" if not head else f'<header class="panel__head"><h3 id="{esc(id)}">Ruang kunci</h3></header>'
    aria = "" if not head else f' aria-labelledby="{esc(id)}"'
    note_html = f'<p class="keyspace__note">{esc(nominal_note)}</p>' if nominal_note else ""
    return (
        f'<article class="panel"{aria}>{header}'
        '<div class="table-wrap" tabindex="0" role="region" aria-label="Tabel ruang kunci">'
        '<table class="table table--stack"><thead><tr><th scope="col">Varian</th>'
        '<th class="num" scope="col">Nominal</th><th class="num" scope="col">Estimasi efektif</th>'
        f"</tr></thead><tbody>{rows}</tbody></table></div>{note_html}"
        f'<details class="data-table"><summary>Catatan tiap varian</summary><ul class="notes">{notes}</ul>'
        '<p class="notes__meta">Angka efektif adalah estimasi literatur, bukan bukti untuk varian ini.</p></details>'
        "</article>"
    )


def method_details(data: dict[str, Any]) -> str:
    meta = data.get("meta") or {}
    s = meta.get("samples") or {}
    date_text = D.format_date(meta.get("generated_at"))
    bits = []
    if meta.get("seed") is not None or date_text:
        seed_txt = f"Seed {D.fmt_int(meta.get('seed') or 0)}"
        bits.append(seed_txt + (f", dibangkitkan {date_text}." if date_text else "."))
    if s.get("sac") is not None and s.get("key_sensitivity") is not None and s.get("complementation") is not None:
        bits.append(
            f"Sampel: SAC {D.fmt_int(s.get('sac'))}, sensitivitas kunci {D.fmt_int(s.get('key_sensitivity'))}, "
            f"komplementasi {D.fmt_int(s.get('complementation'))}; timing {D.fmt_int(s.get('timing_blocks') or 0)} blok per varian."
        )
    if not meta.get("notes") and not bits:
        return ""
    meta_html = f'<p class="notes__meta">{esc(" ".join(bits))}</p>' if bits else ""
    notes_html = f'<p class="notes__full">{esc(meta.get("notes"))}</p>' if meta.get("notes") else ""
    return (
        f'<details class="data-table"><summary>Catatan lengkap dari berkas hasil</summary>{meta_html}{notes_html}</details>'
    )


def method_panel(data: dict[str, Any], anchor: str = "", heading_id: str = "metode-title") -> str:
    ids = f' id="{esc(anchor)}"' if anchor else ""
    items = [
        "Varian modifikasi bersifat edukatif dan bukan untuk produksi.",
        "Blok 64-bit dengan S-box asli DES; kunci efektif DES 56 bit.",
    ]
    notes = "".join(f"<li>{esc(t)}</li>" for t in items)
    return (
        f'<article class="panel"{ids} aria-labelledby="{esc(heading_id)}">'
        f'<header class="panel__head"><h3 id="{esc(heading_id)}">Metode dan batasan</h3></header>'
        f'<ul class="notes">{notes}</ul>{method_details(data)}</article>'
    )


def meta_rows(data: dict[str, Any]) -> str:
    meta = data.get("meta") or {}
    s = meta.get("samples") or {}
    rows = []
    if meta.get("seed") is not None:
        rows.append(_kv_row("Seed", f'<span class="mono">{esc(D.fmt_int(meta.get("seed")))}</span>'))
    date_text = D.format_date(meta.get("generated_at"))
    if date_text:
        rows.append(_kv_row("Dibangkitkan", esc(date_text)))
    if s.get("sac") is not None:
        rows.append(_kv_row("Sampel SAC", f'<span class="mono">{esc(D.fmt_int(s.get("sac")))}</span>'))
    if s.get("key_sensitivity") is not None:
        rows.append(
            _kv_row("Sampel sensitivitas kunci", f'<span class="mono">{esc(D.fmt_int(s.get("key_sensitivity")))}</span>')
        )
    if s.get("complementation") is not None:
        rows.append(
            _kv_row("Sampel komplementasi", f'<span class="mono">{esc(D.fmt_int(s.get("complementation")))}</span>')
        )
    if s.get("timing_blocks") is not None:
        rows.append(
            _kv_row("Blok timing per varian", f'<span class="mono">{esc(D.fmt_int(s.get("timing_blocks")))}</span>')
        )
    return f'<dl class="kv">{"".join(rows)}</dl>' if rows else ""


# --------------------------------------------------------------------------
# Dashboard per variasi
# --------------------------------------------------------------------------


def dash_v1(data: dict[str, Any]) -> str:
    return (
        '<section class="dash dash--v1 dash-sec" id="hasil" aria-labelledby="hasil-title">'
        '<div class="container">'
        '<div class="sechead"><h2 id="hasil-title">Bukti dari eksperimen</h2>'
        '<p class="lead">Setiap angka di bawah dibaca dari berkas hasil saat halaman dimuat.</p></div>'
        '<div class="bento bento--trio">'
        f'<div class="bento__cell">{regression_panel(data)}</div>'
        f'<div class="bento__cell">{comp_panel(data)}</div>'
        f'<div class="bento__cell">{weak_panel(data)}</div>'
        "</div></div></section>"
        '<section class="dash-sec" id="sac" aria-label="Longsoran per putaran dan sensitivitas kunci">'
        '<div class="container"><div class="bento bento--duo">'
        f'<div class="bento__cell">{sac_panel(data, title="Longsoran per putaran", lead=SAC_LEAD)}</div>'
        f'<div class="bento__cell">{keysens_panel(data)}</div>'
        "</div></div></section>"
        '<section class="dash-sec" id="ruang" aria-label="Waktu komputasi dan ruang kunci">'
        '<div class="container"><div class="bento bento--flip">'
        f'<div class="bento__cell">{timing_panel(data)}</div>'
        f'<div class="bento__cell">{keyspace_panel(data)}</div>'
        "</div></div></section>"
        '<section class="dash-sec" id="metode" aria-labelledby="metode-title">'
        f'<div class="container">{method_panel(data, "", "metode-title")}</div></section>'
    )


def dash_v2(data: dict[str, Any]) -> str:
    comp = data.get("complementation") or {}
    rows = data.get("sac_vs_rounds") or []
    tm = data.get("timing") or []
    info = weak_info(data)
    reg_ok = (data.get("regression") or {}).get("pass") is True

    def pct(c: dict[str, Any] | None) -> str:
        if not c:
            return "tidak tersedia"
        return f"{D.fmt_int(c.get('matches'))}/{D.fmt_int(c.get('trials'))}"

    checked_n = len(info["checked"])
    metrics = [
        ("Regresi DES-16", "Lulus" if reg_ok else "Gagal", "ok" if reg_ok else ""),
        ("Komplementasi DES-16", pct(comp.get("des16")), ""),
        ("Komplementasi DES-X20", pct(comp.get("desx20")), ""),
        ("Titik SAC", f"{D.fmt_int(len(rows))} titik", ""),
        ("Waktu DES-20", D.fmt_rel(tm[1].get("relative")) if len(tm) > 1 else "tidak tersedia", ""),
        (
            "Kunci lemah ditolak",
            f"{D.fmt_int(info['rejected'])}/{D.fmt_int(checked_n)}",
            "ok" if (info["rejected"] == checked_n and checked_n) else "",
        ),
    ]
    metrics_html = (
        '<dl class="metrics">'
        + "".join(
            f'<div class="metric"><dt class="metric__name">{esc(name)}</dt>'
            f'<dd class="metric__value{" metric__value--ok" if tone == "ok" else ""}">{esc(value)}</dd></div>'
            for name, value, tone in metrics
        )
        + "</dl>"
    )

    def row(a: str, b: str) -> str:
        return f'<div class="container"><div class="console"><div class="console__row">{a}{b}</div></div></div>'

    return (
        '<section class="dash dash--v2 dash-sec" id="hasil" aria-labelledby="hasil-title">'
        '<div class="container"><div class="sechead"><h2 id="hasil-title">Ringkasan percobaan</h2>'
        '<p class="lead">Angka utama dari berkas hasil; rinciannya di bawah.</p></div>'
        f"{metrics_html}</div></section>"
        f'<section class="dash-sec" id="uji" aria-label="Regresi dan komplementasi">{row(regression_panel(data), comp_panel(data))}</section>'
        '<section class="dash-sec" id="sac" aria-label="Longsoran per putaran"><div class="container"><div class="console__wide">'
        f'{sac_panel(data, title="Longsoran per putaran", lead=SAC_LEAD)}</div></div></section>'
        f'<section class="dash-sec" id="kunci" aria-label="Sensitivitas kunci dan waktu komputasi">{row(keysens_panel(data), timing_panel(data))}</section>'
        f'<section class="dash-sec" id="ruang" aria-label="Kunci lemah dan ruang kunci">{row(weak_panel(data), keyspace_panel(data))}</section>'
        '<section class="dash-sec" id="metode" aria-labelledby="metode-title">'
        f'<div class="container">{method_panel(data)}</div></section>'
    )


def dash_v3(data: dict[str, Any]) -> str:
    rows = data.get("sac_vs_rounds") or []
    first = rows[0] if rows else None
    last = rows[-1] if rows else None
    figures = []
    if first and last:
        figures.append((D.fmt_dec(last.get("mean_hamming"), 2), f"bit berubah pada putaran {last.get('rounds')}"))
        figures.append((D.fmt_dec(first.get("mean_hamming"), 2), f"bit berubah pada putaran {first.get('rounds')}"))
        samples = last.get("samples")
        if samples is None:
            samples = ((data.get("meta") or {}).get("samples") or {}).get("sac")
        if samples is not None:
            figures.append((D.fmt_int(samples), "sampel per titik"))
    figure_html = ""
    if figures:
        figure_html = (
            '<div class="figure-row">'
            + "".join(
                f'<div class="figure-row__item"><span class="figure-row__value">{esc(v)}</span>'
                f'<span class="figure-row__name">{esc(n)}</span></div>'
                for v, n in figures
            )
            + "</div>"
        )
    rng = f", dari putaran {first.get('rounds')} sampai {last.get('rounds')}" if first and last else ""
    sac_lead = SAC_LEAD.rstrip(".") + rng + "."
    return (
        '<section class="dsection" id="hasil" aria-labelledby="uji-title"><div class="container">'
        '<div class="sechead"><h2 id="uji-title">Uji regresi dan komplementasi</h2>'
        '<p class="lead">Vektor baku DES tetap cocok; komplementasi terputus di DES-X20.</p></div>'
        f'<div class="duo">{regression_panel(data)}{comp_panel(data)}</div></div></section>'
        '<section class="dsection dsection--well" id="sac" aria-labelledby="sac-title"><div class="container">'
        '<div class="sechead"><h2 id="sac-title">Longsoran per putaran</h2>'
        f'<p class="lead">{esc(sac_lead)}</p></div>{figure_html}'
        f'<article class="panel" aria-label="Grafik SAC">{sac_figure(data)}{sac_table(data)}</article>'
        "</div></section>"
        '<section class="dsection" id="kunci" aria-labelledby="kunci-title"><div class="container">'
        '<div class="sechead"><h2 id="kunci-title">Sensitivitas kunci dan waktu</h2>'
        '<p class="lead">Perubahan satu bit kunci dan biaya tiap varian.</p></div>'
        f'<div class="duo">{keysens_panel(data)}{timing_panel(data)}</div></div></section>'
        '<section class="dsection" id="ruang" aria-labelledby="ruang-title"><div class="container">'
        '<div class="sechead"><h2 id="ruang-title">Kunci lemah dan ruang kunci</h2>'
        '<p class="lead">Enam belas kunci lemah diuji, dan angka nominal dibandingkan dengan estimasi literatur.</p></div>'
        f'<div class="duo">{weak_panel(data)}{keyspace_panel(data)}</div></div></section>'
        '<section class="dsection" id="metode" aria-labelledby="metode-title">'
        f'<div class="container">{method_panel(data)}</div></section>'
    )


def dash_v4(data: dict[str, Any]) -> str:
    comp = data.get("complementation") or {}
    d16 = comp.get("des16") or {"matches": 0, "trials": 0, "rate": 0}
    dx = comp.get("desx20") or {"matches": 0, "trials": 0, "rate": 0}
    rows = data.get("sac_vs_rounds") or []
    last = rows[-1] if rows else None
    ideal = rows[0].get("ideal") if rows and rows[0].get("ideal") is not None else 32
    last_figure = ""
    if last:
        last_figure = (
            f'<div class="ed-figure"><p class="figure-xl">{D.fmt_dec(last.get("mean_hamming"), 2)}<small> bit</small></p>'
            f'<p class="ed-figure__note">Rata-rata bit berubah pada putaran {esc(last.get("rounds"))}; '
            f'garis ideal ada di {D.fmt_auto(ideal)} bit.</p></div>'
        )
    return (
        '<section class="story" id="hasil" aria-labelledby="uji-title"><div class="container">'
        '<div class="sechead"><h2 id="uji-title">Uji regresi dan komplementasi</h2>'
        '<p class="lead">Vektor baku DES cocok, dan DES-X20 tidak lagi mewarisi sifat komplementasi.</p></div>'
        '<div class="story__grid">'
        f'<div class="story__prose">{regression_panel(data)}</div>'
        '<div class="story__prose">'
        f'<div class="ed-figure"><p class="figure-xl">{D.fmt_int(d16.get("matches"))}<small>/{D.fmt_int(d16.get("trials"))}</small></p>'
        f'<p class="ed-figure__note">DES-16 cocok pada {esc(D.fmt_rate(d16.get("rate")))} percobaan komplementasi.</p></div>'
        f'<div class="ed-figure"><p class="figure-xl figure-xl--brand">{D.fmt_int(dx.get("matches"))}<small>/{D.fmt_int(dx.get("trials"))}</small></p>'
        f'<p class="ed-figure__note">{esc(comp_line(data))}</p></div>'
        "</div></div></div></section>"
        '<section class="story" id="sac" aria-labelledby="sac-title"><div class="container">'
        f'<div class="sechead"><h2 id="sac-title">Longsoran per putaran</h2><p class="lead">{esc(SAC_LEAD)}</p></div>'
        '<div class="story__grid story__grid--flip">'
        f'<div class="story__prose">{last_figure}</div>'
        f'<div>{sac_panel(data, id="", head=False)}</div>'
        "</div></div></section>"
        '<section class="story" id="kunci" aria-labelledby="kunci-title"><div class="container">'
        '<div class="sechead"><h2 id="kunci-title">Sensitivitas kunci dan waktu</h2>'
        '<p class="lead">Perubahan satu bit kunci dan biaya tiap varian.</p></div>'
        f'<div class="panels panels--two">{keysens_panel(data)}{timing_panel(data)}</div></div></section>'
        '<section class="story" id="ruang" aria-labelledby="ruang-title"><div class="container">'
        '<div class="sechead"><h2 id="ruang-title">Kunci lemah dan ruang kunci</h2>'
        '<p class="lead">Enam belas kunci lemah diuji, dan angka nominal dibandingkan dengan estimasi literatur.</p></div>'
        f'<div class="panels panels--two">{weak_panel(data)}{keyspace_panel(data)}</div></div></section>'
        '<section class="story" id="metode" aria-labelledby="metode-title">'
        f'<div class="container">{method_panel(data)}</div></section>'
    )


def dash_v5(data: dict[str, Any]) -> str:
    comp = data.get("complementation") or {}
    rows = data.get("sac_vs_rounds") or []
    ks = data.get("key_sensitivity") or []
    tm = data.get("timing") or []
    info = weak_info(data)
    kss = keyspace_sorted(data)
    meta = data.get("meta") or {}

    def item(title: str, value: str, body: str) -> str:
        return (
            '<details class="ledger__item"><summary class="ledger__summary">'
            f'<span class="ledger__title">{esc(title)}</span>'
            f'<span class="ledger__value">{esc(value)}</span></summary>'
            f'<div class="ledger__body">{body}</div></details>'
        )

    def head(id_: str, title: str, lead: str) -> str:
        return f'<div class="sechead"><h2 id="{esc(id_)}">{esc(title)}</h2><p class="lead">{esc(lead)}</p></div>'

    def single_comp(key: str, label: str) -> str:
        c = comp.get(key)
        if not c:
            return ""
        note = "DES klasik memenuhi sifat komplementasi." if key == "des16" else comp_line(data)
        return (
            f'<div class="ledger__body"><ul class="bars">{comp_bar(key, label, c)}</ul>'
            f'<p class="panel__note">{esc(note)}</p></div>'
        )

    ks_summary = ", ".join(f"{r.get('target')} {D.fmt_pct(r.get('mean_percent'))}" for r in ks)
    tm_summary = " / ".join(D.fmt_rel(t.get("relative")) for t in tm)
    kspace_summary = ", ".join(f"{k.get('variant')} {D.fmt_int(k.get('nominal_bits'))} bit" for k in kss)
    reg_ok = (data.get("regression") or {}).get("pass") is True
    c16 = comp.get("des16") or {}
    cx = comp.get("desx20") or {}
    item_reg = (
        '<details class="ledger__item"><summary class="ledger__summary">'
        '<span class="ledger__title">Regresi DES-16</span>'
        f'<span class="ledger__value">{"Lulus" if reg_ok else "Gagal"}</span></summary>'
        f'<div class="ledger__body">{regression_panel(data, head=False)}</div></details>'
    )
    item_c16 = (
        '<details class="ledger__item"><summary class="ledger__summary">'
        '<span class="ledger__title">Komplementasi DES-16</span>'
        f'<span class="ledger__value">{D.fmt_int(c16.get("matches"))}/{D.fmt_int(c16.get("trials"))}</span></summary>'
        f'{single_comp("des16", "DES-16")}</details>'
    )
    item_cx = (
        '<details class="ledger__item"><summary class="ledger__summary">'
        '<span class="ledger__title">Komplementasi DES-X20</span>'
        f'<span class="ledger__value">{D.fmt_int(cx.get("matches"))}/{D.fmt_int(cx.get("trials"))}</span></summary>'
        f'{single_comp("desx20", "DES-X20")}</details>'
    )
    seed_value = f"Seed {D.fmt_int(meta.get('seed'))}" if meta.get("seed") is not None else "Meta"
    weak_value = f"{D.fmt_int(info['rejected'])} dari {D.fmt_int(len(info['checked']))} ditolak"
    return (
        '<section class="dash dash--v5 dash-sec" id="hasil" aria-labelledby="hasil-title"><div class="container"><div class="dash__narrow">'
        f'{head("hasil-title", "Uji dasar", "Buka tiap baris untuk melihat rinciannya.")}'
        f'<div class="ledger">{item_reg}{item_c16}{item_cx}</div>'
        "</div></div></section>"
        '<section class="dash-sec dash--v5" id="sac" aria-labelledby="sac-title5"><div class="container"><div class="dash__narrow">'
        f'{head("sac-title5", "Longsoran dan kunci", "Grafik, sensitivitas kunci, dan waktu komputasi.")}'
        '<div class="ledger">'
        f'{item("Longsoran per putaran", D.fmt_int(len(rows)) + " titik", sac_panel(data, head=False))}'
        f'{item("Sensitivitas kunci", ks_summary, keysens_panel(data, head=False))}'
        f'{item("Waktu komputasi", tm_summary, timing_panel(data, head=False))}'
        "</div></div></div></section>"
        '<section class="dash-sec dash--v5" id="ruang" aria-labelledby="ruang-title5"><div class="container"><div class="dash__narrow">'
        f'{head("ruang-title5", "Kunci dan berkas hasil", "Kunci lemah, ruang kunci, dan asal angka.")}'
        '<div class="ledger">'
        f'{item("Kunci lemah", weak_value, weak_panel(data, head=False))}'
        f'{item("Ruang kunci", kspace_summary, keyspace_panel(data, head=False))}'
        f'{item("Berkas hasil", seed_value, meta_rows(data))}'
        "</div></div></div></section>"
        '<section class="dash-sec dash--v5" id="metode" aria-labelledby="metode-title"><div class="container"><div class="dash__narrow">'
        f"{method_panel(data)}</div></div></section>"
    )


RENDERERS = {1: dash_v1, 2: dash_v2, 3: dash_v3, 4: dash_v4, 5: dash_v5}


def dashboard_error(message: str) -> str:
    return (
        '<section class="dash dash-sec" id="hasil"><div class="container">'
        '<div class="dash-error" style="padding-block: 0">'
        '<div class="msg msg--bad" role="alert">'
        '<p class="msg__title">Hasil eksperimen belum dapat dimuat.</p>'
        f'<p class="msg__body">{esc(message)}</p>'
        "</div></div></div></section>"
    )
