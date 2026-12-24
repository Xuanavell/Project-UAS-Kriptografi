"""
VigCrypt 256 — Aplikasi Web Kriptografi & Steganografi (Versi Streamlit Cloud)
Menggunakan modul algoritma murni dari nol di folder crypto/:
- Vigenère Cipher (Standar Mod 26, Auto-Key, Beaufort, Extended Mod 256)
- Playfair Cipher (Bujursangkar 5x5)
- Hill Cipher (Matriks 2x2 · Mod 26)
- Enkripsi/Dekripsi Semua Jenis File & Media
- Steganografi Gambar LSB + Extended Vigenère (PNG Lossless & PSNR)
- Histogram Distribusi, Riwayat Pengujian & Ekspor Laporan (.txt / .csv)
"""

from __future__ import annotations

import base64
import csv
import io
import os
import secrets
import time
from datetime import datetime
from typing import Dict, List

import streamlit as st

from crypto.hill26 import process_hill2x2
from crypto.playfair import process_playfair
from crypto.stego_lsb import embed_message, extract_message
from crypto.vigenere26 import process_vigenere26
from crypto.vigenere256 import (
    byte_histogram,
    compute_metrics,
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
    trace_steps,
)

# =========================================================
# KONFIGURASI HALAMAN & GAYA BIRU LANGIT MINIMALIS
# =========================================================
st.set_page_config(
    page_title="VigCrypt 256 — Kriptografi & Steganografi",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Inisialisasi state
DEFAULT_STATES = {
    "theme_mode": "light",
    "txt_variant": "Vigenère Standar (Mod 26 · A–Z)",
    "txt_format": "Base64",
    "txt_key": "",
    "txt_plain": "",
    "txt_cipher": "",
    "hill_k00": 2,
    "hill_k01": 1,
    "hill_k10": 1,
    "hill_k11": 5,
    "txt_result": None,
    "txt_error": "",
    "txt_success": "",
    "file_result": None,
    "stego_embed_res": None,
    "stego_extract_res": None,
    "history": [],
}
for _k, _v in DEFAULT_STATES.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

VARIANT_MAP = {
    "Vigenère Standar (Mod 26 · A–Z)": "standard",
    "Auto-Key Vigenère (Mod 26 · A–Z)": "autokey",
    "Beaufort Cipher (Mod 26 · A–Z)": "beaufort",
    "Playfair Cipher (Bujursangkar 5×5)": "playfair",
    "Hill Cipher (Matriks 2×2 · Mod 26)": "hill2x2",
    "Extended Vigenère (Mod 256 · Semua Karakter)": "extended256",
}


def apply_custom_css() -> None:
    is_dark = st.session_state["theme_mode"] == "dark"
    if is_dark:
        bg = "#0b1320"
        card = "#111d2e"
        soft = "#0d1726"
        border = "#1e324a"
        text = "#f1f5f9"
        muted = "#94a3b8"
        primary = "#0ea5e9"
        primary_soft = "rgba(56, 189, 248, 0.16)"
        primary_text = "#7dd3fc"
    else:
        bg = "#f0f9ff"
        card = "#ffffff"
        soft = "#f8fafc"
        border = "#bae6fd"
        text = "#0f172a"
        muted = "#475569"
        primary = "#0284c7"
        primary_soft = "#e0f2fe"
        primary_text = "#0369a1"

    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {bg};
            color: {text};
        }}
        .block-container {{
            max-width: 1040px;
            padding-top: 3.75rem;
            padding-bottom: 2.5rem;
        }}
        header[data-testid="stHeader"] {{
            background: transparent;
        }}
        h1, h2, h3, h4, p, label, .stMarkdown, .stCaption {{
            color: {text};
        }}
        .vc-subtitle {{
            color: {muted};
            font-size: 0.92rem;
            margin-top: -0.35rem;
            margin-bottom: 0.75rem;
        }}
        .vc-box {{
            background: {card};
            border: 1px solid {border};
            border-radius: 12px;
            padding: 16px 18px;
            margin: 10px 0 14px 0;
        }}
        .vc-pre {{
            background: {soft};
            border: 1px solid {border};
            border-radius: 9px;
            padding: 12px 14px;
            font-family: Consolas, "Courier New", monospace;
            font-size: 0.9rem;
            line-height: 1.7;
            color: {text};
            overflow-x: auto;
            white-space: pre;
        }}
        .pf-table {{
            border-collapse: separate;
            border-spacing: 5px;
            background: {soft};
            border: 1px solid {border};
            border-radius: 10px;
            padding: 6px;
        }}
        .pf-table td {{
            width: 38px;
            height: 38px;
            text-align: center;
            vertical-align: middle;
            font-family: Consolas, "Courier New", monospace;
            font-weight: 700;
            font-size: 0.95rem;
            border-radius: 7px;
            border: 1px solid {border};
            background: {card};
            color: {text};
        }}
        .pf-table td.key-cell {{
            background: {primary_soft};
            border-color: {primary};
            color: {primary_text};
        }}
        div[data-testid="stMetric"] {{
            background: {card};
            border: 1px solid {border};
            border-radius: 10px;
            padding: 10px 14px;
        }}
        div[data-testid="stMetricLabel"] p {{
            color: {muted} !important;
            font-size: 0.8rem !important;
        }}
        div[data-testid="stMetricValue"] {{
            color: {text} !important;
            font-size: 1.1rem !important;
        }}
        .stTextInput input, .stTextArea textarea, .stNumberInput input, .stSelectbox > div > div {{
            background-color: {soft} !important;
            color: {text} !important;
            border-color: {border} !important;
        }}
        button[kind="primary"],
        button[kind="primary"] p,
        button[data-testid="stBaseButton-primary"],
        button[data-testid="stBaseButton-primary"] p {{
            color: #ffffff !important;
        }}
        button[kind="secondary"],
        button[data-testid="stBaseButton-secondary"] {{
            background-color: {card} !important;
            border-color: {border} !important;
        }}
        button[kind="secondary"] p,
        button[data-testid="stBaseButton-secondary"] p {{
            color: {text} !important;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.2f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def is_image_name(name: str) -> bool:
    ext = os.path.splitext(name or "")[1].lower()
    return ext in {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif"}


def add_history(feature: str, mode: str, target: str, size: str, duration: str, metric: str, sha256: str) -> None:
    record = {
        "Waktu": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "Fitur": feature,
        "Mode": mode,
        "Objek": target,
        "Ukuran": size,
        "Durasi": duration,
        "Metrik": metric,
        "SHA-256": sha256,
    }
    st.session_state["history"].insert(0, record)
    if len(st.session_state["history"]) > 100:
        st.session_state["history"].pop()


def render_histogram_pair(hist_in: List[int], hist_out: List[int], is_alpha: bool, ent_in: float, ent_out: float) -> None:
    if is_alpha:
        labels = [chr(65 + i) for i in range(26)]
    else:
        labels = [f"{i * 8:03d}" for i in range(len(hist_in))]

    c1, c2 = st.columns(2)
    with c1:
        st.caption(f"Input (Sebelum) · Entropi: {ent_in} bit")
        st.bar_chart({"Frekuensi": dict(zip(labels, hist_in))}, height=180, use_container_width=True)
    with c2:
        st.caption(f"Output (Sesudah) · Entropi: {ent_out} bit")
        st.bar_chart({"Frekuensi": dict(zip(labels, hist_out))}, height=180, use_container_width=True)


# =========================================================
# CALLBACK TAB 1: TEKS (2-ARAH: PLAINTEXT <-> CIPHERTEXT)
# =========================================================
def cb_random_key() -> None:
    v = VARIANT_MAP[st.session_state["txt_variant"]]
    if v == "extended256":
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*"
        length = 14
    elif v == "playfair":
        alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
        length = 8
    else:
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        length = 8
    st.session_state["txt_key"] = "".join(secrets.choice(alphabet) for _ in range(length))


def cb_fill_sample() -> None:
    v = VARIANT_MAP[st.session_state["txt_variant"]]
    st.session_state["txt_error"] = ""
    st.session_state["txt_success"] = ""
    st.session_state["txt_cipher"] = ""
    if v == "standard":
        st.session_state["txt_key"] = "KUNCI"
        st.session_state["txt_plain"] = "KRIPTOGRAFI"
    elif v == "autokey":
        st.session_state["txt_key"] = "INDO"
        st.session_state["txt_plain"] = "NEGARAPENGHASILMINYAK"
    elif v == "beaufort":
        st.session_state["txt_key"] = "FULLMOON"
        st.session_state["txt_plain"] = "MEET ME AT MIDNIGHT"
    elif v == "playfair":
        st.session_state["txt_key"] = "JALAN NAKULA SEBELAS"
        st.session_state["txt_plain"] = "GOODBROOMSSWEEPCLEAN"
    elif v == "hill2x2":
        st.session_state["hill_k00"] = 2
        st.session_state["hill_k01"] = 1
        st.session_state["hill_k10"] = 1
        st.session_state["hill_k11"] = 5
        st.session_state["txt_plain"] = "SHOFIANURULHUSN"
    else:
        st.session_state["txt_key"] = "KRIPTO2026"
        st.session_state["txt_plain"] = (
            "Halo! Uji coba Extended Vigenere Cipher 256-Byte (angka 123 & simbol @#)."
        )


def cb_clear_text() -> None:
    st.session_state["txt_plain"] = ""
    st.session_state["txt_cipher"] = ""
    st.session_state["txt_result"] = None
    st.session_state["txt_error"] = ""
    st.session_state["txt_success"] = ""


def cb_run_text(mode: str) -> None:
    st.session_state["txt_error"] = ""
    st.session_state["txt_success"] = ""
    variant_label = st.session_state["txt_variant"]
    variant = VARIANT_MAP[variant_label]
    is_enc = mode == "encrypt"
    source_text = st.session_state["txt_plain"] if is_enc else st.session_state["txt_cipher"]
    key = st.session_state["txt_key"]
    fmt = st.session_state["txt_format"].lower()

    if not source_text:
        st.session_state["txt_error"] = (
            "Kotak Plaintext (kiri) masih kosong."
            if is_enc
            else "Kotak Ciphertext (kanan) masih kosong."
        )
        return
    if variant != "hill2x2" and not key:
        st.session_state["txt_error"] = "Kunci (key) tidak boleh kosong."
        return

    start = time.perf_counter()
    try:
        if variant == "hill2x2":
            mat = [
                [int(st.session_state["hill_k00"]), int(st.session_state["hill_k01"])],
                [int(st.session_state["hill_k10"]), int(st.session_state["hill_k11"])],
            ]
            data = process_hill2x2(source_text, mat, mode=mode, max_pairs=30)
        elif variant == "playfair":
            data = process_playfair(source_text, key, mode=mode, max_pairs=36)
        elif variant in ("standard", "autokey", "beaufort"):
            data = process_vigenere26(source_text, key, mode=mode, variant=variant, max_rows=26)
        else:
            if is_enc:
                out_str, raw_out = encrypt_text(source_text, key, output_format=fmt)
                raw_in = source_text.encode("utf-8")
            else:
                out_str, raw_out = decrypt_text(source_text, key, input_format=fmt)
                cleaned = "".join(source_text.split())
                raw_in = bytes.fromhex(cleaned) if fmt == "hex" else base64.b64decode(cleaned, validate=True)
            data = {
                "variant": "extended256",
                "modulus": 256,
                "output": out_str,
                "input_metrics": compute_metrics(raw_in),
                "output_metrics": compute_metrics(raw_out),
                "input_histogram": byte_histogram(raw_in, bins=32),
                "output_histogram": byte_histogram(raw_out, bins=32),
                "steps": trace_steps(raw_in, key, mode=mode, max_rows=24),
                "total_chars": len(raw_in),
            }
    except ValueError as err:
        st.session_state["txt_error"] = str(err)
        return

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    data["elapsed_ms"] = elapsed_ms
    data["mode"] = mode
    data["variant_label"] = variant_label

    if is_enc:
        st.session_state["txt_cipher"] = data["output"]
        st.session_state["txt_success"] = (
            "Enkripsi berhasil. Hasil tampil di kotak Ciphertext (kanan) — klik 'Proses Dekripsi' untuk menguji balik."
        )
    else:
        st.session_state["txt_plain"] = data["output"]
        st.session_state["txt_success"] = "Dekripsi berhasil. Plaintext asli tampil di kotak Plaintext (kiri)."

    st.session_state["txt_result"] = data

    is_alpha = data["modulus"] in (25, 26)
    preview = source_text if len(source_text) <= 26 else source_text[:26] + "..."
    add_history(
        feature="Teks",
        mode=f"{'Enkripsi' if is_enc else 'Dekripsi'} ({variant_label.split('(')[0].strip()})",
        target=preview,
        size=f"{data['total_chars']} {'huruf' if is_alpha else 'B'}",
        duration=f"{elapsed_ms} ms",
        metric=f"Entropi {data['input_metrics']['entropy']} -> {data['output_metrics']['entropy']}",
        sha256=str(data["output_metrics"]["sha256"]),
    )


def toggle_theme() -> None:
    st.session_state["theme_mode"] = "dark" if st.session_state["theme_mode"] == "light" else "light"


# =========================================================
# HEADER & TAB UTAMA
# =========================================================
apply_custom_css()

h_left, h_right = st.columns([5, 1.3], vertical_alignment="center")
with h_left:
    st.markdown("<h2 style='margin:0;padding:0'>VigCrypt 256</h2>", unsafe_allow_html=True)
    st.markdown(
        '<div class="vc-subtitle" style="margin-top:4px;margin-bottom:0">Vigenère (Mod 26 &amp; 256), Playfair 5×5, Hill Cipher 2×2 &amp; Steganografi LSB</div>',
        unsafe_allow_html=True,
    )
with h_right:
    btn_label = "Mode Terang" if st.session_state["theme_mode"] == "dark" else "Mode Gelap"
    st.button(btn_label, on_click=toggle_theme, use_container_width=True)

st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

tab_text, tab_file, tab_stego, tab_history, tab_guide = st.tabs(
    ["Teks", "File & Media", "Steganografi", f"Riwayat ({len(st.session_state['history'])})", "Cara Kerja"]
)

# =========================================================
# TAB 1: TEKS
# =========================================================
with tab_text:
    v_col, f_col = st.columns([3, 1.3])
    with v_col:
        st.selectbox("Varian Algoritma", list(VARIANT_MAP.keys()), key="txt_variant")
    current_variant = VARIANT_MAP[st.session_state["txt_variant"]]
    with f_col:
        if current_variant == "extended256":
            st.selectbox("Format Ciphertext", ["Base64", "Hex"], key="txt_format")
        else:
            st.caption("Arah Proses")
            st.markdown("`Kiri -> Kanan (Enkripsi)`")

    if current_variant == "hill2x2":
        st.markdown("**Matriks Kunci K (2×2)**")
        m_c1, m_c2, m_c3 = st.columns([1, 1, 3])
        with m_c1:
            st.number_input("Baris 1, Kolom 1 (a)", step=1, key="hill_k00")
            st.number_input("Baris 2, Kolom 1 (c)", step=1, key="hill_k10")
        with m_c2:
            st.number_input("Baris 1, Kolom 2 (b)", step=1, key="hill_k01")
            st.number_input("Baris 2, Kolom 2 (d)", step=1, key="hill_k11")
        with m_c3:
            st.info(
                "Syarat matriks valid: determinan det(K) = (a×d − b×c) harus relatif prima dengan 26 "
                "(contoh: [[2, 1], [1, 5]]). Jika jumlah huruf ganjil, otomatis ditambah padding X."
            )
    else:
        k_col, r_col = st.columns([5, 1])
        with k_col:
            st.text_input(
                "Kunci Rahasia (Key)",
                key="txt_key",
                placeholder="Masukkan kunci (misal: KUNCI / JALAN NAKULA SEBELAS / KRIPTO2026)",
            )
        with r_col:
            st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
            st.button("Kunci Acak", on_click=cb_random_key, use_container_width=True)

    col_plain, col_cipher = st.columns(2)
    with col_plain:
        st.text_area(
            f"Plaintext (Teks Asli) — {len(st.session_state['txt_plain'])} karakter",
            height=150,
            key="txt_plain",
            placeholder="Ketik plaintext di sini untuk dienkripsi...",
        )
    with col_cipher:
        cipher_label = (
            f"Ciphertext ({st.session_state['txt_format'].upper()})"
            if current_variant == "extended256"
            else "Ciphertext (Huruf A–Z)"
        )
        st.text_area(
            f"{cipher_label} — {len(st.session_state['txt_cipher'])} karakter",
            height=150,
            key="txt_cipher",
            placeholder="Ketik atau tempelkan ciphertext di sini untuk didekripsi...",
        )

    b1, b2, b3, b4 = st.columns([1.4, 1.4, 1.1, 1.1])
    with b1:
        st.button("Proses Enkripsi", type="primary", on_click=cb_run_text, args=("encrypt",), use_container_width=True)
    with b2:
        st.button("Proses Dekripsi", on_click=cb_run_text, args=("decrypt",), use_container_width=True)
    with b3:
        st.button("Isi Contoh", on_click=cb_fill_sample, use_container_width=True)
    with b4:
        st.button("Bersihkan", on_click=cb_clear_text, use_container_width=True)

    if st.session_state["txt_error"]:
        st.error(st.session_state["txt_error"])
    elif st.session_state["txt_success"]:
        st.success(st.session_state["txt_success"])

    res = st.session_state["txt_result"]
    if res is not None:
        is_alpha = res["modulus"] in (25, 26)
        st.markdown("---")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Ukuran Data", f"{res['total_chars']} {'huruf' if is_alpha else 'byte'}")
        m2.metric("Waktu Proses", f"{res['elapsed_ms']} ms")
        m3.metric("Entropi (In → Out)", f"{res['input_metrics']['entropy']} → {res['output_metrics']['entropy']} bit")
        m4.metric("SHA-256 Output", str(res["output_metrics"]["sha256"])[:14] + "...")

        # Kotak Penyelarasan / Tabel Playfair / Detail Matriks Hill
        v_code = res["variant"]
        if v_code == "playfair":
            st.markdown("#### Bujursangkar Kunci 5×5 & Pasangan Bigram (Playfair)")
            pf_c1, pf_c2 = st.columns([1.3, 2.7])
            with pf_c1:
                rows_html = []
                idx_cell = 0
                for row in res["matrix_5x5"]:
                    tds = []
                    for ch in row:
                        cls = ' class="key-cell"' if idx_cell < res["key_unique_len"] else ""
                        tds.append(f"<td{cls}>{ch}</td>")
                        idx_cell += 1
                    rows_html.append("<tr>" + "".join(tds) + "</tr>")
                st.markdown(f'<table class="pf-table">{"".join(rows_html)}</table>', unsafe_allow_html=True)
                st.caption(f"Sel biru = huruf unik kunci ({res['key_prefix']}), tanpa J.")
            with pf_c2:
                in_lbl = "Plainteks " if res["mode"] == "encrypt" else "Cipherteks"
                out_lbl = "Cipherteks" if res["mode"] == "encrypt" else "Plainteks "
                digram_str = (
                    f"{in_lbl} : {' '.join(res['digrams_in'])}\n"
                    f"{out_lbl} : {' '.join(res['digrams_out'])}"
                )
                st.markdown(f'<div class="vc-pre">{digram_str}</div>', unsafe_allow_html=True)
        elif v_code == "hill2x2":
            st.markdown("#### Detail Matriks Kunci & Invers (Hill Cipher 2×2)")
            km = res["matrix"]
            inv = res["inv_matrix"]
            pad_line = (
                f"\nPadding         : Panjang ganjil ({res['original_length']} huruf) -> ditambah 'X' menjadi {res['cleaned_input']}"
                if res["padded"]
                else ""
            )
            detail = (
                f"Matriks Kunci K : [[{km[0][0]}, {km[0][1]}], [{km[1][0]}, {km[1][1]}]]\n"
                f"Determinan      : det(K) = {res['det']} (mod 26 = {res['det_mod']}), invers mod 26 = {res['det_inv']}\n"
                f"Invers K^-1     : [[{inv[0][0]}, {inv[0][1]}], [{inv[1][0]}, {inv[1][1]}]]"
                + pad_line
            )
            st.markdown(f'<div class="vc-pre">{detail}</div>', unsafe_allow_html=True)
        elif is_alpha:
            st.markdown("#### Penyelarasan Huruf & Kunci (Mod 26)")
            in_lbl = "Plainteks " if res["mode"] == "encrypt" else "Cipherteks"
            out_lbl = "Cipherteks" if res["mode"] == "encrypt" else "Plainteks "
            align_str = (
                f"{in_lbl} : {' '.join(res['cleaned_input'][:40])}\n"
                f"Kunci      : {' '.join(res['effective_key'][:40])}\n"
                f"{out_lbl} : {' '.join(res['output'][:40])}"
            )
            st.markdown(f'<div class="vc-pre">{align_str}</div>', unsafe_allow_html=True)

        # Histogram
        st.markdown(
            "#### Histogram Distribusi Huruf (A–Z)" if is_alpha else "#### Histogram Distribusi Byte (0–255)"
        )
        render_histogram_pair(
            res["input_histogram"],
            res["output_histogram"],
            is_alpha=is_alpha,
            ent_in=res["input_metrics"]["entropy"],
            ent_out=res["output_metrics"]["entropy"],
        )

        # Tabel Langkah Perhitungan
        st.markdown("#### Visualisasi Langkah Perhitungan")
        if v_code == "playfair":
            rows = [
                {
                    "No": s["pair_no"],
                    "Bigram Input": s["pair_in"],
                    "Posisi (Baris, Kolom)": s["pos_in"],
                    "Aturan Playfair": s["rule"],
                    "Posisi Hasil": s["pos_out"],
                    "Bigram Hasil": s["pair_out"],
                }
                for s in res["steps"]
            ]
        elif v_code == "hill2x2":
            rows = [
                {
                    "No": s["pair_no"],
                    "Pasangan Input": s["pair_in"],
                    "Vektor Input": s["vec_in"],
                    "Perkalian Matriks (Mod 26)": s["formula"],
                    "Vektor Hasil": s["vec_out"],
                    "Pasangan Hasil": s["pair_out"],
                }
                for s in res["steps"]
            ]
        elif is_alpha:
            rows = [
                {
                    "i": s["index"],
                    "Huruf Input": s["input_char"],
                    "Nilai (0-25)": s["input_val"],
                    "Huruf Kunci": s["key_char"],
                    "Nilai Kunci": s["key_val"],
                    "Rumus Mod 26": s["formula"],
                    "Nilai Hasil": s["output_val"],
                    "Huruf Hasil": s["output_char"],
                }
                for s in res["steps"]
            ]
        else:
            rows = [
                {
                    "i": s["index"],
                    "Input": s["input_char"],
                    "Byte Input": s["input_byte"],
                    "Key": s["key_char"],
                    "Byte Key": s["key_byte"],
                    "Rumus Mod 256": s["formula"],
                    "Byte Hasil": s["output_byte"],
                    "Hex": f"0x{s['output_hex']}",
                }
                for s in res["steps"]
            ]
        st.dataframe(rows, use_container_width=True, hide_index=True)

# =========================================================
# TAB 2: FILE & MEDIA
# =========================================================
with tab_file:
    file_mode_label = st.radio(
        "Mode Pengolahan File",
        ["Enkripsi File", "Dekripsi File"],
        horizontal=True,
        key="file_mode_radio",
    )
    file_key = st.text_input(
        "Kunci Rahasia File (Key)",
        type="password",
        placeholder="Gunakan kunci yang sama persis saat enkripsi & dekripsi",
        key="file_key_input",
    )
    uploaded_file = st.file_uploader(
        "Pilih file apa saja (Gambar PNG/JPG, PDF, DOCX, TXT, Audio MP3, Video MP4, atau .enc)",
        key="file_uploader",
    )

    if uploaded_file is not None and is_image_name(uploaded_file.name):
        st.caption("Preview Gambar Input:")
        st.image(uploaded_file, width=280)

    if st.button("Proses File", type="primary", key="btn_run_file"):
        if uploaded_file is None:
            st.error("Silakan pilih file terlebih dahulu.")
        elif not file_key:
            st.error("Kunci (key) tidak boleh kosong.")
        else:
            raw_in = uploaded_file.getvalue()
            if not raw_in:
                st.error("File yang diunggah kosong (0 byte).")
            else:
                mode_f = "encrypt" if file_mode_label == "Enkripsi File" else "decrypt"
                start = time.perf_counter()
                raw_out = encrypt_bytes(raw_in, file_key) if mode_f == "encrypt" else decrypt_bytes(raw_in, file_key)
                elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

                fname = uploaded_file.name
                if mode_f == "encrypt":
                    out_name = f"{fname}.enc"
                elif fname.lower().endswith(".enc") and len(fname) > 4:
                    out_name = fname[:-4]
                else:
                    out_name = f"decrypted_{fname}"

                in_m = compute_metrics(raw_in)
                out_m = compute_metrics(raw_out)
                st.session_state["file_result"] = {
                    "mode": mode_f,
                    "in_name": fname,
                    "out_name": out_name,
                    "raw_out": raw_out,
                    "elapsed_ms": elapsed_ms,
                    "in_m": in_m,
                    "out_m": out_m,
                    "hist_in": byte_histogram(raw_in, bins=32),
                    "hist_out": byte_histogram(raw_out, bins=32),
                    "steps": trace_steps(raw_in, file_key, mode=mode_f, max_rows=16),
                }
                add_history(
                    feature="File",
                    mode="Enkripsi" if mode_f == "encrypt" else "Dekripsi",
                    target=out_name,
                    size=format_bytes(out_m["size_bytes"]),
                    duration=f"{elapsed_ms} ms",
                    metric=f"Entropi {in_m['entropy']} -> {out_m['entropy']}",
                    sha256=str(out_m["sha256"]),
                )

    fres = st.session_state["file_result"]
    if fres is not None:
        st.markdown("---")
        st.success(
            f"{'File berhasil dienkripsi' if fres['mode'] == 'encrypt' else 'File berhasil didekripsi'}: "
            f"{fres['in_name']} → {fres['out_name']}"
        )
        st.download_button(
            label=f"Unduh {fres['out_name']}",
            data=fres["raw_out"],
            file_name=fres["out_name"],
            mime="application/octet-stream",
            type="primary",
        )

        fm1, fm2, fm3, fm4 = st.columns(4)
        fm1.metric("Ukuran (In → Out)", f"{format_bytes(fres['in_m']['size_bytes'])} → {format_bytes(fres['out_m']['size_bytes'])}")
        fm2.metric("Waktu Proses", f"{fres['elapsed_ms']} ms")
        fm3.metric("Entropi (In → Out)", f"{fres['in_m']['entropy']} → {fres['out_m']['entropy']} bit")
        fm4.metric("Integritas", "Lossless (1:1 Byte)")

        hc1, hc2 = st.columns(2)
        with hc1:
            st.caption("SHA-256 File Input")
            st.code(str(fres["in_m"]["sha256"]), language=None)
        with hc2:
            st.caption("SHA-256 File Output")
            st.code(str(fres["out_m"]["sha256"]), language=None)

        if fres["mode"] == "decrypt" and is_image_name(fres["out_name"]):
            st.caption("Preview Gambar Hasil Dekripsi (Pulih Utuh):")
            st.image(fres["raw_out"], width=300)

        st.markdown("#### Histogram Distribusi Byte File (0–255)")
        render_histogram_pair(
            fres["hist_in"],
            fres["hist_out"],
            is_alpha=False,
            ent_in=fres["in_m"]["entropy"],
            ent_out=fres["out_m"]["entropy"],
        )

        st.markdown("#### Perubahan 16 Byte Pertama (Header File)")
        st.dataframe(
            [
                {
                    "i": s["index"],
                    "Byte Input": f"{s['input_byte']} (0x{s['input_byte']:02X})",
                    "Key": s["key_char"],
                    "Byte Key": s["key_byte"],
                    "Rumus Mod 256": s["formula"],
                    "Byte Hasil": s["output_byte"],
                    "Hex Hasil": f"0x{s['output_hex']}",
                }
                for s in fres["steps"]
            ],
            use_container_width=True,
            hide_index=True,
        )

# =========================================================
# TAB 3: STEGANOGRAFI LSB
# =========================================================
with tab_stego:
    stego_mode_label = st.radio(
        "Mode Steganografi (LSB RGB + Extended Vigenère)",
        ["Sisipkan Pesan ke Gambar", "Ekstrak Pesan dari Gambar"],
        horizontal=True,
        key="stego_mode_radio",
    )
    stego_key = st.text_input(
        "Kunci Rahasia Steganografi (Key)",
        type="password",
        placeholder="Pesan dienkripsi dulu dengan Extended Vigenère sebelum disisipkan",
        key="stego_key_input",
    )

    if stego_mode_label == "Sisipkan Pesan ke Gambar":
        cover_img = st.file_uploader(
            "Pilih gambar cover (PNG, JPG, BMP, WebP — hasil disimpan lossless PNG)",
            type=["png", "jpg", "jpeg", "bmp", "webp"],
            key="stego_cover_upload",
        )
        secret_msg = st.text_area(
            "Pesan Rahasia yang Akan Disisipkan",
            height=110,
            placeholder="Ketik pesan rahasia untuk disembunyikan di dalam gambar...",
            key="stego_msg_input",
        )

        if st.button("Sisipkan ke Gambar", type="primary", key="btn_stego_embed"):
            if cover_img is None:
                st.error("Silakan pilih gambar cover terlebih dahulu.")
            elif not stego_key:
                st.error("Kunci (key) tidak boleh kosong.")
            elif not secret_msg:
                st.error("Pesan rahasia tidak boleh kosong.")
            else:
                try:
                    raw_cover = cover_img.getvalue()
                    start = time.perf_counter()
                    png_bytes, meta = embed_message(raw_cover, secret_msg, stego_key)
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
                    stem = os.path.splitext(cover_img.name)[0] or "gambar"
                    out_name = f"stego_{stem}.png"
                    out_sha = str(compute_metrics(png_bytes)["sha256"])

                    st.session_state["stego_embed_res"] = {
                        "orig_bytes": raw_cover,
                        "stego_bytes": png_bytes,
                        "out_name": out_name,
                        "elapsed_ms": elapsed_ms,
                        "meta": meta,
                        "key_used": stego_key,
                    }
                    add_history(
                        feature="Steganografi",
                        mode="Sisipkan (LSB)",
                        target=out_name,
                        size=format_bytes(len(png_bytes)),
                        duration=f"{elapsed_ms} ms",
                        metric=f"PSNR {meta['psnr_db']} dB ({meta['message_bytes']} B pesan)",
                        sha256=out_sha,
                    )
                except ValueError as err:
                    st.error(str(err))

        sres = st.session_state["stego_embed_res"]
        if sres is not None:
            st.markdown("---")
            st.success(f"Pesan berhasil disisipkan ke {sres['out_name']}.")
            d_col, t_col = st.columns([1.4, 1.4])
            with d_col:
                st.download_button(
                    label=f"Unduh {sres['out_name']}",
                    data=sres["stego_bytes"],
                    file_name=sres["out_name"],
                    mime="image/png",
                    type="primary",
                    use_container_width=True,
                )
            with t_col:
                if st.button("Uji Ekstrak Langsung", use_container_width=True):
                    try:
                        extracted_msg, _em = extract_message(sres["stego_bytes"], sres["key_used"])
                        st.info(f"Hasil Uji Ekstrak (terverifikasi): {extracted_msg}")
                    except ValueError as err:
                        st.error(str(err))

            meta = sres["meta"]
            sm1, sm2, sm3, sm4 = st.columns(4)
            sm1.metric("Dimensi", f"{meta['width']} × {meta['height']} px")
            sm2.metric("Kapasitas Terpakai", f"{meta['message_bytes']} / {meta['capacity_bytes']} B")
            sm3.metric("Kualitas PSNR", f"{meta['psnr_db']} dB")
            sm4.metric("Waktu Proses", f"{sres['elapsed_ms']} ms")

            p1, p2 = st.columns(2)
            with p1:
                st.caption("Gambar Asli (Cover)")
                st.image(sres["orig_bytes"], use_container_width=True)
            with p2:
                st.caption("Gambar Stego (Berisi Pesan Terenkripsi)")
                st.image(sres["stego_bytes"], use_container_width=True)
    else:
        stego_img = st.file_uploader(
            "Pilih gambar PNG hasil steganografi",
            type=["png"],
            key="stego_extract_upload",
        )
        if st.button("Ekstrak Pesan", type="primary", key="btn_stego_extract"):
            if stego_img is None:
                st.error("Silakan pilih gambar PNG steganografi terlebih dahulu.")
            elif not stego_key:
                st.error("Kunci (key) tidak boleh kosong.")
            else:
                try:
                    raw_img = stego_img.getvalue()
                    start = time.perf_counter()
                    msg, meta = extract_message(raw_img, stego_key)
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
                    st.session_state["stego_extract_res"] = {
                        "filename": stego_img.name,
                        "message": msg,
                        "elapsed_ms": elapsed_ms,
                        "meta": meta,
                    }
                    add_history(
                        feature="Steganografi",
                        mode="Ekstrak (LSB)",
                        target=stego_img.name,
                        size=f"{meta['message_bytes']} B pesan",
                        duration=f"{elapsed_ms} ms",
                        metric=f"{meta['width']}x{meta['height']} px",
                        sha256=str(compute_metrics(raw_img)["sha256"]),
                    )
                except ValueError as err:
                    st.error(str(err))

        eres = st.session_state["stego_extract_res"]
        if eres is not None:
            st.markdown("---")
            st.success(f"Pesan rahasia berhasil diekstrak dari {eres['filename']}.")
            st.text_area("Isi Pesan Rahasia", value=eres["message"], height=120, disabled=True)
            em1, em2, em3 = st.columns(3)
            em1.metric("Ukuran Pesan", f"{eres['meta']['message_bytes']} byte")
            em2.metric("Dimensi Gambar", f"{eres['meta']['width']} × {eres['meta']['height']} px")
            em3.metric("Waktu Proses", f"{eres['elapsed_ms']} ms")

# =========================================================
# TAB 4: RIWAYAT & LAPORAN
# =========================================================
with tab_history:
    history_list: List[Dict[str, str]] = st.session_state["history"]
    st.markdown("### Riwayat Pengujian & Ekspor Laporan")
    st.caption("Mencatat otomatis seluruh uji coba selama sesi ini untuk dokumentasi Tugas Besar.")

    if not history_list:
        st.info("Belum ada riwayat pengujian. Lakukan enkripsi, dekripsi, atau steganografi untuk mulai mencatat.")
    else:
        # Siapkan file laporan .txt dan .csv
        txt_lines = [
            "================================================================",
            "LAPORAN HASIL PENGUJIAN APLIKASI KRIPTOGRAFI VIGCRYPT 256",
            "Algoritma : Vigenere (Mod 26 & 256), Playfair 5x5, Hill 2x2, Steganografi LSB",
            f"Tanggal   : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
            f"Total Uji : {len(history_list)} pengujian",
            "================================================================",
            "",
        ]
        for idx, h in enumerate(history_list, start=1):
            txt_lines.extend(
                [
                    f"[Uji #{idx}] {h['Waktu']}",
                    f"  Fitur   : {h['Fitur']} ({h['Mode']})",
                    f"  Objek   : {h['Objek']}",
                    f"  Ukuran  : {h['Ukuran']}",
                    f"  Durasi  : {h['Durasi']}",
                    f"  Metrik  : {h['Metrik']}",
                    f"  SHA-256 : {h['SHA-256']}",
                    "",
                ]
            )
        txt_report = "\n".join(txt_lines)

        csv_buf = io.StringIO()
        writer = csv.DictWriter(
            csv_buf,
            fieldnames=["Waktu", "Fitur", "Mode", "Objek", "Ukuran", "Durasi", "Metrik", "SHA-256"],
        )
        writer.writeheader()
        writer.writerows(history_list)
        csv_report = "\ufeff" + csv_buf.getvalue()

        e1, e2, e3 = st.columns([1.4, 1.2, 1])
        with e1:
            st.download_button(
                "Unduh Laporan (.txt)",
                data=txt_report.encode("utf-8"),
                file_name="laporan_pengujian_vigcrypt256.txt",
                mime="text/plain",
                type="primary",
                use_container_width=True,
            )
        with e2:
            st.download_button(
                "Unduh CSV (.csv)",
                data=csv_report.encode("utf-8"),
                file_name="laporan_pengujian_vigcrypt256.csv",
                mime="text/csv",
                use_container_width=True,
            )
        with e3:
            if st.button("Hapus Riwayat", use_container_width=True):
                st.session_state["history"] = []
                st.rerun()

        display_rows = [
            {**h, "SHA-256": h["SHA-256"][:14] + "..."} for h in history_list
        ]
        st.dataframe(display_rows, use_container_width=True, hide_index=True)

# =========================================================
# TAB 5: CARA KERJA
# =========================================================
with tab_guide:
    st.markdown("### Cara Kerja Algoritma & Panduan Presentasi")
    st.markdown(
        """
        **VigCrypt 256** mengimplementasikan algoritma kriptografi klasik dan pengembangannya secara **murni dari nol**
        di Python (mengacu pada *Rinaldi Munir, Kriptografi Edisi Kedua, 2019*):

        1. **Vigenère Cipher Standar (`Mod 26 · A–Z`)**
           - Enkripsi: `C[i] = (P[i] + K[i mod m]) mod 26` | Dekripsi: `P[i] = (C[i] - K[i mod m]) mod 26`
           - Contoh: `KRIPTOGRAFI` + kunci `KUNCI` → `ULVRBYAECNS`.
        2. **Auto-Key Vigenère & Beaufort Cipher (`Mod 26`)**
           - **Auto-Key** menyambung kunci awal dengan plainteks agar kunci tidak berulang secara periodik.
           - **Beaufort** memakai rumus `C[i] = (K[i] - P[i]) mod 26` yang bersifat *self-reciprocal* (rumus enkripsi dan dekripsi sama).
        3. **Playfair Cipher (`Bujursangkar 5×5`)**
           - Membentuk tabel 5×5 dari kata kunci (membuang `J` dan huruf duplikat), membagi teks menjadi pasangan huruf (bigram) dengan sisipan `Z` untuk huruf kembar/ganjil.
           - Aturan: satu baris geser kanan, satu kolom geser bawah, beda baris & kolom tukar kolom (persegi panjang).
           - Contoh: `GOODBROOMSSWEEPCLEAN` + kunci `JALAN NAKULA SEBELAS` → `FPTSCQTVTFDVEVDWGWEKSLUX`.
        4. **Hill Cipher (`Matriks 2×2 · Mod 26`)**
           - Enkripsi: `C = (K × P) mod 26` | Dekripsi: `P = (K⁻¹ × C) mod 26`.
           - Syarat matriks valid: `FPB(det(K) mod 26, 26) = 1`.
           - Contoh: `SHOFIANURULHUSN` + matriks `[[2, 1], [1, 5]]` → `RBHNQIUJCNDUGGXY`.
        5. **Extended Vigenère (`Mod 256 · Semua Karakter & File`)**
           - Bekerja pada level byte `0–255` (`C[i] = (P[i] + K[i mod m]) mod 256`), sehingga mendukung huruf besar/kecil, angka, simbol, dan seluruh file biner (gambar, PDF, audio, video) secara *lossless* (ukuran 1:1, dibuktikan dengan **SHA-256**).
        6. **Steganografi LSB + Extended Vigenère**
           - Pesan rahasia dienkripsi dulu dengan Extended Vigenère lalu bit-nya disisipkan ke bit paling belakang (*Least Significant Bit*) warna RGB pixel gambar.
           - Disimpan sebagai **PNG (lossless)** agar bit rahasia tidak rusak oleh kompresi, dengan kualitas kemiripan diukur memakai **PSNR (> 40 dB)**.
        """
    )

st.markdown("---")
st.caption("Tugas Besar Kriptografi · Vigenère, Playfair 5×5, Hill Cipher 2×2 & Steganografi LSB · Python & Streamlit")
