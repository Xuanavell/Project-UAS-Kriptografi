"""
Aplikasi Web Kriptografi - Extended Vigenère Cipher (256-Byte) & Steganografi LSB
Backend menggunakan Python Flask.
"""

from __future__ import annotations

import base64
import json
import os
import time
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.utils import secure_filename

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

app = Flask(__name__)
# Batas ukuran upload file: 50 MB
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024
# Nonaktifkan cache browser agar perubahan HTML/CSS/JS langsung terlihat saat refresh
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
app.config["TEMPLATES_AUTO_RELOAD"] = True


@app.after_request
def _disable_cache(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


def _build_output_filename(original_name: str, mode: str) -> str:
    """Menentukan nama file hasil enkripsi atau dekripsi."""
    safe_name = secure_filename(original_name) or "file"
    if mode == "encrypt":
        return f"{safe_name}.enc"
    if safe_name.lower().endswith(".enc") and len(safe_name) > 4:
        return safe_name[:-4]
    return f"decrypted_{safe_name}"


def _build_stego_filename(original_name: str) -> str:
    """Menentukan nama file PNG hasil penyisipan steganografi."""
    safe_name = secure_filename(original_name) or "gambar"
    stem, _ext = os.path.splitext(safe_name)
    return f"stego_{stem or 'gambar'}.png"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/text/process", methods=["POST"])
def api_text_process():
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode", "encrypt")).lower().strip()
    variant = str(payload.get("variant", "extended256")).lower().strip()
    text = str(payload.get("text", ""))
    key = str(payload.get("key", ""))
    fmt = str(payload.get("format", "base64")).lower().strip()

    if not text:
        return jsonify({"error": "Teks input tidak boleh kosong."}), 400
    if mode not in ("encrypt", "decrypt"):
        return jsonify({"error": "Mode harus 'encrypt' atau 'decrypt'."}), 400

    start = time.perf_counter()

    # Varian Hill Cipher Matriks 2x2 (Modulo 26)
    if variant == "hill2x2":
        matrix = payload.get("matrix")
        if matrix is None:
            return jsonify({"error": "Matriks kunci 2x2 tidak boleh kosong."}), 400
        try:
            res_hill = process_hill2x2(text, matrix, mode=mode, max_pairs=30)
        except ValueError as err:
            return jsonify({"error": str(err)}), 400

        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return jsonify(
            {
                "mode": mode,
                "variant": "hill2x2",
                "modulus": 26,
                "format": "alpha",
                "output": res_hill["output"],
                "cleaned_input": res_hill["cleaned_input"],
                "original_length": res_hill["original_length"],
                "padded": res_hill["padded"],
                "matrix": res_hill["matrix"],
                "det": res_hill["det"],
                "det_mod": res_hill["det_mod"],
                "det_inv": res_hill["det_inv"],
                "inv_matrix": res_hill["inv_matrix"],
                "elapsed_ms": elapsed_ms,
                "input_metrics": res_hill["input_metrics"],
                "output_metrics": res_hill["output_metrics"],
                "input_histogram": res_hill["input_histogram"],
                "output_histogram": res_hill["output_histogram"],
                "steps": res_hill["steps"],
                "total_bytes": res_hill["total_chars"],
            }
        )

    if not key:
        return jsonify({"error": "Kunci (key) tidak boleh kosong."}), 400

    # Varian Playfair Cipher (Bujursangkar 5x5, sesuai PPT Pertemuan 2)
    if variant == "playfair":
        try:
            res_pf = process_playfair(text, key, mode=mode, max_pairs=36)
        except ValueError as err:
            return jsonify({"error": str(err)}), 400

        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return jsonify(
            {
                "mode": mode,
                "variant": "playfair",
                "modulus": 25,
                "format": "alpha",
                "output": res_pf["output"],
                "cleaned_input": res_pf["cleaned_input"],
                "matrix_5x5": res_pf["matrix_5x5"],
                "key_unique_len": res_pf["key_unique_len"],
                "key_prefix": res_pf["key_prefix"],
                "digrams_in": res_pf["digrams_in"],
                "digrams_out": res_pf["digrams_out"],
                "padded": res_pf["padded"],
                "elapsed_ms": elapsed_ms,
                "input_metrics": res_pf["input_metrics"],
                "output_metrics": res_pf["output_metrics"],
                "input_histogram": res_pf["input_histogram"],
                "output_histogram": res_pf["output_histogram"],
                "steps": res_pf["steps"],
                "total_bytes": res_pf["total_chars"],
            }
        )

    # Varian Klasik Modulo 26 (sesuai PPT Pertemuan 2: Standar, Auto-Key, Beaufort)
    if variant in ("standard", "autokey", "beaufort"):
        try:
            res26 = process_vigenere26(text, key, mode=mode, variant=variant, max_rows=26)
        except ValueError as err:
            return jsonify({"error": str(err)}), 400

        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return jsonify(
            {
                "mode": mode,
                "variant": variant,
                "modulus": 26,
                "format": "alpha",
                "output": res26["output"],
                "cleaned_input": res26["cleaned_input"],
                "effective_key": res26["effective_key"],
                "elapsed_ms": elapsed_ms,
                "input_metrics": res26["input_metrics"],
                "output_metrics": res26["output_metrics"],
                "input_histogram": res26["input_histogram"],
                "output_histogram": res26["output_histogram"],
                "steps": res26["steps"],
                "total_bytes": res26["total_chars"],
            }
        )

    if variant != "extended256":
        return jsonify({"error": "Varian algoritma tidak dikenal."}), 400

    # Varian Extended Vigenère Modulo 256 (semua karakter UTF-8)
    try:
        if mode == "encrypt":
            output_text, raw_output = encrypt_text(text, key, output_format=fmt)
            raw_input = text.encode("utf-8")
        else:
            output_text, raw_output = decrypt_text(text, key, input_format=fmt)
            cleaned = "".join(text.split())
            raw_input = (
                bytes.fromhex(cleaned)
                if fmt == "hex"
                else base64.b64decode(cleaned, validate=True)
            )
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

    return jsonify(
        {
            "mode": mode,
            "variant": "extended256",
            "modulus": 256,
            "format": fmt,
            "output": output_text,
            "elapsed_ms": elapsed_ms,
            "input_metrics": compute_metrics(raw_input),
            "output_metrics": compute_metrics(raw_output),
            "input_histogram": byte_histogram(raw_input, bins=32),
            "output_histogram": byte_histogram(raw_output, bins=32),
            "steps": trace_steps(raw_input, key, mode=mode, max_rows=24),
            "total_bytes": len(raw_input),
        }
    )


@app.route("/api/file/process", methods=["POST"])
def api_file_process():
    mode = str(request.form.get("mode", "encrypt")).lower().strip()
    key = str(request.form.get("key", ""))
    uploaded = request.files.get("file")

    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Silakan pilih file terlebih dahulu."}), 400
    if not key:
        return jsonify({"error": "Kunci (key) tidak boleh kosong."}), 400
    if mode not in ("encrypt", "decrypt"):
        return jsonify({"error": "Mode harus 'encrypt' atau 'decrypt'."}), 400

    raw_input = uploaded.read()
    if not raw_input:
        return jsonify({"error": "File yang diunggah kosong (0 byte)."}), 400

    start = time.perf_counter()
    try:
        if mode == "encrypt":
            raw_output = encrypt_bytes(raw_input, key)
        else:
            raw_output = decrypt_bytes(raw_input, key)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    output_filename = _build_output_filename(uploaded.filename, mode)

    meta = {
        "mode": mode,
        "input_filename": uploaded.filename,
        "output_filename": output_filename,
        "elapsed_ms": elapsed_ms,
        "input_metrics": compute_metrics(raw_input),
        "output_metrics": compute_metrics(raw_output),
        "input_histogram": byte_histogram(raw_input, bins=32),
        "output_histogram": byte_histogram(raw_output, bins=32),
        "steps": trace_steps(raw_input, key, mode=mode, max_rows=16),
    }
    meta_b64 = base64.b64encode(json.dumps(meta).encode("utf-8")).decode("ascii")

    response = Response(raw_output, mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = f'attachment; filename="{output_filename}"'
    response.headers["X-Crypto-Meta"] = meta_b64
    return response


@app.route("/api/stego/embed", methods=["POST"])
def api_stego_embed():
    uploaded = request.files.get("image")
    message = str(request.form.get("message", ""))
    key = str(request.form.get("key", ""))

    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Silakan pilih gambar cover terlebih dahulu."}), 400
    if not message:
        return jsonify({"error": "Pesan rahasia tidak boleh kosong."}), 400
    if not key:
        return jsonify({"error": "Kunci (key) tidak boleh kosong."}), 400

    raw_image = uploaded.read()
    if not raw_image:
        return jsonify({"error": "File gambar kosong."}), 400

    start = time.perf_counter()
    try:
        png_bytes, stego_meta = embed_message(raw_image, message, key)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    output_filename = _build_stego_filename(uploaded.filename)

    meta = {
        "input_filename": uploaded.filename,
        "output_filename": output_filename,
        "elapsed_ms": elapsed_ms,
        "input_size": len(raw_image),
        "output_size": len(png_bytes),
        "output_sha256": compute_metrics(png_bytes)["sha256"],
        **stego_meta,
    }
    meta_b64 = base64.b64encode(json.dumps(meta).encode("utf-8")).decode("ascii")

    response = Response(png_bytes, mimetype="image/png")
    response.headers["Content-Disposition"] = f'attachment; filename="{output_filename}"'
    response.headers["X-Stego-Meta"] = meta_b64
    return response


@app.route("/api/stego/extract", methods=["POST"])
def api_stego_extract():
    uploaded = request.files.get("image")
    key = str(request.form.get("key", ""))

    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Silakan pilih gambar PNG steganografi terlebih dahulu."}), 400
    if not key:
        return jsonify({"error": "Kunci (key) tidak boleh kosong."}), 400

    raw_image = uploaded.read()
    if not raw_image:
        return jsonify({"error": "File gambar kosong."}), 400

    start = time.perf_counter()
    try:
        message, stego_meta = extract_message(raw_image, key)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    return jsonify(
        {
            "filename": uploaded.filename,
            "message": message,
            "elapsed_ms": elapsed_ms,
            "image_sha256": compute_metrics(raw_image)["sha256"],
            **stego_meta,
        }
    )


@app.errorhandler(413)
def handle_file_too_large(_err):
    return jsonify({"error": "Ukuran file melebihi batas maksimal 50 MB."}), 413


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    print(f"Server VigCrypt 256 berjalan di http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
