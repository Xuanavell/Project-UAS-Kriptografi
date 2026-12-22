"""
Aplikasi Web Kriptografi - Extended Vigenère Cipher (256-Byte)
Backend menggunakan Python Flask.
"""

from __future__ import annotations

import base64
import json
import os
import time
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.utils import secure_filename

from crypto.vigenere256 import (
    compute_metrics,
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
    trace_steps,
)

app = Flask(__name__)
# Batas ukuran upload file: 50 MB (cukup untuk dokumen, gambar, audio, maupun video pendek)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


def _build_output_filename(original_name: str, mode: str) -> str:
    """Menentukan nama file hasil enkripsi atau dekripsi."""
    safe_name = secure_filename(original_name) or "file"
    if mode == "encrypt":
        return f"{safe_name}.enc"
    if safe_name.lower().endswith(".enc") and len(safe_name) > 4:
        return safe_name[:-4]
    return f"decrypted_{safe_name}"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/text/process", methods=["POST"])
def api_text_process():
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode", "encrypt")).lower().strip()
    text = str(payload.get("text", ""))
    key = str(payload.get("key", ""))
    fmt = str(payload.get("format", "base64")).lower().strip()

    if not text:
        return jsonify({"error": "Teks input tidak boleh kosong."}), 400
    if not key:
        return jsonify({"error": "Kunci (key) tidak boleh kosong."}), 400
    if mode not in ("encrypt", "decrypt"):
        return jsonify({"error": "Mode harus 'encrypt' atau 'decrypt'."}), 400

    start = time.perf_counter()
    try:
        if mode == "encrypt":
            output_text, raw_output = encrypt_text(text, key, output_format=fmt)
            raw_input = text.encode("utf-8")
            alt_hex = raw_output.hex().upper()
            alt_b64 = base64.b64encode(raw_output).decode("ascii")
        else:
            output_text, raw_output = decrypt_text(text, key, input_format=fmt)
            cleaned = "".join(text.split())
            raw_input = (
                bytes.fromhex(cleaned)
                if fmt == "hex"
                else base64.b64decode(cleaned, validate=True)
            )
            alt_hex = raw_output.hex().upper()
            alt_b64 = base64.b64encode(raw_output).decode("ascii")
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

    return jsonify(
        {
            "mode": mode,
            "format": fmt,
            "output": output_text,
            "alt_hex": alt_hex[:512] + ("..." if len(alt_hex) > 512 else ""),
            "alt_base64": alt_b64[:512] + ("..." if len(alt_b64) > 512 else ""),
            "elapsed_ms": elapsed_ms,
            "input_metrics": compute_metrics(raw_input),
            "output_metrics": compute_metrics(raw_output),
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
        "steps": trace_steps(raw_input, key, mode=mode, max_rows=16),
    }
    meta_b64 = base64.b64encode(json.dumps(meta).encode("utf-8")).decode("ascii")

    response = Response(raw_output, mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = f'attachment; filename="{output_filename}"'
    response.headers["X-Crypto-Meta"] = meta_b64
    return response


@app.errorhandler(413)
def handle_file_too_large(_err):
    return jsonify({"error": "Ukuran file melebihi batas maksimal 50 MB."}), 413


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    print(f"Server VigCrypt 256 berjalan di http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
