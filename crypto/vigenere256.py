"""
Modul Algoritma Extended Vigenère Cipher (256-Byte / Modulo 256)
Diimplementasikan murni dari nol menggunakan Python tanpa library kriptografi eksternal.

Rumus Dasar:
- Enkripsi : C[i] = (P[i] + K[i mod m]) mod 256
- Dekripsi : P[i] = (C[i] - K[i mod m]) mod 256

Keterangan:
- P[i] : byte plaintext ke-i (nilai 0 sampai 255)
- K[j] : byte kunci ke-j (nilai 0 sampai 255)
- m    : panjang kunci dalam byte
- C[i] : byte ciphertext ke-i (nilai 0 sampai 255)
"""

from __future__ import annotations

import base64
import hashlib
import math
from collections import Counter
from typing import Dict, List, Tuple


def _prepare_key(key: str) -> bytes:
    """Mengubah kunci string menjadi deretan byte UTF-8 dan memvalidasinya."""
    if not key:
        raise ValueError("Kunci (key) tidak boleh kosong.")
    return key.encode("utf-8")


def encrypt_bytes(data: bytes, key: str) -> bytes:
    """
    Mengenkripsi data byte apa saja (teks, gambar, PDF, audio, video, dll.)
    menggunakan Extended Vigenère Cipher (modulo 256).
    """
    key_bytes = _prepare_key(key)
    key_len = len(key_bytes)

    result = bytearray(len(data))
    for i, byte_val in enumerate(data):
        k = key_bytes[i % key_len]
        result[i] = (byte_val + k) % 256

    return bytes(result)


def decrypt_bytes(data: bytes, key: str) -> bytes:
    """
    Mendekripsi data byte hasil Extended Vigenère Cipher (modulo 256)
    kembali ke bentuk aslinya.
    """
    key_bytes = _prepare_key(key)
    key_len = len(key_bytes)

    result = bytearray(len(data))
    for i, byte_val in enumerate(data):
        k = key_bytes[i % key_len]
        result[i] = (byte_val - k) % 256

    return bytes(result)


def encrypt_text(plaintext: str, key: str, output_format: str = "base64") -> Tuple[str, bytes]:
    """
    Mengenkripsi teks UTF-8 dan mengembalikan ciphertext dalam format
    Base64 atau Hexadecimal agar aman ditampilkan dan disalin.
    """
    raw_plain = plaintext.encode("utf-8")
    raw_cipher = encrypt_bytes(raw_plain, key)

    fmt = output_format.lower().strip()
    if fmt == "hex":
        encoded = raw_cipher.hex().upper()
    elif fmt == "base64":
        encoded = base64.b64encode(raw_cipher).decode("ascii")
    else:
        raise ValueError("Format output tidak valid. Gunakan 'base64' atau 'hex'.")

    return encoded, raw_cipher


def decrypt_text(ciphertext: str, key: str, input_format: str = "base64") -> Tuple[str, bytes]:
    """
    Mendekripsi teks ciphertext (format Base64 atau Hexadecimal)
    kembali menjadi teks UTF-8.
    """
    cleaned = "".join(ciphertext.split())
    fmt = input_format.lower().strip()

    try:
        if fmt == "hex":
            raw_cipher = bytes.fromhex(cleaned)
        elif fmt == "base64":
            raw_cipher = base64.b64decode(cleaned, validate=True)
        else:
            raise ValueError("Format input tidak valid. Gunakan 'base64' atau 'hex'.")
    except Exception as exc:
        raise ValueError(
            f"Format ciphertext {fmt.upper()} tidak valid. Pastikan input tidak terpotong atau salah format."
        ) from exc

    raw_plain = decrypt_bytes(raw_cipher, key)

    try:
        plaintext = raw_plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "Hasil dekripsi bukan teks UTF-8 yang valid. Kemungkinan kunci (key) salah atau format ciphertext berbeda."
        ) from exc

    return plaintext, raw_plain


def _byte_label(b: int) -> str:
    """Mengembalikan representasi karakter yang mudah dibaca untuk 1 byte."""
    if 32 <= b <= 126:
        return chr(b)
    return f"0x{b:02X}"


def trace_steps(
    data: bytes,
    key: str,
    mode: str = "encrypt",
    max_rows: int = 24,
) -> List[Dict[str, object]]:
    """
    Menghasilkan tabel rincian langkah perhitungan per-byte (hingga max_rows byte pertama)
    untuk keperluan visualisasi edukatif dan presentasi.
    """
    key_bytes = _prepare_key(key)
    key_len = len(key_bytes)
    is_encrypt = mode.lower() == "encrypt"

    steps: List[Dict[str, object]] = []
    limit = min(len(data), max_rows)

    for i in range(limit):
        src_val = data[i]
        k_idx = i % key_len
        k_val = key_bytes[k_idx]

        if is_encrypt:
            out_val = (src_val + k_val) % 256
            formula = f"({src_val} + {k_val}) mod 256 = {out_val}"
        else:
            out_val = (src_val - k_val) % 256
            formula = f"({src_val} - {k_val}) mod 256 = {out_val}"

        steps.append(
            {
                "index": i,
                "input_char": _byte_label(src_val),
                "input_byte": src_val,
                "key_index": k_idx,
                "key_char": _byte_label(k_val),
                "key_byte": k_val,
                "formula": formula,
                "output_byte": out_val,
                "output_hex": f"{out_val:02X}",
                "output_char": _byte_label(out_val),
            }
        )

    return steps


def shannon_entropy(data: bytes) -> float:
    """Menghitung entropi Shannon (0.0 - 8.0 bit/byte) untuk melihat tingkat keacakan data."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_metrics(data: bytes) -> Dict[str, object]:
    """Menghitung metrik ringkas (ukuran, SHA-256, dan entropi) untuk verifikasi integritas."""
    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": shannon_entropy(data),
    }


def byte_histogram(data: bytes, bins: int = 32) -> List[int]:
    """
    Menghitung distribusi frekuensi byte (0..255) yang dikelompokkan ke dalam `bins` batang
    (default 32 bin, masing-masing mewakili 8 nilai byte) untuk visualisasi histogram.
    """
    if bins <= 0 or 256 % bins != 0:
        raise ValueError("Jumlah bin harus pembagi dari 256 (misal 16, 32, 64, atau 256).")

    bin_width = 256 // bins
    hist = [0] * bins
    for b in data:
        hist[b // bin_width] += 1
    return hist

