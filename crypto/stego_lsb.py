"""
Modul Steganografi Gambar LSB (Least Significant Bit) + Extended Vigenère 256-Byte.

Alur Penyisipan (Embed):
1. Pesan teks UTF-8 dienkripsi menggunakan Extended Vigenère Cipher (mod 256).
2. Dibungkus dengan header 8 byte: Magic 'VIG1' (4 byte) + panjang ciphertext (4 byte big-endian).
3. Setiap bit (0 atau 1) disisipkan ke bit paling akhir (LSB) dari kanal warna R, G, B gambar.
4. Gambar hasil disimpan dalam format PNG (lossless) agar bit rahasia tidak rusak oleh kompresi.

Alur Ekstraksi (Extract):
1. Membaca LSB dari kanal R, G, B gambar PNG.
2. Memeriksa header 'VIG1' dan mengambil panjang payload.
3. Mengambil ciphertext lalu mendekripsinya kembali dengan Extended Vigenère 256-Byte.
"""

from __future__ import annotations

import io
import math
import struct
from typing import Dict, Tuple

from PIL import Image

from .vigenere256 import decrypt_bytes, encrypt_bytes

MAGIC_HEADER = b"VIG1"
HEADER_SIZE = 8  # 4 byte magic + 4 byte panjang ciphertext


def _bytes_to_bits(payload: bytes) -> list[int]:
    bits: list[int] = []
    for byte_val in payload:
        for shift in range(7, -1, -1):
            bits.append((byte_val >> shift) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray(len(bits) // 8)
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        out[i // 8] = val
    return bytes(out)


def embed_message(image_bytes: bytes, message: str, key: str) -> Tuple[bytes, Dict[str, object]]:
    """
    Mengenkripsi `message` dengan Extended Vigenère 256-Byte lalu menyisipkannya
    ke dalam LSB pixel gambar. Mengembalikan (png_bytes, metadata).
    """
    if not message:
        raise ValueError("Pesan rahasia tidak boleh kosong.")
    if not key:
        raise ValueError("Kunci (key) tidak boleh kosong.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as opened:
            img = opened.convert("RGB")
    except Exception as exc:
        raise ValueError("File yang diunggah bukan gambar yang valid.") from exc

    width, height = img.size
    total_channels = width * height * 3
    max_message_bytes = (total_channels // 8) - HEADER_SIZE

    plain_bytes = message.encode("utf-8")
    cipher_bytes = encrypt_bytes(plain_bytes, key)

    if len(cipher_bytes) > max_message_bytes:
        raise ValueError(
            f"Pesan terlalu panjang untuk gambar ini. Maksimal {max_message_bytes} byte, "
            f"sedangkan pesan berukuran {len(cipher_bytes)} byte."
        )

    payload = MAGIC_HEADER + struct.pack(">I", len(cipher_bytes)) + cipher_bytes
    bits = _bytes_to_bits(payload)

    orig_rgb = img.tobytes()
    stego_rgb = bytearray(orig_rgb)

    changed_channels = 0
    for i, bit in enumerate(bits):
        old_val = stego_rgb[i]
        new_val = (old_val & 0xFE) | bit
        if new_val != old_val:
            changed_channels += 1
        stego_rgb[i] = new_val

    stego_img = Image.frombytes("RGB", (width, height), bytes(stego_rgb))
    out_buf = io.BytesIO()
    stego_img.save(out_buf, format="PNG")
    png_bytes = out_buf.getvalue()

    # Hitung MSE dan PSNR (setiap kanal yang berubah hanya bergeser tepat ±1, jadi (diff^2) == 1)
    mse = changed_channels / total_channels if total_channels > 0 else 0.0
    psnr = 99.99 if mse == 0 else round(10 * math.log10((255.0 ** 2) / mse), 2)

    meta: Dict[str, object] = {
        "width": width,
        "height": height,
        "capacity_bytes": max_message_bytes,
        "message_bytes": len(cipher_bytes),
        "used_bits": len(bits),
        "total_bits": total_channels,
        "usage_percent": round((len(bits) / total_channels) * 100, 4) if total_channels else 0.0,
        "changed_channels": changed_channels,
        "mse": round(mse, 6),
        "psnr_db": psnr,
    }
    return png_bytes, meta


def extract_message(image_bytes: bytes, key: str) -> Tuple[str, Dict[str, object]]:
    """
    Mengekstrak pesan terenkripsi dari LSB gambar PNG dan mendekripsinya
    dengan Extended Vigenère 256-Byte.
    """
    if not key:
        raise ValueError("Kunci (key) tidak boleh kosong.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as opened:
            img = opened.convert("RGB")
    except Exception as exc:
        raise ValueError("File yang diunggah bukan gambar yang valid.") from exc

    width, height = img.size
    rgb_bytes = img.tobytes()
    total_channels = len(rgb_bytes)

    if total_channels < HEADER_SIZE * 8:
        raise ValueError("Resolusi gambar terlalu kecil untuk menyimpan data steganografi.")

    header_bits = [rgb_bytes[i] & 1 for i in range(HEADER_SIZE * 8)]
    header_bytes = _bits_to_bytes(header_bits)

    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError(
            "Tidak ditemukan pesan tersembunyi VigCrypt pada gambar ini. "
            "Pastikan gambar adalah file PNG hasil penyisipan yang belum dikompres ulang."
        )

    (cipher_len,) = struct.unpack(">I", header_bytes[4:8])
    needed_bits = (HEADER_SIZE + cipher_len) * 8

    if cipher_len == 0 or needed_bits > total_channels:
        raise ValueError("Header steganografi rusak atau tidak valid.")

    cipher_bits = [rgb_bytes[i] & 1 for i in range(HEADER_SIZE * 8, needed_bits)]
    cipher_bytes = _bits_to_bytes(cipher_bits)
    plain_bytes = decrypt_bytes(cipher_bytes, key)

    try:
        message = plain_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "Pesan tersembunyi ditemukan, tetapi gagal didekripsi menjadi teks yang valid. "
            "Kemungkinan kunci (key) salah."
        ) from exc

    meta: Dict[str, object] = {
        "width": width,
        "height": height,
        "message_bytes": len(plain_bytes),
        "cipher_hex_preview": cipher_bytes[:32].hex().upper(),
    }
    return message, meta
