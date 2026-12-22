"""
Modul Algoritma Vigenère Cipher Klasik & Variasinya (Modulo 26, A-Z)
Sesuai materi Pertemuan 2 (Rinaldi Munir, Kriptografi Edisi Kedua, 2019):
1. Vigenère Standar : C[i] = (P[i] + K[i mod m]) mod 26 | P[i] = (C[i] - K[i mod m]) mod 26
2. Auto-Key Vigenère: Kunci awal disambung dengan huruf plainteks hingga sepanjang pesan
3. Beaufort Cipher  : C[i] = (K[i mod m] - P[i]) mod 26 (self-reciprocal untuk dekripsi)
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .vigenere256 import compute_metrics


def _clean_alpha(text: str, label: str) -> str:
    """Menghapus spasi/baris baru, mengubah ke huruf kapital, dan memvalidasi A-Z."""
    cleaned = re.sub(r"\s+", "", text).upper()
    if not cleaned:
        raise ValueError(f"{label} tidak boleh kosong.")
    if any(ch < "A" or ch > "Z" for ch in cleaned):
        raise ValueError(
            f"{label} pada mode Mod 26 hanya boleh berisi huruf A–Z (spasi diabaikan). "
            "Untuk angka, tanda baca, atau simbol, gunakan varian Extended Vigenère (Mod 256)."
        )
    return cleaned


def alpha_histogram(text: str) -> List[int]:
    """Menghitung frekuensi 26 huruf A-Z (indeks 0..25) untuk visualisasi histogram."""
    counts = [0] * 26
    for ch in text:
        if "A" <= ch <= "Z":
            counts[ord(ch) - 65] += 1
    return counts


def process_vigenere26(
    text: str,
    key: str,
    mode: str = "encrypt",
    variant: str = "standard",
    max_rows: int = 26,
) -> Dict[str, object]:
    """
    Memproses enkripsi/dekripsi teks huruf A-Z untuk varian:
    - 'standard' : Vigenère Cipher Standar (mod 26)
    - 'autokey'  : Auto-Key Vigenère Cipher (mod 26)
    - 'beaufort' : Beaufort Cipher (mod 26, self-reciprocal)
    """
    clean_text = _clean_alpha(text, "Teks input")
    clean_key = _clean_alpha(key, "Kunci (key)")
    mode = mode.lower().strip()
    variant = variant.lower().strip()

    if mode not in ("encrypt", "decrypt"):
        raise ValueError("Mode harus 'encrypt' atau 'decrypt'.")
    if variant not in ("standard", "autokey", "beaufort"):
        raise ValueError("Varian Mod 26 tidak dikenal.")

    is_encrypt = mode == "encrypt"
    key_len = len(clean_key)

    result_chars: List[str] = []
    used_key_chars: List[str] = []
    steps: List[Dict[str, object]] = []

    # Untuk Auto-Key, deretan kunci berkembang memakai huruf plainteks
    autokey_stream: List[str] = list(clean_key)

    for i, ch in enumerate(clean_text):
        in_val = ord(ch) - 65

        if variant == "autokey":
            k_ch = autokey_stream[i]
        else:
            k_ch = clean_key[i % key_len]

        k_val = ord(k_ch) - 65
        used_key_chars.append(k_ch)

        if variant == "beaufort":
            out_val = (k_val - in_val) % 26
            formula = f"({k_val} - {in_val}) mod 26 = {out_val}"
        elif is_encrypt:
            out_val = (in_val + k_val) % 26
            formula = f"({in_val} + {k_val}) mod 26 = {out_val}"
        else:
            out_val = (in_val - k_val) % 26
            formula = f"({in_val} - {k_val}) mod 26 = {out_val}"

        out_ch = chr(out_val + 65)
        result_chars.append(out_ch)

        if variant == "autokey":
            # Kunci lanjutan selalu menggunakan huruf plainteks
            autokey_stream.append(ch if is_encrypt else out_ch)

        if i < max_rows:
            steps.append(
                {
                    "index": i,
                    "input_char": ch,
                    "input_val": in_val,
                    "key_char": k_ch,
                    "key_val": k_val,
                    "formula": formula,
                    "output_val": out_val,
                    "output_char": out_ch,
                }
            )

    output_text = "".join(result_chars)
    effective_key = "".join(used_key_chars)

    raw_in = clean_text.encode("ascii")
    raw_out = output_text.encode("ascii")

    return {
        "variant": variant,
        "modulus": 26,
        "cleaned_input": clean_text,
        "effective_key": effective_key,
        "output": output_text,
        "input_metrics": compute_metrics(raw_in),
        "output_metrics": compute_metrics(raw_out),
        "input_histogram": alpha_histogram(clean_text),
        "output_histogram": alpha_histogram(output_text),
        "steps": steps,
        "total_chars": len(clean_text),
    }
