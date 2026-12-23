"""
Modul Algoritma Playfair Cipher (Bujursangkar 5x5)
Diimplementasikan murni dari nol sesuai materi Pertemuan 2 (Rinaldi Munir, 2019):

Aturan Pembentukan Tabel Kunci 5x5:
1. Ambil kalimat/kata kunci (hanya huruf A-Z, spasi diabaikan).
2. Buang huruf 'J' dan huruf yang berulang (duplikasi).
3. Tambahkan sisa huruf alfabet A-Z (kecuali 'J') hingga 25 huruf, susun ke matriks 5x5.

Aturan Persiapan Pesan (Enkripsi):
1. Ganti setiap huruf 'J' pada pesan dengan 'I'.
2. Susun ke pasangan huruf (bigram); jika dua huruf dalam pasangan sama, sisipkan 'Z' di tengah
   (khusus pasangan 'ZZ' disisipkan 'X').
3. Jika jumlah huruf ganjil, tambahkan 'Z' di akhir.

Aturan Enkripsi / Dekripsi (arah = +1 enkripsi, -1 dekripsi):
- Satu baris  : geser kolom (c + arah) mod 5
- Satu kolom  : geser baris (r + arah) mod 5
- Beda baris & kolom: tukar kolom (bentuk persegi panjang)
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .vigenere26 import _clean_alpha, alpha_histogram
from .vigenere256 import compute_metrics

ALPHABET_25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # Tanpa 'J'


def build_playfair_square(key: str) -> Tuple[List[List[str]], str, int]:
    """
    Membentuk matriks kunci Playfair 5x5 dari frasa kunci.
    Mengembalikan (matrix_5x5, flat_25_chars, unique_key_len).
    """
    clean_key = _clean_alpha(key, "Kunci (key)")

    seen: List[str] = []
    for ch in clean_key:
        if ch == "J":
            # Sesuai Slide 12: huruf J dibuang saat membentuk tabel kunci
            continue
        if ch not in seen:
            seen.append(ch)

    if not seen:
        raise ValueError("Kunci Playfair harus memiliki minimal 1 huruf selain J.")

    unique_key_len = len(seen)
    for ch in ALPHABET_25:
        if ch not in seen:
            seen.append(ch)

    flat = "".join(seen)
    matrix = [list(flat[r * 5 : (r + 1) * 5]) for r in range(5)]
    return matrix, flat, unique_key_len


def prepare_playfair_digrams(text: str, mode: str) -> Tuple[List[str], bool]:
    """
    Menyiapkan daftar pasangan huruf (bigram) untuk Playfair Cipher.
    - Enkripsi: J -> I, sisipkan Z bila pasangan sama, tambah Z jika ganjil.
    - Dekripsi: J -> I, panjang harus genap.
    """
    clean = _clean_alpha(text, "Teks input").replace("J", "I")

    if mode == "decrypt":
        if len(clean) % 2 != 0:
            raise ValueError(
                "Panjang ciphertext Playfair harus genap (berpasangan 2 huruf)."
            )
        return [clean[i : i + 2] for i in range(0, len(clean), 2)], False

    digrams: List[str] = []
    padded = False
    i = 0
    n = len(clean)

    while i < n:
        a = clean[i]
        if i + 1 < n:
            b = clean[i + 1]
            if a == b:
                filler = "X" if a == "Z" else "Z"
                digrams.append(a + filler)
                padded = True
                i += 1
            else:
                digrams.append(a + b)
                i += 2
        else:
            filler = "X" if a == "Z" else "Z"
            digrams.append(a + filler)
            padded = True
            i += 1

    return digrams, padded


def process_playfair(
    text: str,
    key: str,
    mode: str = "encrypt",
    max_pairs: int = 36,
) -> Dict[str, object]:
    """Memproses enkripsi atau dekripsi Playfair Cipher 5x5."""
    mode = mode.lower().strip()
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("Mode harus 'encrypt' atau 'decrypt'.")

    matrix, flat, unique_key_len = build_playfair_square(key)
    digrams_in, padded = prepare_playfair_digrams(text, mode)

    pos = {ch: divmod(idx, 5) for idx, ch in enumerate(flat)}
    direction = -1 if mode == "decrypt" else 1

    digrams_out: List[str] = []
    steps: List[Dict[str, object]] = []

    for idx, pair in enumerate(digrams_in):
        a, b = pair[0], pair[1]
        r1, c1 = pos[a]
        r2, c2 = pos[b]

        if r1 == r2:
            nr1, nc1 = r1, (c1 + direction) % 5
            nr2, nc2 = r2, (c2 + direction) % 5
            rule = "Satu Baris (geser kiri)" if mode == "decrypt" else "Satu Baris (geser kanan)"
        elif c1 == c2:
            nr1, nc1 = (r1 + direction) % 5, c1
            nr2, nc2 = (r2 + direction) % 5, c2
            rule = "Satu Kolom (geser atas)" if mode == "decrypt" else "Satu Kolom (geser bawah)"
        else:
            nr1, nc1 = r1, c2
            nr2, nc2 = r2, c1
            rule = "Persegi Panjang (tukar kolom)"

        oa = matrix[nr1][nc1]
        ob = matrix[nr2][nc2]
        out_pair = oa + ob
        digrams_out.append(out_pair)

        if idx < max_pairs:
            steps.append(
                {
                    "pair_no": idx + 1,
                    "pair_in": pair,
                    "pos_in": f"{a}({r1},{c1}), {b}({r2},{c2})",
                    "rule": rule,
                    "pos_out": f"{oa}({nr1},{nc1}), {ob}({nr2},{nc2})",
                    "pair_out": out_pair,
                }
            )

    cleaned_input = "".join(digrams_in)
    output_text = "".join(digrams_out)
    raw_in = cleaned_input.encode("ascii")
    raw_out = output_text.encode("ascii")

    return {
        "variant": "playfair",
        "modulus": 25,
        "matrix_5x5": matrix,
        "key_unique_len": unique_key_len,
        "key_prefix": flat[:unique_key_len],
        "digrams_in": digrams_in,
        "digrams_out": digrams_out,
        "padded": padded,
        "cleaned_input": cleaned_input,
        "output": output_text,
        "input_metrics": compute_metrics(raw_in),
        "output_metrics": compute_metrics(raw_out),
        "input_histogram": alpha_histogram(cleaned_input),
        "output_histogram": alpha_histogram(output_text),
        "steps": steps,
        "total_chars": len(cleaned_input),
    }
