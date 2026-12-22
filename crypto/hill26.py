"""
Modul Algoritma Hill Cipher (Matriks 2x2, Modulo 26)
Diimplementasikan murni dari nol menggunakan Python tanpa library eksternal.

Rumus:
- Enkripsi : C = (K × P) mod 26
- Dekripsi : P = (K⁻¹ × C) mod 26
- Syarat matriks kunci K valid: FPB(det(K) mod 26, 26) = 1
"""

from __future__ import annotations

import math
from typing import Dict, List, Sequence

from .vigenere26 import _clean_alpha, alpha_histogram
from .vigenere256 import compute_metrics


def _parse_matrix_2x2(matrix: Sequence[Sequence[object]]) -> List[List[int]]:
    """Memvalidasi dan mengonversi input matriks 2x2 menjadi bilangan bulat."""
    if not isinstance(matrix, (list, tuple)) or len(matrix) != 2:
        raise ValueError("Matriks kunci harus berukuran 2x2.")
    parsed: List[List[int]] = []
    for row in matrix:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise ValueError("Setiap baris matriks kunci harus berisi 2 angka.")
        try:
            parsed.append([int(row[0]), int(row[1])])
        except (TypeError, ValueError) as exc:
            raise ValueError("Semua elemen matriks kunci harus berupa bilangan bulat.") from exc
    return parsed


def invert_matrix_2x2_mod26(matrix: List[List[int]]) -> Dict[str, object]:
    """Menghitung determinan, invers determinan mod 26, adjoin, dan invers matriks K⁻¹ mod 26."""
    a, b = matrix[0]
    c, d = matrix[1]

    det = a * d - b * c
    det_mod = det % 26

    if math.gcd(det_mod, 26) != 1:
        raise ValueError(
            f"Matriks kunci tidak memiliki invers modulo 26 (det = {det}, det mod 26 = {det_mod}, "
            f"FPB({det_mod}, 26) = {math.gcd(det_mod, 26)} ≠ 1). "
            "Pilih matriks lain yang determinannya relatif prima dengan 26 (misal [[2, 1], [1, 5]])."
        )

    det_inv = pow(det_mod, -1, 26)
    adj = [[d, -b], [-c, a]]
    inv_matrix = [
        [(det_inv * adj[0][0]) % 26, (det_inv * adj[0][1]) % 26],
        [(det_inv * adj[1][0]) % 26, (det_inv * adj[1][1]) % 26],
    ]

    return {
        "det": det,
        "det_mod": det_mod,
        "det_inv": det_inv,
        "adj": adj,
        "inv_matrix": inv_matrix,
    }


def process_hill2x2(
    text: str,
    matrix: Sequence[Sequence[object]],
    mode: str = "encrypt",
    max_pairs: int = 30,
) -> Dict[str, object]:
    """
    Memproses enkripsi atau dekripsi teks huruf A-Z menggunakan Hill Cipher 2x2 (mod 26).
    Jika panjang huruf ganjil, otomatis ditambahkan huruf padding 'X' di akhir.
    """
    clean_text = _clean_alpha(text, "Teks input")
    mode = mode.lower().strip()
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("Mode harus 'encrypt' atau 'decrypt'.")

    k_mat = _parse_matrix_2x2(matrix)
    inv_info = invert_matrix_2x2_mod26(k_mat)

    padded = False
    working_text = clean_text
    if len(working_text) % 2 != 0:
        working_text += "X"
        padded = True

    active_mat = k_mat if mode == "encrypt" else inv_info["inv_matrix"]
    m00, m01 = active_mat[0]
    m10, m11 = active_mat[1]

    out_chars: List[str] = []
    steps: List[Dict[str, object]] = []

    for idx in range(0, len(working_text), 2):
        ch0, ch1 = working_text[idx], working_text[idx + 1]
        v0, v1 = ord(ch0) - 65, ord(ch1) - 65

        raw0 = m00 * v0 + m01 * v1
        raw1 = m10 * v0 + m11 * v1
        r0 = raw0 % 26
        r1 = raw1 % 26

        och0, och1 = chr(r0 + 65), chr(r1 + 65)
        out_chars.append(och0)
        out_chars.append(och1)

        pair_no = (idx // 2) + 1
        if pair_no <= max_pairs:
            steps.append(
                {
                    "pair_no": pair_no,
                    "pair_in": ch0 + ch1,
                    "vec_in": f"({v0}, {v1})",
                    "formula": (
                        f"[({m00}×{v0} + {m01}×{v1}), ({m10}×{v0} + {m11}×{v1})] "
                        f"= [{raw0}, {raw1}] mod 26 = ({r0}, {r1})"
                    ),
                    "vec_out": f"({r0}, {r1})",
                    "pair_out": och0 + och1,
                }
            )

    output_text = "".join(out_chars)
    raw_in = working_text.encode("ascii")
    raw_out = output_text.encode("ascii")

    return {
        "variant": "hill2x2",
        "modulus": 26,
        "cleaned_input": working_text,
        "original_length": len(clean_text),
        "padded": padded,
        "output": output_text,
        "matrix": k_mat,
        "det": inv_info["det"],
        "det_mod": inv_info["det_mod"],
        "det_inv": inv_info["det_inv"],
        "adj": inv_info["adj"],
        "inv_matrix": inv_info["inv_matrix"],
        "input_metrics": compute_metrics(raw_in),
        "output_metrics": compute_metrics(raw_out),
        "input_histogram": alpha_histogram(working_text),
        "output_histogram": alpha_histogram(output_text),
        "steps": steps,
        "total_chars": len(working_text),
    }
