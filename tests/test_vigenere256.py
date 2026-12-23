"""
Unit test lengkap untuk Extended Vigenère Cipher (256-Byte),
Histogram Distribusi Byte, Steganografi LSB, dan endpoint Flask.
"""

from __future__ import annotations

import base64
import io
import json
import unittest

from PIL import Image

from app import app
from crypto.hill26 import process_hill2x2
from crypto.playfair import build_playfair_square, process_playfair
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


def _make_sample_png(width: int = 80, height: int = 80) -> bytes:
    """Membuat gambar PNG RGB sederhana di memori untuk keperluan pengujian."""
    img = Image.new("RGB", (width, height), color=(56, 189, 248))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestVigenere256Core(unittest.TestCase):
    def test_manual_formula_and_modulo_wrap(self):
        plain = bytes([72, 250, 0, 255])
        key = "K"  # ord('K') == 75
        cipher = encrypt_bytes(plain, key)
        self.assertEqual(list(cipher), [(72 + 75) % 256, (250 + 75) % 256, 75, (255 + 75) % 256])
        self.assertEqual(decrypt_bytes(cipher, key), plain)

    def test_text_roundtrip_base64_and_hex(self):
        pesan = "Halo Kriptografi! Uji UTF-8: café, simbol @#$%&, angka 12345"
        kunci = "KunciRahasia#2026"

        for fmt in ("base64", "hex"):
            cipher_str, raw_cipher = encrypt_text(pesan, kunci, output_format=fmt)
            self.assertNotEqual(cipher_str, pesan)
            self.assertEqual(len(raw_cipher), len(pesan.encode("utf-8")))

            hasil_dekripsi, raw_plain = decrypt_text(cipher_str, kunci, input_format=fmt)
            self.assertEqual(hasil_dekripsi, pesan)
            self.assertEqual(raw_plain, pesan.encode("utf-8"))

    def test_binary_all_256_bytes_lossless(self):
        png_header = b"\x89PNG\r\n\x1a\n"
        payload = png_header + bytes(range(256)) * 20
        kunci = "KeyFileGambar99"

        encrypted = encrypt_bytes(payload, kunci)
        self.assertEqual(len(encrypted), len(payload))
        self.assertNotEqual(encrypted[:8], png_header)

        decrypted = decrypt_bytes(encrypted, kunci)
        self.assertEqual(decrypted, payload)
        self.assertEqual(
            compute_metrics(payload)["sha256"],
            compute_metrics(decrypted)["sha256"],
        )

    def test_byte_histogram(self):
        data = bytes(range(256))
        hist = byte_histogram(data, bins=32)
        self.assertEqual(len(hist), 32)
        self.assertEqual(sum(hist), 256)
        self.assertTrue(all(v == 8 for v in hist))

    def test_empty_key_and_invalid_format_raises(self):
        with self.assertRaises(ValueError):
            encrypt_bytes(b"abc", "")
        with self.assertRaises(ValueError):
            decrypt_text("!!!BUKAN_BASE64!!!", "kunci", input_format="base64")
        with self.assertRaises(ValueError):
            decrypt_text("ZZZZ", "kunci", input_format="hex")

    def test_trace_steps(self):
        steps = trace_steps(b"HI", "K", mode="encrypt", max_rows=10)
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0]["input_byte"], 72)
        self.assertEqual(steps[0]["key_byte"], 75)
        self.assertEqual(steps[0]["output_byte"], 147)


class TestVigenere26Slides(unittest.TestCase):
    def test_slide4_standard_kriptografi(self):
        enc = process_vigenere26("KRIPTOGRAFI", "KUNCI", mode="encrypt", variant="standard")
        self.assertEqual(enc["output"], "ULVRBYAECNS")
        self.assertEqual(enc["effective_key"], "KUNCIKUNCIK")
        self.assertEqual(len(enc["input_histogram"]), 26)

        dec = process_vigenere26("ULVRBYAECNS", "KUNCI", mode="decrypt", variant="standard")
        self.assertEqual(dec["output"], "KRIPTOGRAFI")

    def test_slide6_standard_meet_me_at_midnight(self):
        enc = process_vigenere26("MEET ME AT MIDNIGHT", "FULLMOON", mode="encrypt", variant="standard")
        self.assertEqual(enc["output"], "RYPEYSOGRCOYUUVG")

        dec = process_vigenere26(enc["output"], "FULLMOON", mode="decrypt", variant="standard")
        self.assertEqual(dec["output"], "MEETMEATMIDNIGHT")

    def test_slide7_beaufort_self_reciprocal(self):
        # Cek tabel Slide 7: kunci 'F' dengan plaintext 'A'->'F', 'B'->'E', 'G'->'Z'
        check = process_vigenere26("ABG", "F", mode="encrypt", variant="beaufort")
        self.assertEqual(check["output"], "FEZ")

        enc = process_vigenere26("MEET ME AT MIDNIGHT", "FULLMOON", mode="encrypt", variant="beaufort")
        # Beaufort bersifat self-reciprocal: enkripsi lagi atau dekripsi menghasilkan plainteks
        dec = process_vigenere26(enc["output"], "FULLMOON", mode="decrypt", variant="beaufort")
        self.assertEqual(dec["output"], "MEETMEATMIDNIGHT")

    def test_slide8_autokey_vigenere(self):
        enc = process_vigenere26("NEGARAPENGHASILMINYAK", "INDO", mode="encrypt", variant="autokey")
        self.assertEqual(enc["effective_key"], "INDONEGARAPENGHASILMI")

        dec = process_vigenere26(enc["output"], "INDO", mode="decrypt", variant="autokey")
        self.assertEqual(dec["output"], "NEGARAPENGHASILMINYAK")

    def test_non_alpha_rejected_in_mod26(self):
        with self.assertRaises(ValueError):
            process_vigenere26("HALO123", "KUNCI", mode="encrypt", variant="standard")


class TestPlayfair5x5Slides(unittest.TestCase):
    def test_slide12_square_jalan_nakula_sebelas(self):
        matrix, flat, unique_len = build_playfair_square("JALAN NAKULA SEBELAS")
        self.assertEqual(flat, "ALNKUSEBCDFGHIMOPQRTVWXYZ")
        self.assertEqual(unique_len, 8)
        self.assertEqual(matrix[0], ["A", "L", "N", "K", "U"])
        self.assertEqual(matrix[1], ["S", "E", "B", "C", "D"])
        self.assertEqual(matrix[4], ["V", "W", "X", "Y", "Z"])

    def test_slide11_13_good_brooms_sweep_clean(self):
        enc = process_playfair("GOODBROOMSSWEEPCLEAN", "JALAN NAKULA SEBELAS", mode="encrypt")
        self.assertEqual(
            enc["digrams_in"],
            ["GO", "OD", "BR", "OZ", "OM", "SZ", "SW", "EZ", "EP", "CL", "EA", "NZ"],
        )
        self.assertEqual(
            enc["digrams_out"],
            ["FP", "TS", "CQ", "TV", "TF", "DV", "EV", "DW", "GW", "EK", "SL", "UX"],
        )
        self.assertEqual(enc["output"], "FPTSCQTVTFDVEVDWGWEKSLUX")

        dec = process_playfair("FPTSCQTVTFDVEVDWGWEKSLUX", "JALAN NAKULA SEBELAS", mode="decrypt")
        self.assertEqual(dec["output"], "GOODBROZOMSZSWEZEPCL" + "EANZ")

    def test_odd_ciphertext_decrypt_raises(self):
        with self.assertRaises(ValueError):
            process_playfair("ABC", "KUNCI", mode="decrypt")


class TestHill26(unittest.TestCase):
    def test_shofia_pdf_assignment_exact_match(self):
        # Uji langsung sesuai tugas PDF: SHOFIANURULHUSN (15 huruf -> padding X) & K = [[2,1],[1,5]]
        enc = process_hill2x2("SHOFIANURULHUSN", [[2, 1], [1, 5]], mode="encrypt")
        self.assertTrue(enc["padded"])
        self.assertEqual(enc["cleaned_input"], "SHOFIANURULHUSNX")
        self.assertEqual(enc["output"], "RBHNQIUJCNDUGGXY")
        self.assertEqual(enc["det"], 9)
        self.assertEqual(enc["det_inv"], 3)
        self.assertEqual(enc["inv_matrix"], [[15, 23], [23, 6]])
        self.assertEqual(len(enc["steps"]), 8)
        self.assertEqual(enc["steps"][0]["pair_in"], "SH")
        self.assertEqual(enc["steps"][0]["pair_out"], "RB")

        dec = process_hill2x2("RBHNQIUJCNDUGGXY", [[2, 1], [1, 5]], mode="decrypt")
        self.assertEqual(dec["output"], "SHOFIANURULHUSNX")

    def test_non_invertible_matrix_raises(self):
        with self.assertRaises(ValueError):
            process_hill2x2("HALO", [[2, 4], [1, 2]], mode="encrypt")
        with self.assertRaises(ValueError):
            process_hill2x2("HALO", [[2, 0], [0, 1]], mode="encrypt")


class TestStegoLSB(unittest.TestCase):
    def test_embed_and_extract_roundtrip(self):
        cover_png = _make_sample_png(80, 80)
        pesan = "Pesan rahasia untuk pengujian steganografi LSB + Extended Vigenere!"
        kunci = "SHOFIA2026"

        stego_png, meta = embed_message(cover_png, pesan, kunci)
        self.assertEqual(meta["width"], 80)
        self.assertEqual(meta["height"], 80)
        self.assertGreater(meta["psnr_db"], 40.0)

        extracted, ext_meta = extract_message(stego_png, kunci)
        self.assertEqual(extracted, pesan)
        self.assertEqual(ext_meta["message_bytes"], len(pesan.encode("utf-8")))

    def test_extract_plain_image_without_message_raises(self):
        cover_png = _make_sample_png(40, 40)
        with self.assertRaises(ValueError):
            extract_message(cover_png, "KUNCI")

    def test_embed_message_too_large_raises(self):
        tiny_png = _make_sample_png(4, 4)  # 4*4*3 = 48 bit = 6 byte < header 8 byte
        with self.assertRaises(ValueError):
            embed_message(tiny_png, "Pesan terlalu panjang", "KUNCI")


class TestFlaskAPI(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_homepage_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"VigCrypt 256", res.data)

    def test_text_api_playfair_roundtrip(self):
        enc_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "encrypt",
                "variant": "playfair",
                "text": "GOODBROOMSSWEEPCLEAN",
                "key": "JALAN NAKULA SEBELAS",
            },
        )
        self.assertEqual(enc_res.status_code, 200)
        enc_data = enc_res.get_json()
        self.assertEqual(enc_data["output"], "FPTSCQTVTFDVEVDWGWEKSLUX")
        self.assertEqual(len(enc_data["matrix_5x5"]), 5)

        dec_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "decrypt",
                "variant": "playfair",
                "text": enc_data["output"],
                "key": "JALAN NAKULA SEBELAS",
            },
        )
        self.assertEqual(dec_res.status_code, 200)
        self.assertEqual(dec_res.get_json()["output"], "GOODBROZOMSZSWEZEPCLEANZ")

    def test_text_api_hill2x2_roundtrip(self):
        enc_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "encrypt",
                "variant": "hill2x2",
                "text": "SHOFIANURULHUSN",
                "matrix": [[2, 1], [1, 5]],
            },
        )
        self.assertEqual(enc_res.status_code, 200)
        enc_data = enc_res.get_json()
        self.assertEqual(enc_data["output"], "RBHNQIUJCNDUGGXY")
        self.assertEqual(enc_data["inv_matrix"], [[15, 23], [23, 6]])

        dec_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "decrypt",
                "variant": "hill2x2",
                "text": enc_data["output"],
                "matrix": [[2, 1], [1, 5]],
            },
        )
        self.assertEqual(dec_res.status_code, 200)
        self.assertEqual(dec_res.get_json()["output"], "SHOFIANURULHUSNX")

    def test_text_api_mod26_variants(self):
        # Uji API Vigenère Standar sesuai Slide 4
        res = self.client.post(
            "/api/text/process",
            json={
                "mode": "encrypt",
                "variant": "standard",
                "text": "KRIPTOGRAFI",
                "key": "KUNCI",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["modulus"], 26)
        self.assertEqual(data["output"], "ULVRBYAECNS")
        self.assertEqual(len(data["input_histogram"]), 26)

        # Uji API Auto-Key round-trip
        enc_ak = self.client.post(
            "/api/text/process",
            json={
                "mode": "encrypt",
                "variant": "autokey",
                "text": "NEGARAPENGHASILMINYAK",
                "key": "INDO",
            },
        ).get_json()
        dec_ak = self.client.post(
            "/api/text/process",
            json={
                "mode": "decrypt",
                "variant": "autokey",
                "text": enc_ak["output"],
                "key": "INDO",
            },
        ).get_json()
        self.assertEqual(dec_ak["output"], "NEGARAPENGHASILMINYAK")

    def test_text_api_roundtrip_with_histogram(self):
        enc_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "encrypt",
                "text": "Tugas Besar Kriptografi UAS",
                "key": "RAHASIA",
                "format": "base64",
            },
        )
        self.assertEqual(enc_res.status_code, 200)
        enc_data = enc_res.get_json()
        self.assertEqual(len(enc_data["input_histogram"]), 32)
        self.assertEqual(len(enc_data["output_histogram"]), 32)

        dec_res = self.client.post(
            "/api/text/process",
            json={
                "mode": "decrypt",
                "text": enc_data["output"],
                "key": "RAHASIA",
                "format": "base64",
            },
        )
        self.assertEqual(dec_res.status_code, 200)
        self.assertEqual(dec_res.get_json()["output"], "Tugas Besar Kriptografi UAS")

    def test_file_api_roundtrip_with_histogram(self):
        original_bytes = b"\x89PNG\r\n\x1a\n" + b"DATA_GAMBAR_CONTOH_12345" * 10
        key = "KUNCI_FILE_2026"

        enc_res = self.client.post(
            "/api/file/process",
            data={
                "mode": "encrypt",
                "key": key,
                "file": (io.BytesIO(original_bytes), "contoh.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(enc_res.status_code, 200)
        meta_enc = json.loads(base64.b64decode(enc_res.headers["X-Crypto-Meta"]))
        self.assertEqual(meta_enc["output_filename"], "contoh.png.enc")
        self.assertEqual(len(meta_enc["input_histogram"]), 32)
        self.assertEqual(len(meta_enc["output_histogram"]), 32)

        dec_res = self.client.post(
            "/api/file/process",
            data={
                "mode": "decrypt",
                "key": key,
                "file": (io.BytesIO(enc_res.data), "contoh.png.enc"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(dec_res.status_code, 200)
        meta_dec = json.loads(base64.b64decode(dec_res.headers["X-Crypto-Meta"]))
        self.assertEqual(meta_dec["output_filename"], "contoh.png")
        self.assertEqual(dec_res.data, original_bytes)
        self.assertEqual(
            meta_enc["input_metrics"]["sha256"],
            meta_dec["output_metrics"]["sha256"],
        )

    def test_stego_api_embed_and_extract(self):
        cover_png = _make_sample_png(64, 64)
        secret_msg = "Uji API Steganografi LSB VigCrypt 256!"
        key = "KEYSTEGO99"

        embed_res = self.client.post(
            "/api/stego/embed",
            data={
                "message": secret_msg,
                "key": key,
                "image": (io.BytesIO(cover_png), "foto.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(embed_res.status_code, 200)
        self.assertEqual(embed_res.mimetype, "image/png")
        meta = json.loads(base64.b64decode(embed_res.headers["X-Stego-Meta"]))
        self.assertEqual(meta["output_filename"], "stego_foto.png")
        self.assertGreater(meta["psnr_db"], 40.0)

        ext_res = self.client.post(
            "/api/stego/extract",
            data={
                "key": key,
                "image": (io.BytesIO(embed_res.data), "stego_foto.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(ext_res.status_code, 200)
        self.assertEqual(ext_res.get_json()["message"], secret_msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
