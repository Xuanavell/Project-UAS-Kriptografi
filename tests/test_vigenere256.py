"""
Unit test untuk algoritma Extended Vigenère Cipher (256-Byte) dan endpoint Flask.
"""

from __future__ import annotations

import base64
import io
import json
import unittest

from app import app
from crypto.vigenere256 import (
    compute_metrics,
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
    trace_steps,
)


class TestVigenere256Core(unittest.TestCase):
    def test_manual_formula_and_modulo_wrap(self):
        # 'H' (72) + 'K' (75) = 147; byte 250 + 75 = 325 mod 256 = 69
        plain = bytes([72, 250, 0, 255])
        key = "K"  # ord('K') == 75
        cipher = encrypt_bytes(plain, key)
        self.assertEqual(list(cipher), [(72 + 75) % 256, (250 + 75) % 256, 75, (255 + 75) % 256])

        restored = decrypt_bytes(cipher, key)
        self.assertEqual(restored, plain)

    def test_text_roundtrip_base64_and_hex(self):
        pesan = "Halo Kriptografi! Uji UTF-8: café, simbol @#$%&, dan emoji 🔐🚀"
        kunci = "KunciRahasia#2026"

        for fmt in ("base64", "hex"):
            cipher_str, raw_cipher = encrypt_text(pesan, kunci, output_format=fmt)
            self.assertNotEqual(cipher_str, pesan)
            self.assertEqual(len(raw_cipher), len(pesan.encode("utf-8")))

            hasil_dekripsi, raw_plain = decrypt_text(cipher_str, kunci, input_format=fmt)
            self.assertEqual(hasil_dekripsi, pesan)
            self.assertEqual(raw_plain, pesan.encode("utf-8"))

    def test_binary_all_256_bytes_lossless(self):
        # Simulasi header PNG + seluruh kombinasi byte 0..255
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

    def test_empty_key_raises(self):
        with self.assertRaises(ValueError):
            encrypt_bytes(b"abc", "")
        with self.assertRaises(ValueError):
            decrypt_bytes(b"abc", "")

    def test_invalid_format_raises(self):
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


class TestFlaskAPI(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_homepage_loads(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"VigCrypt 256", res.data)

    def test_text_api_roundtrip(self):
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
        self.assertTrue(enc_data["output"])
        self.assertGreater(len(enc_data["steps"]), 0)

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
        dec_data = dec_res.get_json()
        self.assertEqual(dec_data["output"], "Tugas Besar Kriptografi UAS")

    def test_file_api_roundtrip(self):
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
        encrypted_bytes = enc_res.data
        self.assertNotEqual(encrypted_bytes, original_bytes)

        dec_res = self.client.post(
            "/api/file/process",
            data={
                "mode": "decrypt",
                "key": key,
                "file": (io.BytesIO(encrypted_bytes), "contoh.png.enc"),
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
