# VigCrypt 256 — Aplikasi Kriptografi Extended Vigenère Cipher (256-Byte)

Aplikasi web lokal berbasis **Python + Flask** untuk melakukan **enkripsi dan dekripsi teks maupun semua jenis file/media** (gambar, PDF, dokumen, audio, video, dll.) menggunakan algoritma **Extended Vigenère Cipher (Modulo 256)** yang diimplementasikan **murni dari nol** tanpa library kriptografi eksternal.

---

## Fitur Utama

1. **Enkripsi & Dekripsi Teks**
   - Mendukung semua karakter UTF-8 (huruf, angka, tanda baca, spasi, hingga emoji).
   - Output ciphertext tersedia dalam format **Base64** dan **Hexadecimal (HEX)**.
   - Tombol **Uji Balik** untuk memverifikasi enkripsi → dekripsi secara instan.
   - **Visualisasi Langkah Perhitungan Per-Byte**: menampilkan tabel lengkap `index`, byte input, byte kunci, rumus `(P ± K) mod 256`, dan byte hasil—sangat membantu saat presentasi di depan dosen.
2. **Enkripsi & Dekripsi File (Semua Media)**
   - Mendukung *drag-and-drop* untuk berbagai media: `.png`, `.jpg`, `.pdf`, `.docx`, `.txt`, `.mp3`, `.mp4`, `.zip`, dll. (hingga 50 MB).
   - **Preview Gambar Otomatis** sebelum enkripsi dan setelah berhasil didekripsi.
   - Penamaan otomatis: file terenkripsi diberi ekstensi `.enc`, lalu saat didekripsi otomatis dikembalikan ke nama dan ekstensi aslinya.
   - **Bukti Integritas (SHA-256 & Entropi Shannon)** serta perbandingan **16 byte header file** sebelum dan sesudah enkripsi.
3. **Halaman Panduan Algoritma**
   - Ringkasan rumus, contoh perhitungan manual, dan poin kelebihan/keterbatasan langsung di dalam aplikasi.

---

## Struktur Proyek

```text
PROJECT UAS/
├── app.py                     # Server web Flask & endpoint API
├── crypto/
│   ├── __init__.py
│   └── vigenere256.py         # Implementasi inti Extended Vigenère 256-Byte (dari nol)
├── templates/
│   └── index.html             # Antarmuka web (Teks, File, dan Panduan)
├── static/
│   ├── style.css              # Tampilan antarmuka modern
│   └── app.js                 # Logika interaktif frontend
├── tests/
│   └── test_vigenere256.py    # Pengujian otomatis algoritma & API Flask
├── requirements.txt           # Daftar dependensi (Flask)
├── run.bat                    # Launcher 1-klik untuk Windows
└── README.md                  # Panduan proyek & materi presentasi
```

---

## Cara Menjalankan Aplikasi

### Cara 1 — Klik Dua Kali (Paling Mudah di Windows)
Cukup klik dua kali file **`run.bat`**. Server Flask akan otomatis berjalan dan browser akan terbuka di `http://127.0.0.1:5000`.

### Cara 2 — Lewat Terminal / Anaconda Prompt
```powershell
pip install -r requirements.txt
python app.py
```
Lalu buka browser dan kunjungi: **http://127.0.0.1:5000**

### Menjalankan Pengujian Otomatis (Unit Test)
```powershell
python -m unittest discover -s tests -v
```

---

## Ringkasan Materi untuk Presentasi UAS

### 1. Apa itu Extended Vigenère Cipher (256-Byte)?
Pengembangan dari Vigenère Cipher klasik. Jika Vigenère klasik hanya mengenkripsi 26 huruf alfabet (`A–Z`, modulo 26), versi *Extended* memproses setiap **byte (0–255)** menggunakan **modulo 256**, sehingga dapat mengenkripsi teks UTF-8 apa pun sekaligus semua file biner (gambar, PDF, audio, video).

### 2. Rumus Inti
- **Enkripsi:** `C[i] = (P[i] + K[i mod m]) mod 256`
- **Dekripsi:** `P[i] = (C[i] - K[i mod m]) mod 256`

Keterangan:
- `P[i]` = nilai byte plaintext ke-`i` (`0–255`)
- `K[i mod m]` = nilai byte kunci yang diulang sepanjang data (`m` = panjang kunci)
- `C[i]` = nilai byte ciphertext ke-`i` (`0–255`)

### 3. Pertanyaan yang Sering Ditanyakan Dosen (dan Cara Jawabnya)
- **Kenapa tidak pakai modulo 26?**
  Karena modulo 26 hanya bisa mengenkripsi huruf `A–Z` (angka, spasi, simbol, apalagi gambar/PDF akan hilang atau tidak terenkripsi). Dengan modulo 256, semua data digital berbasis byte bisa dienkripsi utuh tanpa kehilangan satu bit pun (*lossless*).
- **Bagaimana membuktikan file hasil dekripsi tidak rusak?**
  Bandingkan nilai **SHA-256** file asli sebelum enkripsi dengan nilai **SHA-256** file setelah didekripsi. Keduanya 100% identik dan ukuran byte-nya sama persis.
- **Apa kelemahan algoritma ini?**
  Karena kunci diulang secara periodik (*polyalphabetic substitution*), jika kunci sangat pendek pada data teks yang panjang, secara teori rentan terhadap analisis frekuensi (metode Kasiski). Untuk meningkatkan keamanan praktis, pengguna disarankan memakai kunci yang panjang dan acak.
- **Apakah pakai library kriptografi jadi?**
  Tidak. Seluruh logika enkripsi dan dekripsi ditulis manual di `crypto/vigenere256.py`; Flask hanya dipakai sebagai antarmuka web lokal.
