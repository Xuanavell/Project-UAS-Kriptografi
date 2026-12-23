# VigCrypt 256 — Aplikasi Kriptografi Extended Vigenère (256-Byte) & Steganografi LSB

Aplikasi web lokal berbasis **Python + Flask** untuk **enkripsi/dekripsi teks, semua jenis file/media, analisis histogram distribusi byte, steganografi gambar LSB, serta pencatatan riwayat dan ekspor laporan pengujian**. Seluruh algoritma inti diimplementasikan **murni dari nol** tanpa library kriptografi eksternal.

---

## Fitur Utama

1. **Enkripsi & Dekripsi Teks (Mod 26 & Mod 256)**
   - **Vigenère Standar (`mod 26`, A–Z)** — persis sesuai materi Pertemuan 2 (contoh: `KRIPTOGRAFI` + `KUNCI` → `ULVRBYAECNS`), dilengkapi kotak penyelarasan huruf & kunci serta histogram huruf `A–Z`.
   - **Auto-Key Vigenère (`mod 26`)** — kunci awal disambung dengan plainteks agar tidak berulang periodik.
   - **Beaufort Cipher (`mod 26`)** — bersifat *self-reciprocal* (`C = (K - P) mod 26`).
   - **Playfair Cipher (`Bujursangkar 5×5`)** — enkripsi pasangan huruf (bigram) sesuai Slide 10–13 Pertemuan 2 (contoh: `"GOODBROOMSSWEEPCLEAN"` + kunci `"JALAN NAKULA SEBELAS"` → `"FPTSCQTVTFDVEVDWGWEKSLUX"`), lengkap dengan visualisasi tabel 5×5.
   - **Hill Cipher (`Matriks 2×2 · mod 26`)** — perkalian matriks `C = K × P (mod 26)`, lengkap dengan determinan, invers matriks `K⁻¹ mod 26`, padding `X` otomatis, dan rincian per pasangan digram.
   - **Extended Vigenère (`mod 256`)** — mendukung seluruh karakter UTF-8 (angka, spasi, simbol) dengan output **Base64** dan **Hexadecimal**, histogram byte `0–255`, dan tabel perhitungan per byte.
2. **Enkripsi & Dekripsi File & Media**
   - Mendukung *drag-and-drop* untuk berbagai media: `.png`, `.jpg`, `.pdf`, `.docx`, `.txt`, `.mp3`, `.mp4`, `.zip`, dll. (maksimal 50 MB).
   - Preview gambar otomatis sebelum enkripsi dan sesudah dekripsi, penamaan `.enc` otomatis, perbandingan **SHA-256**, **Entropi Shannon**, **Histogram Byte**, dan perubahan **16 byte header file**.
3. **Steganografi Gambar (LSB + Extended Vigenère)**
   - Pesan rahasia dienkripsi terlebih dahulu dengan **Extended Vigenère 256-Byte**, lalu bit-nya disisipkan ke bit paling belakang (**LSB**) dari kanal warna RGB gambar.
   - Output disimpan sebagai **PNG (lossless)** dengan perbandingan preview gambar asli vs gambar stego serta pengukuran kualitas **PSNR (dB)** dan kapasitas terpakai.
   - Dilengkapi tombol **Uji Ekstrak** untuk demo 1-klik.
4. **Riwayat Pengujian & Ekspor Laporan**
   - Mencatat otomatis seluruh percobaan (Teks, File, Steganografi) di browser dan dapat diekspor sebagai **Laporan Teks (`.txt`)** atau **Tabel Excel (`.csv`)**.
5. **UI Minimalis Biru Langit (Mode Terang & Gelap)**
   - Tampilan bersih berbasis palet biru langit, 2 mode tampilan (**Terang & Gelap**), serta 100% ikon vektor SVG (tanpa emoji, bekerja penuh secara offline).

---

## Struktur Proyek

```text
PROJECT UAS/
├── app.py                     # Server web Flask & endpoint API (Teks, File, Stego)
├── crypto/
│   ├── __init__.py
│   ├── hill26.py              # Hill Cipher Matriks 2x2 (Mod 26, determinan & invers K⁻¹)
│   ├── playfair.py            # Playfair Cipher Bujursangkar 5x5 (sesuai Slide 10-13)
│   ├── vigenere26.py          # Vigenère Standar, Auto-Key & Beaufort (Mod 26, A-Z)
│   ├── vigenere256.py         # Extended Vigenère 256-Byte, Entropi, SHA-256, Histogram
│   └── stego_lsb.py           # Steganografi LSB RGB + MSE & PSNR
├── templates/
│   └── index.html             # Antarmuka web 5 tab
├── static/
│   ├── style.css              # Tema minimalis biru langit (Light & Dark)
│   └── app.js                 # Grafik histogram canvas, steganografi, riwayat & ekspor
├── tests/
│   └── test_vigenere256.py    # Pengujian otomatis algoritma, stego & API Flask
├── requirements.txt           # Flask & Pillow
├── run.bat                    # Launcher 1-klik untuk Windows
└── README.md                  # Panduan proyek & materi presentasi
```

---

## Cara Menjalankan

### Cara 1 — Klik Dua Kali (`run.bat`)
Klik dua kali file **`run.bat`**. Server akan berjalan dan membuka `http://127.0.0.1:5000` di browser.

### Cara 2 — Lewat Terminal VS Code
```powershell
python app.py
```
*(Atau jika `python` belum mengarah ke Conda: `& "C:\Users\ASUS TUF GAMING A15\miniconda3\python.exe" app.py`)*

Lalu buka browser: **http://127.0.0.1:5000**

### Menjalankan Unit Test
```powershell
python -m unittest discover -s tests -v
```

---

## Contekan Materi & Tanya-Jawab Presentasi UAS

### 1. Extended Vigenère Cipher (256-Byte)
- **Enkripsi:** `C[i] = (P[i] + K[i mod m]) mod 256`
- **Dekripsi:** `P[i] = (C[i] - K[i mod m]) mod 256`
- **Kenapa mod 256 (bukan mod 26)?** Karena mod 26 hanya bisa mengenkripsi huruf `A–Z`. Dengan mod 256, algoritma mengolah nilai byte `0–255` sehingga mendukung semua teks UTF-8 sekaligus semua file biner (gambar, PDF, audio, video) secara *lossless* (ukuran 1:1).

### 2. Grafik Histogram & Entropi Shannon
- **Cara menjelaskan:** Histogram memperlihatkan sebaran kemunculan byte `0–255`. Sebelum enkripsi grafiknya cenderung menumpuk/berpola, setelah enkripsi batang lebih menyebar rata dan nilai entropi meningkat mendekati `8.0 bit/byte`—menunjukkan data berhasil diacak.

### 3. Steganografi LSB + Extended Vigenère
- **Cara menjelaskan:** Pesan dienkripsi dulu dengan Extended Vigenère agar aman dua lapis (*kriptografi + steganografi*), lalu bit `0` dan `1`-nya disisipkan ke bit paling belakang (*Least Significant Bit*) warna R, G, B pada pixel gambar.
- **Kenapa gambar tidak berubah secara kasat mata?** Karena hanya bit terakhir yang diubah, nilai warna `0–255` hanya bergeser maksimal `±1`. Kualitas kemiripan dibuktikan lewat **PSNR > 40 dB**.
- **Kenapa output harus PNG, bukan JPG?** Karena PNG bersifat *lossless* (nilai pixel disimpan persis apa adanya), sedangkan JPG bersifat *lossy* (kompresinya mengubah nilai pixel sehingga bit pesan rahasia akan rusak).

### 4. Bukti Integritas & Laporan Pengujian
- Keutuhan file setelah dekripsi dibuktikan dengan nilai **SHA-256** file asli dan file hasil dekripsi yang 100% identik, dan seluruh percobaan terekam otomatis di tab **Riwayat** untuk diekspor ke `.txt` / `.csv`.
