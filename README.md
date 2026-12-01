# Project Akhir Praktikum Kriptografi — S-DES

## Identitas (lengkapi sebelum dikumpulkan)
- Nama: [Nama lengkap]
- NIM: [NIM]
- Kelompok: Mandiri
- Algoritma: S-DES
- Bahasa: Python

## Isi
- `sdes_project.py`: GUI, enkripsi, dekripsi, dan step-by-step trace.
- `Laporan_Teknis_SDES.pdf`: laporan teknis ringkas.
- `hasil_pengujian.txt`: hasil uji otomatis internal.

## Menjalankan di Windows 11
1. Instal Python 3 jika belum tersedia.
2. Buka folder ini di Visual Studio Code.
3. Buka terminal dan jalankan `python --version`.
4. Jalankan `python sdes_project.py`.

Tidak perlu memasang library kriptografi. GUI memakai Tkinter yang umumnya disertakan pada Python Windows.

## Format input
- Plaintext: 8 bit biner.
- Ciphertext: 8 bit biner.
- Kunci: 10 bit biner.

## Contoh uji awal
Plaintext `11010111`, kunci `1010000010`, ciphertext contoh `10101000`.
Klik **Uji Test Vector**, kemudian klik **Dekripsi** untuk memeriksa plaintext kembali.

## Catatan wajib sebelum pengumpulan
PPT Pertemuan 12 menyebut test vector pada Bagian 4 Panduan Project, tetapi tabel test vector tidak ada di PPT. Cocokkan contoh uji di atas dengan panduan resmi dosen. Isi nama/NIM dan tambahkan screenshot aplikasi yang benar-benar dijalankan di laptop.
