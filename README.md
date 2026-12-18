# UAS Data Security and Integrity - Kelompok 6

Sistem sederhana pengiriman dokumen rahasia dengan kriptografi, lengkap dengan pengujian 5 skenario serangan.

## Anggota
- (Rava Dwi Andika 25031554039
   Welfee Putri Sukardi 25031554205
   Tabrizzi Aqlia 25031554008)

## Primitif yang dipakai
| Primitif | Fungsi |
|---|---|
| AES-GCM (256-bit) | Enkripsi isi dokumen (kerahasiaan + integritas) |
| SHA-256 | Sidik jari dokumen |
| Ed25519 | Tanda tangan digital kelompok |
| OpenPGP (Kleopatra) | Mengirim laporan akhir ke dosen |

## Struktur
- `src/hash_util.py` : hash SHA-256
- `src/aes_util.py` : enkripsi/dekripsi AES-GCM
- `src/sign_util.py` : keygen, sign, verify Ed25519 (modul verifier hanya memakai public key)
- `src/package_util.py` : paket dokumen (encrypt-then-sign)
- `src/attack_demo.py` : 5 skenario serangan
- `data/` : 3 dokumen uji beserta `.enc` dan `.sig`
- `public_key.pem` : public key kelompok

## Cara pakai
Jalankan dari folder utama repositori (butuh Python 3.10+ dan `pip install cryptography`).

    python src\hash_util.py data\dokumen1.txt
    python src\aes_util.py data\dokumen1.txt data\dokumen2.txt data\dokumen3.txt
    python src\sign_util.py keygen
    python src\sign_util.py sign data\dokumen1.txt
    python src\sign_util.py verify data\dokumen1.txt
    python src\package_util.py pack data\dokumen1.txt
    python src\package_util.py open data\dokumen1.txt.enc
    python src\attack_demo.py all

## Urutan paket: encrypt-then-sign
Dokumen dienkripsi dulu, lalu ciphertext-nya ditandatangani. Penerima bisa memverifikasi tanda tangan sebelum mendekripsi, dan perubahan pada ciphertext langsung terdeteksi.

## Catatan keamanan
`private_key.pem` dan `aes.key` TIDAK diunggah (lihat `.gitignore`). Hanya `public_key.pem` yang dipublikasikan.
