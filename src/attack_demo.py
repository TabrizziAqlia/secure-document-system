import os
import shutil
import sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aes_util import decrypt_file
from sign_util import verify_file
from hash_util import sha256_file

TMP = "attack_tmp"
DOC = os.path.join("data", "dokumen1.txt")
ENC = DOC + ".enc"


def setup():
    os.makedirs(TMP, exist_ok=True)


def read(p):
    with open(p, "rb") as f:
        return f.read()


def write(p, b):
    with open(p, "wb") as f:
        f.write(b)


def s1():
    print("Skenario 1: membaca file terenkripsi tanpa kunci")
    data = read(ENC)
    print("  Isi (hex, 32 byte pertama):", data[:32].hex())
    print("  Teks asli terbaca?", b"Transkrip" in data)
    print("  HASIL: isi tidak terbaca")


def s2():
    print("Skenario 2: mengubah 1 byte file terenkripsi")
    p = os.path.join(TMP, "s2.enc")
    b = bytearray(read(ENC))
    b[20] ^= 1
    write(p, bytes(b))
    shutil.copy(ENC + ".sig", p + ".sig")
    try:
        decrypt_file(p, p + ".out", read("aes.key"))
        print("  Dekripsi: berhasil (BAHAYA)")
    except InvalidTag:
        print("  Dekripsi: GAGAL (InvalidTag), perubahan terdeteksi oleh AES-GCM")
    ok, reason = verify_file(p)
    print("  Tanda tangan:", "VALID" if ok else "INVALID", "-", reason)


def s3():
    print("Skenario 3: mengubah dokumen yang sudah ditandatangani")
    p = os.path.join(TMP, "s3.txt")
    write(p, read(DOC) + b"X")
    shutil.copy(DOC + ".sig", p + ".sig")
    ok, reason = verify_file(p)
    print("  Verifikasi:", "VALID" if ok else "INVALID", "-", reason)


def s4():
    print("Skenario 4: mengirim atas nama kelompok lain")
    p = os.path.join(TMP, "s4.txt")
    write(p, read(DOC))
    attacker = Ed25519PrivateKey.generate()
    write(p + ".sig", attacker.sign(read(p)))
    ok, reason = verify_file(p)
    print("  Verifikasi dengan public key asli:", "VALID" if ok else "INVALID", "-", reason)


def s5():
    print("Skenario 5: ubah dokumen lalu hitung ulang hash")
    p = os.path.join(TMP, "s5.txt")
    write(p, b"Isi dokumen sudah diubah penyerang\n")
    hash_baru = sha256_file(p)
    print("  Cek hash saja (hash dicocokkan dengan hash baru milik penyerang):",
          "LOLOS (hash-only dikalahkan)" if sha256_file(p) == hash_baru else "gagal")
    shutil.copy(DOC + ".sig", p + ".sig")
    ok, reason = verify_file(p)
    print("  Cek tanda tangan:", "VALID" if ok else "INVALID", "-", reason)


if __name__ == "__main__":
    setup()
    pilih = sys.argv[1] if len(sys.argv) > 1 else "all"
    fungsi = {"1": s1, "2": s2, "3": s3, "4": s4, "5": s5}
    if pilih == "all":
        for k in "12345":
            fungsi[k]()
            print()
    else:
        fungsi[pilih]()
