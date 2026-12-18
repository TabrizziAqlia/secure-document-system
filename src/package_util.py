import sys
from aes_util import encrypt_file, decrypt_file
from sign_util import sign_file, verify_file


def make_package(path, key, priv_path="private_key.pem"):
    """Enkripsi dulu, lalu tanda tangani ciphertext. Hasil: path.enc + path.enc.sig"""
    enc = path + ".enc"
    encrypt_file(path, enc, key)
    sign_file(enc, priv_path)
    return enc


def open_package(enc_path, out_path, key, pub_path="public_key.pem"):
    """Verifikasi tanda tangan dulu, baru dekripsi. Mengembalikan (berhasil, alasan)."""
    ok, reason = verify_file(enc_path, pub_path)
    if not ok:
        return False, "DITOLAK, tanda tangan invalid: " + reason
    try:
        decrypt_file(enc_path, out_path, key)
    except Exception:
        return False, "DITOLAK, dekripsi gagal (kunci salah atau data rusak)"
    return True, "paket valid dan berhasil dibuka"


if __name__ == "__main__":
    cmd = sys.argv[1]
    with open("aes.key", "rb") as f:
        key = f.read()
    if cmd == "pack":
        for p in sys.argv[2:]:
            print("Paket dibuat:", make_package(p, key))
    elif cmd == "open":
        for p in sys.argv[2:]:
            ok, reason = open_package(p, p + ".out", key)
            print("OK" if ok else "GAGAL", "-", p, "-", reason)
