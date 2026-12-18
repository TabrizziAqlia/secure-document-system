import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key():
    """Buat kunci AES-256 acak (32 byte)."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(in_path, out_path, key):
    """Enkripsi file. Format output: nonce (12 byte) + ciphertext + tag."""
    nonce = os.urandom(12)
    with open(in_path, "rb") as f:
        plaintext = f.read()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    with open(out_path, "wb") as f:
        f.write(nonce + ciphertext)


def decrypt_file(in_path, out_path, key):
    """Dekripsi file. Gagal (InvalidTag) kalau data diubah atau kunci salah."""
    with open(in_path, "rb") as f:
        data = f.read()
    nonce, ciphertext = data[:12], data[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    with open(out_path, "wb") as f:
        f.write(plaintext)


if __name__ == "__main__":
    key = generate_key()
    with open("aes.key", "wb") as f:
        f.write(key)
    print("Kunci disimpan di aes.key (JANGAN diunggah ke GitHub)")
    for p in sys.argv[1:]:
        enc = p + ".enc"
        dec = p + ".dec"
        encrypt_file(p, enc, key)
        decrypt_file(enc, dec, key)
        print("OK:", p, "->", enc, "->", dec)
