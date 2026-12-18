import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


def generate_keypair(priv_path="private_key.pem", pub_path="public_key.pem"):
    """Buat pasangan kunci Ed25519. Private key JANGAN diunggah ke GitHub."""
    priv = Ed25519PrivateKey.generate()
    with open(priv_path, "wb") as f:
        f.write(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    with open(pub_path, "wb") as f:
        f.write(priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))


def sign_file(path, priv_path="private_key.pem"):
    """Tanda tangani file, simpan tanda tangan di path + '.sig'."""
    with open(priv_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    with open(path, "rb") as f:
        data = f.read()
    with open(path + ".sig", "wb") as f:
        f.write(priv.sign(data))


def verify_file(path, pub_path="public_key.pem"):
    """Verifikasi tanda tangan. Mengembalikan (valid, alasan)."""
    with open(pub_path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    try:
        with open(path, "rb") as f:
            data = f.read()
        with open(path + ".sig", "rb") as f:
            sig = f.read()
    except FileNotFoundError as e:
        return False, "berkas tidak ditemukan: " + str(e.filename)
    try:
        pub.verify(sig, data)
        return True, "tanda tangan cocok dengan isi dan kunci publik"
    except InvalidSignature:
        return False, "tanda tangan tidak cocok (isi diubah atau kunci salah)"


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "keygen":
        generate_keypair()
        print("Dibuat: private_key.pem (RAHASIA) dan public_key.pem")
    elif cmd == "sign":
        for p in sys.argv[2:]:
            sign_file(p)
            print("Ditandatangani:", p)
    elif cmd == "verify":
        for p in sys.argv[2:]:
            ok, reason = verify_file(p)
            print("VALID" if ok else "INVALID", "-", p, "-", reason)
