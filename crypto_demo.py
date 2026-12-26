"""AES encryption and decryption demo (CBC mode, 128-bit key)."""
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def encrypt(key: bytes, plaintext: str) -> tuple[bytes, bytes]:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(data) + enc.finalize()
    return iv, ciphertext


def decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> str:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded) + unpadder.finalize()
    return data.decode()


if __name__ == "__main__":
    key = os.urandom(16)  # 16 bytes = 128-bit key
    message = "Meet at dawn, bring the documents"

    print("Key (hex):       ", key.hex())
    iv, ciphertext = encrypt(key, message)
    print("IV (hex):        ", iv.hex())
    print("Ciphertext (hex):", ciphertext.hex())

    recovered = decrypt(key, iv, ciphertext)
    print("Decrypted:       ", recovered)

    print("\n-- Wrong key --")
    wrong_key = os.urandom(16)
    try:
        print("Result:          ", decrypt(wrong_key, iv, ciphertext))
    except Exception as e:
        print("Failed to decrypt:", type(e).__name__, "-", 
              "padding is invalid, so the wrong key is obvious")
