"""Why ECB mode is unsafe: identical plaintext blocks make identical
ciphertext blocks, so patterns in the input leak through encryption.
Compare this with CBC mode, where every block differs.
"""
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = os.urandom(16)
BLOCK = 16  # AES block size in bytes

# A repetitive "image": each letter below stands for one 16-byte block.
# Think of this as a simplified picture made of flat colour tiles.
PICTURE = (
    "AAAAAAAAAAAAAAAA" * 2 +
    "BBBBBBBBBBBBBBBB" * 3 +
    "AAAAAAAAAAAAAAAA" * 2
).encode()


def show_blocks(label, data):
    print(f"\n{label}")
    for i in range(0, len(data), BLOCK):
        block = data[i:i + BLOCK]
        print(f"  block {i // BLOCK}: {block.hex()}")


def ecb_encrypt(data):
    enc = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def cbc_encrypt(data, iv):
    enc = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


if __name__ == "__main__":
    show_blocks("Plaintext blocks (A = one tile, B = another tile):", PICTURE)

    ecb = ecb_encrypt(PICTURE)
    show_blocks("ECB mode ciphertext -- the pattern is still visible:", ecb)

    iv = os.urandom(BLOCK)
    cbc = cbc_encrypt(PICTURE, iv)
    show_blocks("CBC mode ciphertext -- every block looks different:", cbc)

    print("\nIn ECB mode, every 'A' block encrypts to the SAME ciphertext:",
          ecb[0:16] == ecb[16:32])
    print("In CBC mode, repeated plaintext blocks encrypt DIFFERENTLY:",
          cbc[0:16] != cbc[16:32])
