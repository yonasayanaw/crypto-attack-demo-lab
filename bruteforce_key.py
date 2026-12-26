"""Brute-force demo: recovering a WEAK encryption key.

A real 128-bit AES key (2^128 possibilities) can never be brute-forced.
This demo uses a deliberately small 2-byte key (65,536 possibilities) so
the attack finishes in seconds, to show WHY key length matters.
"""
import time

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

WEAK_KEY_SIZE = 2  # bytes -> 65,536 possible keys. Real AES keys are 16+ bytes.


def expand(short_key: bytes) -> bytes:
    """Stretch a short key to 16 bytes so AES will accept it (weak padding)."""
    return short_key + b"\x00" * (16 - len(short_key))


def encrypt(short_key: bytes, plaintext: str, iv: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(expand(short_key)), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def try_decrypt(short_key: bytes, iv: bytes, ciphertext: bytes):
    try:
        dec = Cipher(algorithms.AES(expand(short_key)), modes.CBC(iv)).decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        data = unpadder.update(padded) + unpadder.finalize()
        # Padding can look valid by chance (~1/256) with a wrong key, so also
        # require the bytes to decode as plain, printable text.
        text = data.decode("ascii")
        if text.isprintable():
            return data
        return None
    except Exception:
        return None  # wrong key: padding or decoding breaks


if __name__ == "__main__":
    import os
    real_key = os.urandom(WEAK_KEY_SIZE)
    iv = os.urandom(16)
    secret_message = "LAUNCH CODE 4471"
    ciphertext = encrypt(real_key, secret_message, iv)

    print(f"Attacker sees only: ciphertext={ciphertext.hex()}, iv={iv.hex()}")
    print(f"Searching all {256**WEAK_KEY_SIZE:,} possible {WEAK_KEY_SIZE}-byte keys...\n")

    start = time.perf_counter()
    found = None
    for i in range(256 ** WEAK_KEY_SIZE):
        guess = i.to_bytes(WEAK_KEY_SIZE, "big")
        result = try_decrypt(guess, iv, ciphertext)
        if result is not None:
            found = (guess, result)
            break
    elapsed = time.perf_counter() - start

    if found:
        guess, result = found
        print(f"KEY FOUND: {guess.hex()}  ->  message: {result.decode()}")
    print(f"Tried up to key {i:,} in {elapsed:.2f} seconds")
    print(f"\nA real 128-bit key has {2**128:,} possibilities.")
    print("At this search speed, brute-forcing it would take far longer than the age of the universe.")
