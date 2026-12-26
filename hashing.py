"""Password storage methods for the lab, from weakest to strongest."""
import bcrypt
import hashlib
import hmac
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

ph = PasswordHasher()  # defaults to Argon2id

MODES = {
    "md5": "MD5, no salt (broken, never use)",
    "sha256": "SHA-256, no salt (fast, weak for passwords)",
    "sha256_salt": "SHA-256 + random salt",
    "pbkdf2": "PBKDF2-SHA256 + salt (slow on purpose)",
    "bcrypt": "bcrypt (salt built in, slow on purpose)",
    "argon2id": "Argon2id (modern standard, salt built in, memory-hard)",
}
PBKDF2_ROUNDS = 600_000


def hash_password(mode, password):
    """Return (salt, password_hash) as text, ready for the database."""
    pw = password.encode()
    if mode == "md5":
        return "", hashlib.md5(pw).hexdigest()
    if mode == "sha256":
        return "", hashlib.sha256(pw).hexdigest()
    if mode == "sha256_salt":
        salt = secrets.token_hex(8)
        return salt, hashlib.sha256(salt.encode() + pw).hexdigest()
    if mode == "pbkdf2":
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", pw, salt.encode(), PBKDF2_ROUNDS)
        return salt, h.hex()
    if mode == "bcrypt":
        return "(inside hash)", bcrypt.hashpw(pw, bcrypt.gensalt()).decode()
    if mode == "argon2id":
        return "(inside hash)", ph.hash(password)
    raise ValueError("unknown mode")
    


def verify_password(mode, password, salt, stored):
    """Hash the attempt the same way and compare with the stored value."""
    pw = password.encode()
    if mode == "argon2id":
        try:
            return ph.verify(stored, password)
        except (VerificationError, InvalidHashError):
            return False
    if mode == "bcrypt":
        return bcrypt.checkpw(pw, stored.encode())
    if mode == "md5":
        attempt = hashlib.md5(pw).hexdigest()
    elif mode == "sha256":
        attempt = hashlib.sha256(pw).hexdigest()
    elif mode == "sha256_salt":
        attempt = hashlib.sha256(salt.encode() + pw).hexdigest()
    elif mode == "pbkdf2":
        attempt = hashlib.pbkdf2_hmac(
            "sha256", pw, salt.encode(), PBKDF2_ROUNDS).hex()
    else:
        return False
    return hmac.compare_digest(attempt, stored)
