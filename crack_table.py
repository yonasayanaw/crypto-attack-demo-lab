
import sqlite3
import time

from hashing import verify_password

WORDLIST = ["123456", "password", "qwerty", "letmein", "welcome", "admin",
            "iloveyou", "sunshine123", "monkey", "dragon", "football", "abc123"]

con = sqlite3.connect("lab.db")
con.row_factory = sqlite3.Row
for u in con.execute("SELECT * FROM users"):
    start = time.perf_counter()
    found = next((w for w in WORDLIST if verify_password(
        u["algorithm"], w, u["salt"], u["password_hash"])), None)
    secs = time.perf_counter() - start
    result = f"CRACKED: {found}" if found else "not in wordlist"
    print(f"{u['username']:<12} {u['algorithm']:<12} {result:<24} {secs:.3f}s")
