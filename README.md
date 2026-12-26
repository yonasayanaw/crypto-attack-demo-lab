# Crypto Attack Demo Lab

A set of small, working demos built for a university cybersecurity course,
to show hands-on, not just on slides, how password hashing and encryption
actually work, and how each one gets attacked in practice.

Built around a Flask signup/login app backed by SQLite, plus standalone
scripts for encryption, brute-force attacks, and ECB pattern leaks. Every
demo is meant to be run, broken, and inspected during class.

**This project intentionally includes weak algorithms (MD5, tiny keys,
unsalted hashes) for teaching purposes. Do not use any part of this in a
real application.**

Developed for the Fundamentals of Cyber Security course, Department of
Cybersecurity, Faculty of Computing, Bahir Dar Institute of Technology.

\---

## What's in this repo

|File|Purpose|
|-|-|
|`app.py`|Flask backend: signup, login, and a database-table viewer|
|`hashing.py`|Six password-storage methods: MD5, SHA-256, SHA-256+salt, PBKDF2, bcrypt, Argon2id|
|`templates/`|The signup, login, and table-viewer pages|
|`crack\_table.py`|Dictionary attack against your own `lab.db`|
|`crypto\_demo.py`|AES encryption and decryption|
|`bruteforce\_key.py`|Brute-force attack on a deliberately weak key|
|`ecb\_pattern\_demo.py`|Shows why ECB mode leaks patterns, vs. CBC|
|`requirements.txt`|Exact Python packages needed|

## Setup

Requires **Python 3.13 or 3.14** (3.15 may not yet have ready-made builds
of some packages).

```bash
git clone https://github.com/yonasayanaw/crypto-attack-demo-lab.git
cd crypto-attack-demo-lab

python -m venv .venv
.venv\\Scripts\\activate          # Windows
source .venv/bin/activate       # Mac/Linux

pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000

If `.venv\\Scripts\\activate` is blocked on Windows with a script-execution
error, run this once:

```
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Lab walkthrough

1. **Hashing basics.** Sign up two users with the *same* password using
`md5` or `sha256` (no salt). Open **Database table** — the hashes are
identical. Repeat with `sha256\_salt`, `bcrypt`, or `argon2id` — now
they differ.
2. **Verification.** Use **Log in** to see a password checked against its
stored hash, with no decryption step involved.
3. **Cracking.** Run:

```
   python crack\_demo.py
   ```

   Compares how fast each storage method falls to a small dictionary
attack.

4. **Encryption.** Run:

```
   python crypto\_demo.py
   ```

   Shows AES encrypting and decrypting a message, and a wrong key failing
loudly instead of silently returning garbage.

5. **Weak key attack.** Run:

```
   python bruteforce\_key\_demo.py
   ```

   Brute-forces a deliberately tiny 2-byte key in under a second, then
prints how large a real 128-bit keyspace is by comparison.

6. **ECB pattern leak.** Run:

```
   python ecb\_pattern\_demo.py
   ```

   Encrypts a repetitive "picture" and shows the pattern still visible in
ECB mode, gone in CBC mode.

Reset between sessions by stopping the app and deleting `lab.db`:

```
del lab.db      # Windows
rm lab.db       # Mac/Linux
```

## License

MIT — see [LICENSE](LICENSE). Free to use, adapt, and reuse for teaching.

