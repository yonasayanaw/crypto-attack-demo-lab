"""Hashing lab: signup, login and a table viewer. FOR CLASSROOM USE ONLY."""
import secrets
import sqlite3

from flask import Flask, flash, g, redirect, render_template, request, url_for

from hashing import MODES, hash_password, verify_password

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
DB = "lab.db"


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            algorithm TEXT NOT NULL,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL)""")
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


@app.route("/")
def home():
    return redirect(url_for("signup"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        mode = request.form["mode"]
        if not username or not password or mode not in MODES:
            flash("Fill in every field.")
        else:
            salt, hashed = hash_password(mode, password)
            try:
                db().execute(
                    "INSERT INTO users (username, algorithm, salt, password_hash)"
                    " VALUES (?, ?, ?, ?)", (username, mode, salt, hashed))
                db().commit()
                flash(f"Account '{username}' created. Look at the table!")
                return redirect(url_for("users"))
            except sqlite3.IntegrityError:
                flash("That username is taken.")
    return render_template("signup.html", modes=MODES)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username = ?",
                           (request.form["username"],)).fetchone()
        ok = row and verify_password(row["algorithm"], request.form["password"],
                                     row["salt"], row["password_hash"])
        flash("Login successful." if ok else "Wrong username or password.")
    return render_template("login.html")


@app.route("/users")
def users():
    """Lab view of the database table. Never expose this in a real app."""
    rows = db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("users.html", rows=rows)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
