from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import ipaddress
from urllib.parse import urlparse
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "safelink_secret_key_change_this"

DATABASE = str(Path(__file__).resolve().parent / "safelink.db")


def get_connection():
    return sqlite3.connect(DATABASE)


# ==========================
# Database Setup
# ==========================

def create_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    cursor.execute("PRAGMA table_info(history)")
    columns = {row[1] for row in cursor.fetchall()}

    required_columns = {
        "id", "username", "website", "score", "status"
    }

    if columns and not required_columns.issubset(columns):
        old_table = "history_legacy"
        count = 1

        while True:
            cursor.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name=?",
                (old_table,)
            )

            if cursor.fetchone() is None:
                break

            count += 1
            old_table = f"history_legacy_{count}"

        cursor.execute(
            f"ALTER TABLE history RENAME TO {old_table}"
        )

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            website TEXT NOT NULL,
            score INTEGER NOT NULL,
            status TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


# ==========================
# Home
# ==========================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================
# About
# ==========================

@app.route("/about")
def about():
    return render_template("about.html")


# ==========================
# Contact
# ==========================

@app.route("/contact")
def contact():
    return render_template("contact.html")


# ==========================
# Register / Sign Up
# ==========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm_password:
            return render_template(
                "register.html",
                error="Please fill in all fields."
            )

        if password != confirm_password:
            return render_template(
                "register.html",
                error="Passwords do not match."
            )

        if len(password) < 8:
            return render_template(
                "register.html",
                error="Password must contain at least 8 characters."
            )

        hashed_password = generate_password_hash(password)

        connection = get_connection()
        cursor = connection.cursor()

        try:
            cursor.execute("""
                INSERT INTO users (name, email, password)
                VALUES (?, ?, ?)
            """, (name, email, hashed_password))

            connection.commit()

        except sqlite3.IntegrityError:
            connection.close()

            return render_template(
                "register.html",
                error="Email already registered. Please log in."
            )

        connection.close()

        return redirect(url_for("login"))

    return render_template("register.html")


# ==========================
# Login
# ==========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, name, email, password
            FROM users
            WHERE LOWER(TRIM(email)) = ?
        """, (email,))

        user = cursor.fetchone()
        connection.close()

        if user and check_password_hash(user[3], password):
            session.clear()
            session["user_id"] = user[0]
            session["user"] = user[1]
            session["email"] = user[2].strip().lower()

            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            error="Invalid email or password. Please sign up first if you do not have an account."
        )

    return render_template("login.html")


# ==========================
# Dashboard
# ==========================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    email = session["email"]

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ?",
        (email,)
    )
    total_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "Safe")
    )
    safe_websites = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "Medium Risk")
    )
    medium_risk = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "High Risk")
    )
    high_risk = cursor.fetchone()[0]

    connection.close()

    return render_template(
        "dashboard.html",
        name=session["user"],
        total_scans=total_scans,
        safe_websites=safe_websites,
        medium_risk=medium_risk,
        high_risk=high_risk
    )


# ==========================
# Website Scanner
# ==========================

@app.route("/scanner", methods=["GET", "POST"])
def scanner():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        parsed_url = urlparse(url)

        if (
            parsed_url.scheme not in ("http", "https")
            or not parsed_url.hostname
        ):
            return render_template(
                "scanner.html",
                error="Enter a valid URL starting with http:// or https://"
            )

        score = 0
        reasons = []
        lower_url = url.lower()

        # HTTPS Check
        if parsed_url.scheme != "https":
            score += 40
            reasons.append("HTTPS Not Found")

        # IP Address Check
        try:
            ipaddress.ip_address(parsed_url.hostname)
            score += 20
            reasons.append("IP Address Used Instead of Domain Name")
        except ValueError:
            pass

        # URL Length Check
        if len(url) > 30:
            score += 10
            reasons.append("Long URL")

        # @ Symbol Check
        if "@" in url:
            score += 15
            reasons.append("@ Symbol Found")

        # Double Slash Check
        if "//" in url.split("://", 1)[1]:
            score += 10
            reasons.append("Double Slash Found")

        # Hyphen Check
        if "-" in parsed_url.hostname:
            score += 5
            reasons.append("Hyphen Found in Domain")

        # Too Many Dots Check
        if parsed_url.hostname.count(".") > 3:
            score += 5
            reasons.append("Too Many Dots in Domain")

        # Suspicious Keywords
        keywords = [
            "login", "verify", "secure", "bank",
            "update", "gift", "free"
        ]

        for word in keywords:
            if word in lower_url:
                score += 5
                reasons.append(f"Keyword Found: {word}")

        score = min(score, 100)

        # Risk Status
        if score <= 20:
            status = "Safe"
        elif score <= 50:
            status = "Medium Risk"
        else:
            status = "High Risk"

        # Save Scan History
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO history (username, website, score, status)
            VALUES (?, ?, ?, ?)
        """, (session["email"], url, score, status))

        connection.commit()
        connection.close()

        return render_template(
            "scanner.html",
            url=url,
            score=score,
            status=status,
            reasons=reasons
        )

    return render_template("scanner.html")


# ==========================
# Scan History
# ==========================

@app.route("/history")
def history():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT website, score, status
        FROM history
        WHERE username = ?
        ORDER BY id DESC
    """, (session["email"],))

    records = cursor.fetchall()
    connection.close()

    return render_template("history.html", records=records)


# ==========================
# User Profile
# ==========================

@app.route("/profile")
def profile():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT name, email FROM users WHERE id = ?",
        (session["user_id"],)
    )
    user = cursor.fetchone()

    email = session["email"]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ?",
        (email,)
    )
    total_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "Safe")
    )
    safe_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "Medium Risk")
    )
    medium_risk = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username = ? AND status = ?",
        (email, "High Risk")
    )
    high_risk = cursor.fetchone()[0]

    connection.close()

    return render_template(
        "profile.html",
        user=user,
        total_scans=total_scans,
        safe_scans=safe_scans,
        medium_risk=medium_risk,
        high_risk=high_risk
    )


# ==========================
# Logout
# ==========================

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ==========================
# Run App
# ==========================

if __name__ == "__main__":
    create_database()
    app.run(debug=True)