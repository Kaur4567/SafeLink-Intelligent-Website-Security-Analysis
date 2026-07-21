from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "safelink_secret_key"


# ==========================
# Create Database
# ==========================

def create_database():

    connection = sqlite3.connect("safelink.db")
    cursor = connection.cursor()

    # Users Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(

        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT

    )
    """)

    # History Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS history(

        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        website TEXT,
        score INTEGER,
        status TEXT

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
# Register
# ==========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form["name"]
        email = request.form["email"]
        password = generate_password_hash(
            request.form["password"]
        )

        connection = sqlite3.connect("safelink.db")
        cursor = connection.cursor()

        try:

            cursor.execute(
                "INSERT INTO users(name, email, password) VALUES(?, ?, ?)",
                (name, email, password)
            )

            connection.commit()

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            return "Email Already Exists"

        finally:

            connection.close()

    return render_template("register.html")


# ==========================
# Login
# ==========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        connection = sqlite3.connect("safelink.db")
        cursor = connection.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        )

        user = cursor.fetchone()

        connection.close()

        if user:

            if check_password_hash(user[3], password):

                session["user"] = user[1]

                return redirect(url_for("dashboard"))

            else:

                return "Wrong Password"

        else:

            return "Invalid Email"

    return render_template("login.html")


# ==========================
# Dashboard
# ==========================
@app.route("/dashboard")
def dashboard():

    if "user" not in session:

        return redirect(url_for("login"))

    connection = sqlite3.connect("safelink.db")
    cursor = connection.cursor()

    username = session["user"]

    # Total Scans
    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=?",
        (username,)
    )

    total_scans = cursor.fetchone()[0]

    # Safe Websites
    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (username, "Safe")
    )

    safe_websites = cursor.fetchone()[0]

    # Medium Risk
    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (username, "Medium Risk")
    )

    medium_risk = cursor.fetchone()[0]

    # High Risk
    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (username, "High Risk")
    )

    high_risk = cursor.fetchone()[0]

    connection.close()

    return render_template(
        "dashboard.html",
        name=username,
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

    if "user" not in session:

        return redirect(url_for("login"))

    if request.method == "POST":

        url = request.form["url"]

        score = 0
        reasons = []

        # HTTPS Check
        if not url.startswith("https://"):

            score += 40

            reasons.append(
                "HTTPS Not Found"
            )

        # URL Length Check
        if len(url) > 30:

            score += 10

            reasons.append(
                "Long URL"
            )

        # @ Symbol Check
        if "@" in url:

            score += 15

            reasons.append(
                "@ Symbol Found"
            )

        # Double Slash Check
        if "//" in url[8:]:

            score += 10

            reasons.append(
                "Double Slash Found"
            )

        # Hyphen Check
        if "-" in url:

            score += 5

            reasons.append(
                "Hyphen Found"
            )

        # Suspicious Keywords
        keywords = [
            "login",
            "verify",
            "secure",
            "bank",
            "update",
            "gift",
            "free"
        ]

        for word in keywords:

            if word in url.lower():

                score += 5

                reasons.append(
                    f"Keyword Found: {word}"
                )

        # Risk Status
        if score <= 20:

            status = "Safe"

        elif score <= 50:

            status = "Medium Risk"

        else:

            status = "High Risk"

        # ==========================
        # Save Scan History
        # ==========================

        connection = sqlite3.connect("safelink.db")
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO history
            (username, website, score, status)
            VALUES (?, ?, ?, ?)
            """,
            (
                session["user"],
                url,
                score,
                status
            )
        )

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
# History
# ==========================

@app.route("/history")
def history():

    if "user" not in session:

        return redirect(url_for("login"))

    connection = sqlite3.connect("safelink.db")
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT website, score, status
        FROM history
        WHERE username=?
        """,
        (session["user"],)
    )

    records = cursor.fetchall()

    connection.close()

    return render_template(
        "history.html",
        records=records
    )

# ==========================
# Profile
# ==========================
@app.route("/profile")
def profile():

    if "user" not in session:
        return redirect(url_for("login"))

    connection = sqlite3.connect("safelink.db")
    cursor = connection.cursor()

    cursor.execute(
        "SELECT name, email FROM users WHERE name=?",
        (session["user"],)
    )

    user = cursor.fetchone()

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=?",
        (session["user"],)
    )

    total_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (session["user"], "Safe")
    )

    safe_scans = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (session["user"], "Medium Risk")
    )

    medium_risk = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM history WHERE username=? AND status=?",
        (session["user"], "High Risk")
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

    session.pop("user", None)

    return redirect(url_for("login"))


# ==========================
# Run App
# ==========================

if __name__ == "__main__":

    create_database()

    app.run(debug=True)