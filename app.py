
from flask import (
    Flask, request, redirect, session,
    render_template_string, url_for
)
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)

# Development secret key - replace before deployment
app.secret_key = "change-this-development-key"

# CSRF protection
csrf = CSRFProtect(app)

# Security headers
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    return response


# Database
def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


def create_table():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


# Shared page design
PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} | SecureWeb</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}">
</head>
<body>
    <nav class="navbar">
        <div class="container brand">Secure<span>Web.</span></div>
    </nav>

    {% if page == "home" %}
    <main class="container hero">
        <span class="tag">WEB APPLICATION SECURITY</span>
        {% if username %}
            <h1>Welcome back, {{ username }}.</h1>
            <p>You are successfully logged in to SecureWeb.</p>
            <a class="button" href="{{ url_for('logout') }}">Logout</a>
        {% else %}
            <h1>Security starts with a stronger foundation.</h1>
            <p>
                Explore SecureWeb, a demonstration web application
                built to study authentication, data protection
                and modern web security practices.
            </p>
            <a class="button" href="{{ url_for('register') }}">Get Started</a>
            <a class="button secondary" href="{{ url_for('login') }}">Sign In</a>
        {% endif %}
    </main>

    {% else %}
    <main class="card">
        <span class="tag">SECUREWEB ACCOUNT</span>
        <h1>{{ title }}</h1>
        <p>{{ message }}</p>

        {% if alert %}
            <p class="message">{{ alert }}</p>
        {% endif %}

        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Username</label>
            <input name="username" placeholder="Enter username" required>

            <label>Password</label>
            <input name="password" type="password"
                   placeholder="Enter password"
                   {% if page == "register" %}minlength="8"{% endif %}
                   required>

            <button type="submit">{{ title }}</button>
        </form>

        {% if page == "login" %}
            <p class="bottom-text">Don't have an account?
                <a href="{{ url_for('register') }}">Register</a>
            </p>
        {% else %}
            <p class="bottom-text">Already registered?
                <a href="{{ url_for('login') }}">Login</a>
            </p>
        {% endif %}
    </main>
    {% endif %}
</body>
</html>
"""


# Homepage
@app.route("/")
def home():
    return render_template_string(
        PAGE,
        title="Home",
        page="home",
        username=session.get("username")
    )


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():
    alert = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or len(password) < 8:
            alert = "Enter a username and password of at least 8 characters."
        else:
            conn = get_db()
            try:
                hashed_password = generate_password_hash(password)
                conn.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, hashed_password)
                )
                conn.commit()
                conn.close()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                alert = "Username already exists."
            finally:
                conn.close()

    return render_template_string(
        PAGE,
        title="Create Account",
        page="register",
        message="Create your SecureWeb account.",
        alert=alert
    )


# Login
@app.route("/login", methods=["GET", "POST"])
def login():
    alert = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["username"] = user["username"]
            return redirect(url_for("home"))
        else:
            alert = "Invalid username or password."

    return render_template_string(
        PAGE,
        title="Sign In",
        page="login",
        message="Welcome back. Please sign in.",
        alert=alert
    )


# Logout
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    create_table()
    app.run(debug=False)
