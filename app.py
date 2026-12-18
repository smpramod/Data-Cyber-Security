"""
app.py
------
Main Flask application for:
"Data Security Approach on Cyber Crime with Web Vulnerability"

Key Responsibilities:
1. Load the pre-trained Naive Bayes pipeline (model.pkl) ONCE at startup.
2. Manage separate user and admin sessions.
3. Classify user messages into one of 6 security categories on send:
   (trafficking, war, threat, crime, violence, other).
4. Provide admin moderation (users, messages + delete, feedback) and
   live Chart.js analytics grouped by category.
"""

import os
from functools import wraps
from pathlib import Path

import joblib
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash

from db import ensure_default_admin, get_db_connection

# ---------------------------------------------------------------------------
# App Configuration & Startup Initialization
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-cybersecurity-secret-key-change-me")

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model.pkl"

# Fixed category order so charts and badges remain consistent
CATEGORIES = ["trafficking", "war", "threat", "crime", "violence", "other"]

# Load the trained TfidfVectorizer + MultinomialNB pipeline once at startup
if MODEL_PATH.exists():
    model_pipeline = joblib.load(MODEL_PATH)
else:
    model_pipeline = None
    print(f"[WARNING] {MODEL_PATH} not found. Run 'python train_model.py' first.")

# Ensure a default admin account exists when the database is ready
ensure_default_admin()


# ---------------------------------------------------------------------------
# Helper Functions & Auth Decorators
# ---------------------------------------------------------------------------
def classify_message(text: str) -> str:
    """
    Predict the security category of a message using the loaded ML pipeline.
    Falls back to 'other' if the model is not loaded or text is empty.
    """
    cleaned = (text or "").strip()
    if not cleaned or model_pipeline is None:
        return "other"
    prediction = model_pipeline.predict([cleaned])[0]
    return str(prediction).lower()


def login_required(view_func):
    """Protect user routes; redirect to /login if no user is in session."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access your dashboard.", "error")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


def admin_required(view_func):
    """Protect admin routes; redirect to /admin/login if no admin is in session."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "admin_id" not in session:
            flash("Admin authentication required.", "error")
            return redirect(url_for("admin_login"))
        return view_func(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_globals():
    """Make active route and category badge helper available to all templates."""
    def badge_class(category: str) -> str:
        cat = (category or "other").lower()
        if cat in ("threat", "violence"):
            return "badge-danger"      # Red
        if cat in ("crime", "trafficking"):
            return "badge-warning"     # Orange
        if cat == "war":
            return "badge-purple"      # Purple
        return "badge-neutral"         # Gray

    return {"badge_class": badge_class}


# ---------------------------------------------------------------------------
# Public & User Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Landing page: redirects logged-in users or renders the login view."""
    if "user_id" in session:
        return redirect(url_for("user_inbox"))
    if "admin_id" in session:
        return redirect(url_for("admin_messages"))
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new user in the `users` table."""
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("All fields are required.", "error")
            return render_template("register.html")

        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)

            # Check if email is already registered
            cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
            if cursor.fetchone():
                flash("An account with that email already exists.", "error")
                return render_template("register.html")

            pw_hash = generate_password_hash(password)
            cursor.execute(
                "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s)",
                (name, email, pw_hash),
            )
            conn.commit()
            flash("Registration successful. You can now sign in.", "success")
            return redirect(url_for("login"))
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user and start a user session."""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
            user = cursor.fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session["user_id"] = user["id"]
                session["user_name"] = user["name"]
                session["user_email"] = user["email"]
                flash(f"Welcome back, {user['name']}.", "success")
                return redirect(url_for("user_inbox"))

            flash("Invalid email or password.", "error")
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("login.html")


@app.route("/logout")
def logout():
    """Clear user session keys and return to landing page."""
    session.pop("user_id", None)
    session.pop("user_name", None)
    session.pop("user_email", None)
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# User Dashboard Routes
# ---------------------------------------------------------------------------
@app.route("/user/compose", methods=["GET", "POST"])
@login_required
def user_compose():
    """Compose a message, classify its text via Naive Bayes, and save to MySQL."""
    if request.method == "POST":
        to_email = request.form.get("to_email", "").strip().lower()
        subject = request.form.get("subject", "").strip()
        chat = request.form.get("chat", "").strip()

        if not to_email or not subject or not chat:
            flash("Recipient, subject, and message text are all required.", "error")
            return render_template("user/compose.html")

        # Run ML classification once on send
        predicted_category = classify_message(chat)

        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO messages (sender, receiver, subject, chat, category)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (session["user_email"], to_email, subject, chat, predicted_category),
            )
            conn.commit()
            flash(f"Message sent and classified as '{predicted_category.upper()}'.", "success")
            return redirect(url_for("user_inbox"))
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("user/compose.html")


@app.route("/user/inbox")
@login_required
def user_inbox():
    """Display messages received by the currently logged-in user."""
    messages = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, sender, receiver, subject, chat, category, created_at
            FROM messages
            WHERE receiver = %s
            ORDER BY created_at DESC
            """,
            (session["user_email"],),
        )
        messages = cursor.fetchall()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return render_template("user/inbox.html", messages=messages)


@app.route("/user/sent")
@login_required
def user_sent():
    """Display messages sent by the currently logged-in user."""
    messages = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, sender, receiver, subject, chat, category, created_at
            FROM messages
            WHERE sender = %s
            ORDER BY created_at DESC
            """,
            (session["user_email"],),
        )
        messages = cursor.fetchall()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return render_template("user/sent.html", messages=messages)


@app.route("/user/update_details", methods=["GET", "POST"])
@login_required
def user_update_details():
    """Allow the logged-in user to update their display name or password."""
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        new_password = request.form.get("new_password", "")

        if not name:
            flash("Name cannot be empty.", "error")
            return render_template("user/update_details.html")

        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            if new_password:
                pw_hash = generate_password_hash(new_password)
                cursor.execute(
                    "UPDATE users SET name = %s, password_hash = %s WHERE id = %s",
                    (name, pw_hash, session["user_id"]),
                )
            else:
                cursor.execute(
                    "UPDATE users SET name = %s WHERE id = %s",
                    (name, session["user_id"]),
                )
            conn.commit()
            session["user_name"] = name
            flash("Profile details updated.", "success")
            return redirect(url_for("user_update_details"))
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("user/update_details.html")


@app.route("/user/feedback", methods=["GET", "POST"])
@login_required
def user_feedback():
    """Submit user feedback to the `feedback` table."""
    if request.method == "POST":
        rating = request.form.get("rating", "5")
        comments = request.form.get("comments", "").strip()

        if not comments:
            flash("Please enter your feedback comments.", "error")
            return render_template("user/feedback.html")

        try:
            rating_val = max(1, min(5, int(rating)))
        except ValueError:
            rating_val = 5

        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO feedback (user_name, user_email, rating, comments)
                VALUES (%s, %s, %s, %s)
                """,
                (session["user_name"], session["user_email"], rating_val, comments),
            )
            conn.commit()
            flash("Thank you! Your feedback has been submitted.", "success")
            return redirect(url_for("user_feedback"))
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("user/feedback.html")


# ---------------------------------------------------------------------------
# Admin Authentication & Moderation Routes
# ---------------------------------------------------------------------------
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Separate admin authentication against the `admin` table."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = None
        cursor = None
        try:
            ensure_default_admin()
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM admin WHERE username = %s", (username,))
            admin = cursor.fetchone()

            if admin and check_password_hash(admin["password_hash"], password):
                session["admin_id"] = admin["id"]
                session["admin_username"] = admin["username"]
                flash("Admin session authenticated.", "success")
                return redirect(url_for("admin_messages"))

            flash("Invalid admin credentials.", "error")
        except Error as exc:
            flash(f"Database error: {exc}", "error")
        finally:
            if cursor:
                cursor.close()
            if conn and conn.is_connected():
                conn.close()

    return render_template("admin/login.html")


@app.route("/admin/logout")
def admin_logout():
    """Clear admin session keys."""
    session.pop("admin_id", None)
    session.pop("admin_username", None)
    flash("Admin signed out.", "success")
    return redirect(url_for("admin_login"))


@app.route("/admin/users")
@admin_required
def admin_users():
    """List all registered users."""
    users = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, name, email, created_at FROM users ORDER BY created_at DESC"
        )
        users = cursor.fetchall()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return render_template("admin/users.html", users=users)


@app.route("/admin/messages")
@admin_required
def admin_messages():
    """Moderation table showing ALL messages across all users with delete controls."""
    messages = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, sender, receiver, subject, chat, category, created_at
            FROM messages
            ORDER BY created_at DESC
            """
        )
        messages = cursor.fetchall()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return render_template("admin/messages.html", messages=messages)


@app.route("/admin/messages/delete/<int:msg_id>", methods=["POST"])
@admin_required
def admin_delete_message(msg_id: int):
    """Delete a flagged or unwanted message by ID."""
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM messages WHERE id = %s", (msg_id,))
        conn.commit()
        flash(f"Message #{msg_id} deleted.", "success")
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return redirect(url_for("admin_messages"))


def _fetch_category_counts() -> dict:
    """Query live message counts grouped by category from MySQL."""
    counts = {cat: 0 for cat in CATEGORIES}
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT category, COUNT(*) AS total FROM messages GROUP BY category"
        )
        for row in cursor.fetchall():
            cat = (row["category"] or "other").lower()
            if cat in counts:
                counts[cat] = row["total"]
            else:
                counts["other"] += row["total"]
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()
    return counts


@app.route("/admin/charts")
@admin_required
def admin_charts():
    """Render live Chart.js analytics (Bar, Pie, Column) of message categories."""
    counts = {}
    try:
        counts = _fetch_category_counts()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
        counts = {cat: 0 for cat in CATEGORIES}

    labels = [cat.capitalize() for cat in CATEGORIES]
    values = [counts[cat] for cat in CATEGORIES]
    return render_template("admin/charts.html", labels=labels, values=values)


@app.route("/api/admin/category-stats")
@admin_required
def api_admin_category_stats():
    """JSON API endpoint returning live category counts for Chart.js polling/refresh."""
    try:
        counts = _fetch_category_counts()
        return jsonify(
            {
                "labels": [cat.capitalize() for cat in CATEGORIES],
                "counts": [counts[cat] for cat in CATEGORIES],
            }
        )
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/admin/feedback")
@admin_required
def admin_feedback():
    """Display all user feedback entries."""
    feedback_list = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT id, user_name, user_email, rating, comments, created_at
            FROM feedback
            ORDER BY created_at DESC
            """
        )
        feedback_list = cursor.fetchall()
    except Error as exc:
        flash(f"Database error: {exc}", "error")
    finally:
        if cursor:
            cursor.close()
        if conn and conn.is_connected():
            conn.close()

    return render_template("admin/feedback.html", feedback_list=feedback_list)


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)

