import os
import shutil
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from flask import (
    Flask, abort, flash, redirect, render_template, request,
    send_from_directory, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import make_server
from werkzeug.utils import secure_filename

import db
import config


BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
ALLOWED_FOLDERS = {"admin", "staff", "public"}
ROLE_FOLDERS = {
    "admin": {"admin", "staff", "public"},
    "staff": {"staff", "public"},
    "guest": {"public"},
}
MAX_UPLOAD_BYTES = 50 * 1024 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["SECRET_KEY"] = os.environ.get(
    "SHOPSHARE_SECRET", "shopshare-local-development-key"
)
_monitor_thread = None
_monitor_thread_lock = threading.Lock()
_redirect_thread = None
_redirect_server = None


def monitor_targets():
    return {
        "File server": (config.MONITOR_HOST, config.FILE_SERVER_PORT),
        "ShopShare app": (config.MONITOR_HOST, config.HTTPS_PORT),
    }


def check_tcp_port(host, port):
    try:
        with socket.create_connection(
            (host, port), timeout=config.MONITOR_CONNECT_TIMEOUT_SECONDS
        ):
            return "up"
    except OSError:
        return "down"


def run_monitor_check():
    timestamp = utc_now()
    for target, (host, port) in monitor_targets().items():
        db.add_monitor_check(timestamp, target, check_tcp_port(host, port))


def monitor_worker():
    while True:
        started = time.monotonic()
        run_monitor_check()
        remaining = config.MONITOR_INTERVAL_SECONDS - (time.monotonic() - started)
        time.sleep(max(0, remaining))


def start_monitor_thread():
    global _monitor_thread
    with _monitor_thread_lock:
        if _monitor_thread and _monitor_thread.is_alive():
            return
        _monitor_thread = threading.Thread(
            target=monitor_worker, name="shopshare-monitor", daemon=True
        )
        _monitor_thread.start()


def redirect_to_https(path=""):
    host = urlsplit(f"//{request.host}").hostname
    if not host:
        abort(400)
    if host.lower() not in {config.SHOPSHARE_HOSTNAME, "localhost"}:
        try:
            address = ip_address(host)
        except ValueError:
            abort(400)
        if not (address.is_private or address.is_loopback):
            abort(400)

    requested_path = request.full_path
    if requested_path.endswith("?"):
        requested_path = requested_path[:-1]
    return redirect(
        f"https://{host}:{config.HTTPS_PORT}{requested_path}",
        code=308,
    )


redirect_app = Flask("shopshare_http_redirect")


@redirect_app.route(
    "/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
)
@redirect_app.route(
    "/<path:path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
)
def http_redirect(path):
    return redirect_to_https(path)


def start_http_redirect_server():
    global _redirect_server, _redirect_thread
    if _redirect_thread and _redirect_thread.is_alive():
        return
    _redirect_server = make_server(config.HTTP_HOST, config.HTTP_PORT, redirect_app)
    _redirect_thread = threading.Thread(
        target=_redirect_server.serve_forever,
        name="shopshare-http-redirect",
        daemon=True,
    )
    _redirect_thread.start()


def format_bytes(size):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} {unit}"
        size /= 1024


@app.before_request
def initialize_database():
    db.init_db()


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db.get_user_by_id(user_id)


@app.context_processor
def provide_template_user():
    return {"current_user": current_user}


def login_required(view):
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped


def role_required(role):
    def decorator(view):
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user or user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        wrapped.__name__ = view.__name__
        return wrapped
    return decorator


def can_access_folder(role, folder):
    return folder in ROLE_FOLDERS.get(role, set())


def client_ip():
    return request.remote_addr or "unknown"


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit(action, detail="", username=None):
    user = current_user()
    audit_username = username or (user["username"] if user else "anonymous")
    db.add_audit(audit_username, action, detail, client_ip())


def safe_folder_path(folder):
    if folder not in ALLOWED_FOLDERS:
        abort(404)

    user = current_user()
    if not user or not can_access_folder(user["role"], folder):
        abort(403)

    base = (STORAGE_DIR / folder).resolve()
    base.mkdir(parents=True, exist_ok=True)
    if base.parent.resolve() != STORAGE_DIR.resolve():
        abort(403)
    return base


@app.route("/", methods=["GET"])
@login_required
def index():
    user = current_user()
    folder = {
        "admin": "admin",
        "staff": "staff",
        "guest": "public",
    }[user["role"]]
    return redirect(url_for("browse", folder=folder))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.get_user_by_username(username)
        now = datetime.now(timezone.utc)

        if user:
            if user["locked_until"]:
                locked_until = datetime.fromisoformat(user["locked_until"])
                if locked_until > now:
                    audit("failed_login", "Account locked", username)
                    flash("Account is temporarily locked. Try again later.", "error")
                    return render_template("login.html")

            if check_password_hash(user["password_hash"], password):
                db.reset_failed_attempts(user["id"])
                session.clear()
                session["user_id"] = user["id"]
                audit("login", "Successful login", username)
                return redirect(url_for("index"))

            attempts = user["failed_attempts"] + 1
            locked_until = None
            if attempts >= 5:
                locked_until = (now + timedelta(minutes=5)).isoformat(timespec="seconds")
                detail = "Account locked after 5 failed attempts"
            else:
                detail = f"Invalid password ({attempts}/5 attempts)"
            db.set_failed_attempts(user["id"], attempts, locked_until)
            audit("failed_login", detail, username)
        else:
            audit("failed_login", "Unknown username", username)

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/browse/<folder>")
@login_required
def browse(folder):
    base = safe_folder_path(folder)
    files = []
    for item in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if item.is_file():
            files.append({
                "name": item.name,
                "size": item.stat().st_size,
            })
    return render_template("portal.html", folder=folder, files=files)


@app.route("/upload/<folder>", methods=["POST"])
@login_required
def upload(folder):
    base = safe_folder_path(folder)
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("browse", folder=folder))

    filename = secure_filename(uploaded.filename)
    if not filename:
        flash("Invalid filename.", "error")
        return redirect(url_for("browse", folder=folder))

    destination = (base / filename).resolve()
    if destination.parent != base or not str(destination).startswith(str(base)):
        abort(403)

    uploaded.save(destination)
    audit("upload", f"{folder}/{filename}")
    flash(f"Uploaded {filename}.", "success")
    return redirect(url_for("browse", folder=folder))


@app.route("/download/<folder>/<path:filename>")
@login_required
def download(folder, filename):
    base = safe_folder_path(folder)
    filename = secure_filename(filename)
    if not filename:
        abort(404)
    target = (base / filename).resolve()
    if target.parent != base or not target.is_file():
        abort(404)
    audit("download", f"{folder}/{filename}")
    return send_from_directory(base, filename, as_attachment=True)


@app.route("/delete/<folder>/<path:filename>", methods=["POST"])
@login_required
def delete(folder, filename):
    base = safe_folder_path(folder)
    filename = secure_filename(filename)
    if not filename:
        abort(404)
    target = (base / filename).resolve()
    if target.parent != base or not target.is_file():
        abort(404)
    target.unlink()
    audit("delete", f"{folder}/{filename}")
    flash(f"Deleted {filename}.", "success")
    return redirect(url_for("browse", folder=folder))


@app.route("/users", methods=["GET", "POST"])
@login_required
@role_required("admin")
def users():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "create":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "")
            if not username or len(password) < 8 or role not in {"admin", "staff", "guest"}:
                flash("A username, password of at least 8 characters, and valid role are required.", "error")
            elif db.get_user_by_username(username):
                flash("That username already exists.", "error")
            else:
                db.create_user(username, generate_password_hash(password), role)
                audit("user_change", f"Created user {username} with role {role}")
                flash(f"Created {username}.", "success")

        elif action == "edit":
            user_id = request.form.get("user_id")
            role = request.form.get("role", "")
            password = request.form.get("password", "")
            user = db.get_user_by_id(user_id)
            if not user:
                abort(404)
            if role not in {"admin", "staff", "guest"}:
                flash("Invalid role.", "error")
            elif password and len(password) < 8:
                flash("Passwords must be at least 8 characters.", "error")
            else:
                password_hash = generate_password_hash(password) if password else None
                db.update_user(user["id"], role, password_hash)
                detail = f"Edited user {user['username']}; role={role}"
                if password:
                    detail += "; password changed"
                audit("user_change", detail)
                flash(f"Updated {user['username']}.", "success")

        elif action == "delete":
            user_id = request.form.get("user_id")
            user = db.get_user_by_id(user_id)
            if not user:
                abort(404)
            if user["id"] == current_user()["id"]:
                flash("You cannot delete your own account.", "error")
            else:
                db.delete_user(user["id"])
                audit("user_change", f"Deleted user {user['username']}")
                flash(f"Deleted {user['username']}.", "success")

        return redirect(url_for("users"))

    return render_template("users.html", users=db.list_users())


@app.route("/audit")
@login_required
@role_required("admin")
def audit_page():
    return render_template("audit.html", entries=db.list_audit())


@app.route("/monitor")
@login_required
@role_required("admin")
def monitor():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(hours=24)).isoformat(timespec="seconds")
    targets = monitor_targets()
    latest = db.get_latest_monitor_statuses()
    uptime = db.get_monitor_uptime(since)

    folder_counts = {}
    storage_size = 0
    for folder in sorted(ALLOWED_FOLDERS):
        folder_path = STORAGE_DIR / folder
        folder_path.mkdir(parents=True, exist_ok=True)
        files = [item for item in folder_path.iterdir() if item.is_file()]
        folder_counts[folder] = len(files)
        storage_size += sum(item.stat().st_size for item in files)

    statuses = [
        {
            "name": target,
            "host": host,
            "port": port,
            "status": latest.get(target, "unknown"),
            "uptime": uptime.get(target, 0),
        }
        for target, (host, port) in targets.items()
    ]
    return render_template(
        "monitor.html",
        statuses=statuses,
        checks=db.list_monitor_checks(20),
        folder_counts=folder_counts,
        storage_size=format_bytes(storage_size),
    )


@app.errorhandler(413)
def upload_too_large(error):
    flash("File exceeds the 50 MB upload limit.", "error")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="That page or file could not be found."), 404


if __name__ == "__main__":
    certificate = BASE_DIR / config.CERT_FILE
    private_key = BASE_DIR / config.KEY_FILE
    if not certificate.is_file() or not private_key.is_file():
        raise SystemExit("TLS files missing; run ./make_cert.sh [LAN_IP] first.")

    for folder in ALLOWED_FOLDERS:
        (STORAGE_DIR / folder).mkdir(parents=True, exist_ok=True)
    db.init_db()
    start_monitor_thread()
    start_http_redirect_server()
    app.run(
        host=config.FLASK_HOST,
        port=config.HTTPS_PORT,
        ssl_context=(str(certificate), str(private_key)),
        debug=False,
    )
