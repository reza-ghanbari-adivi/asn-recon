"""Authentication, registration, sessions and account self-service."""

from __future__ import annotations

import functools
import re
import secrets
from datetime import datetime, timedelta

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import db

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD = 10
MAX_PASSWORD = 128
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 5

_DUMMY_HASH = generate_password_hash("not-a-real-account-password-1")


def client_ip() -> str:
    return request.remote_addr or ""


def _new_csrf() -> str:
    return secrets.token_urlsafe(32)


def password_problem(password: str, confirm: str | None = None) -> str | None:
    password = password or ""
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters long."
    if len(password) > MAX_PASSWORD:
        return f"Password must be at most {MAX_PASSWORD} characters long."
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        return "Password must contain at least one letter and one number."
    if password.strip() != password:
        return "Password must not start or end with spaces."
    if confirm is not None and password != confirm:
        return "The two passwords do not match."
    return None


def validate_registration(username: str, email: str, password: str,
                          confirm: str) -> list[str]:
    errors = []
    username = (username or "").strip()
    email = (email or "").strip().lower()
    if not USERNAME_RE.match(username):
        errors.append(
            "Username must be 3–32 characters: letters, numbers, dots, dashes or underscores, "
            "starting with a letter or number."
        )
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        errors.append("Enter a valid email address.")
    problem = password_problem(password, confirm)
    if problem:
        errors.append(problem)
    if not errors and db.username_or_email_taken(username, email):
        errors.append("That username or email address is already registered.")
    return errors


def _safe_next(target: str | None) -> str | None:
    if not target:
        return None
    target = str(target).strip()
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    if target.startswith("/login") or target.startswith("/register") or target.startswith("/logout"):
        return None
    return target


@bp.before_app_request
def load_logged_in_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    user = db.get_user_by_id(user_id)
    if user is None or user["status"] != "active":
        session.clear()
        session["csrf_token"] = _new_csrf()
        flash("Your session has ended. Please sign in again.", "info")
        return
    g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.method == "GET":
                flash("Please sign in to continue.", "info")
                target = request.full_path.rstrip("?")
                return redirect(url_for("auth.login", next=target))
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.method == "GET":
                flash("Please sign in to continue.", "info")
                return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
            return redirect(url_for("auth.login"))
        if g.user["role"] != "admin":
            abort(403, description="Administrator access is required for this page.")
        return view(*args, **kwargs)
    return wrapped


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.get("user") is not None:
        return redirect(url_for("views.dashboard"))
    if db.get_setting("allow_registration", "1") != "1":
        flash("New registrations are currently closed. Ask an administrator for access.", "error")
        return redirect(url_for("auth.login"))

    form = {"username": "", "email": ""}
    errors: list[str] = []
    if request.method == "POST":
        form["username"] = (request.form.get("username") or "").strip()
        form["email"] = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("password_confirm") or ""
        errors = validate_registration(form["username"], form["email"], password, confirm)
        if not errors:
            first_user = db.count_users() == 0
            if first_user:
                role, status = "admin", "active"
            else:
                role = "user"
                status = (
                    "pending" if db.get_setting("require_approval", "1") == "1" else "active"
                )
            password_hash = generate_password_hash(password)
            user_id = db.create_user(
                form["username"], form["email"], password_hash, role=role, status=status,
            )
            db.record_audit(
                "user.registered",
                f"id={user_id} role={role} status={status}",
                username=form["username"], ip=client_ip(),
            )
            if first_user:
                flash("Administrator account created. Sign in to continue.", "success")
            elif status == "pending":
                flash(
                    "Account created. An administrator must approve it before you can sign in.",
                    "success",
                )
            else:
                flash("Account created. You can sign in now.", "success")
            return redirect(url_for("auth.login"))
        for message in errors:
            flash(message, "error")

    first_user = db.count_users() == 0
    return render_template(
        "register.html", form=form, first_user=first_user,
        password_min=MIN_PASSWORD,
    )


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user") is not None:
        return redirect(url_for("views.dashboard"))
    next_target = _safe_next(request.values.get("next"))
    identifier = ""

    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        user = db.find_user(identifier) if identifier else None

        if user is None:
            check_password_hash(_DUMMY_HASH, password or "x")
            db.record_audit(
                "login.failed", f"unknown identifier={identifier[:60]}",
                username=identifier[:80] or "anonymous", ip=client_ip(),
            )
            flash("Invalid username or password.", "error")
            return render_template("login.html", identifier=identifier, next=next_target), 401

        now = db.utcnow()
        locked_until = user["locked_until"]
        if locked_until:
            try:
                locked_dt = datetime.fromisoformat(str(locked_until))
            except ValueError:
                locked_dt = None
            if locked_dt is not None and locked_dt.tzinfo is None:
                locked_dt = locked_dt.replace(tzinfo=now.tzinfo)
            if locked_dt is not None and locked_dt > now:
                minutes = max(1, int((locked_dt - now).total_seconds() // 60) + 1)
                db.record_audit(
                    "login.locked", f"identifier={identifier[:60]}",
                    username=str(user["username"]), ip=client_ip(),
                )
                flash(f"Too many failed attempts. Try again in about {minutes} minute(s).", "error")
                return render_template("login.html", identifier=identifier, next=next_target), 429

        if not check_password_hash(user["password_hash"], password):
            attempts = int(user["failed_attempts"] or 0) + 1
            if attempts >= MAX_FAILED_ATTEMPTS:
                lock_until = (now + timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="seconds")
                db.update_user(user["id"], failed_attempts=0, locked_until=lock_until)
                db.record_audit(
                    "login.failed", f"identifier={identifier[:60]} attempts={attempts} locked",
                    username=str(user["username"]), ip=client_ip(),
                )
                flash(
                    f"Too many failed attempts. The account is locked for {LOCK_MINUTES} minutes.",
                    "error",
                )
            else:
                db.update_user(user["id"], failed_attempts=attempts)
                db.record_audit(
                    "login.failed", f"identifier={identifier[:60]} attempts={attempts}",
                    username=str(user["username"]), ip=client_ip(),
                )
                flash("Invalid username or password.", "error")
            return render_template("login.html", identifier=identifier, next=next_target), 401

        if user["status"] == "pending":
            db.record_audit(
                "login.pending", f"identifier={identifier[:60]}",
                username=str(user["username"]), ip=client_ip(),
            )
            flash("Your account is awaiting administrator approval.", "error")
            return render_template("login.html", identifier=identifier, next=next_target), 403
        if user["status"] == "disabled":
            db.record_audit(
                "login.disabled", f"identifier={identifier[:60]}",
                username=str(user["username"]), ip=client_ip(),
            )
            flash("This account has been disabled. Contact an administrator.", "error")
            return render_template("login.html", identifier=identifier, next=next_target), 403

        db.update_user(
            user["id"], failed_attempts=0, locked_until=None, last_login=db.now_iso(),
        )
        session.clear()
        session["user_id"] = int(user["id"])
        session["csrf_token"] = _new_csrf()
        session.permanent = True
        db.record_audit(
            "login.success", f"identifier={identifier[:60]}",
            user=user, ip=client_ip(),
        )
        flash(f"Welcome back, {user['username']}.", "success")
        return redirect(next_target or url_for("views.dashboard"))

    return render_template("login.html", identifier=identifier, next=next_target)


@bp.route("/logout", methods=["POST"])
def logout():
    user = g.get("user")
    if user is not None:
        db.record_audit("logout", "", user=user, ip=client_ip())
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    user = g.user
    if request.method == "POST":
        current = request.form.get("current_password") or ""
        new = request.form.get("new_password") or ""
        confirm = request.form.get("confirm_password") or ""
        if not check_password_hash(user["password_hash"], current):
            flash("Your current password is incorrect.", "error")
        elif check_password_hash(user["password_hash"], new):
            flash("The new password must be different from the current password.", "error")
        else:
            problem = password_problem(new, confirm)
            if problem:
                flash(problem, "error")
            else:
                db.update_user(user["id"], password_hash=generate_password_hash(new))
                db.record_audit("password.changed", "", user=user, ip=client_ip())
                flash("Your password has been changed.", "success")
                return redirect(url_for("auth.account"))
    return render_template("account.html", user=user, password_min=MIN_PASSWORD)
