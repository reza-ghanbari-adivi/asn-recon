"""ASN Recon web dashboard.

A local, self-hosted UI over the CSV/JSON reports produced by the CLI:

    python -m webapp            # http://127.0.0.1:5000/
"""

from __future__ import annotations

import hmac
import os
import secrets
import sys
from datetime import timedelta
from pathlib import Path

from flask import (Flask, abort, current_app, g, render_template, request,
                   session, url_for)

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_ASN = "AS62367"
DEFAULT_CIDRS = "87.107.134.0/23,87.107.145.0/24"
DEFAULT_REPORTS = ROOT / "reports"
DEFAULT_DATABASE = ROOT / "state" / "webapp.db"

__all__ = ["create_app", "DEFAULT_ASN", "DEFAULT_CIDRS"]


def _secret_key(database_path: Path) -> str:
    env = os.getenv("ASN_RECON_WEB_SECRET")
    if env:
        return env
    key_path = database_path.parent / "webapp_secret.key"
    try:
        if key_path.is_file():
            existing = key_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
    except OSError:
        pass
    key = secrets.token_hex(32)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(key + "\n", encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")

    database = os.getenv("ASN_RECON_WEB_DB", str(DEFAULT_DATABASE))
    overrides = dict(config or {})
    database = overrides.get("DATABASE", database)
    secret = overrides.get("SECRET_KEY") or _secret_key(Path(database).resolve())

    settings = {
        "ASN": os.getenv("ASN_RECON_ASN", DEFAULT_ASN).upper(),
        "CIDRS": os.getenv("ASN_RECON_CIDRS", DEFAULT_CIDRS),
        "REPORTS_DIR": os.getenv("ASN_RECON_REPORTS_DIR", str(DEFAULT_REPORTS)),
        "DATABASE": database,
        "SECRET_KEY": secret,
        "SESSION_COOKIE_NAME": "asnrecon_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=12),
        "MAX_CONTENT_LENGTH": 64 * 1024,
    }
    settings.update(overrides)
    settings["ASN"] = str(settings["ASN"]).upper()
    app.config.update(settings)

    from . import data as data_mod
    from . import db
    from .data import DatasetError

    db.init_db(app.config["DATABASE"])
    app.teardown_appcontext(db.close_db)

    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .views import bp as views_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(views_bp)

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token") or ""
            supplied = (
                request.form.get("csrf_token")
                or request.headers.get("X-CSRF-Token")
                or ""
            )
            if (
                not expected
                or not supplied
                or not hmac.compare_digest(str(expected), str(supplied))
            ):
                abort(400, description="Invalid or missing security token. Reload the page and try again.")

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        if response.mimetype == "text/html":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.context_processor
    def inject_globals():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        reports_dir = Path(current_app.config["REPORTS_DIR"])
        try:
            tags = data_mod.discover_tags(reports_dir, current_app.config["ASN"])
        except OSError:
            tags = []
        requested = (request.args.get("tag") or "").strip()
        current_tag = requested if requested in tags else (tags[0] if tags else "")
        try:
            site_name = db.get_setting("site_name", "ASN Recon") or "ASN Recon"
            registration_open = db.get_setting("allow_registration", "1") == "1"
        except Exception:  # pragma: no cover - database should always be available
            site_name = "ASN Recon"
            registration_open = False

        def page_url(page):
            if not request.endpoint:
                return "#"
            args = request.args.to_dict(flat=True)
            args.pop("page", None)
            args["page"] = page
            return url_for(request.endpoint, **(request.view_args or {}), **args)

        def nav_url(endpoint):
            if current_tag:
                return url_for(endpoint, tag=current_tag)
            return url_for(endpoint)

        return {
            "site_name": site_name,
            "registration_open": registration_open,
            "tags": tags,
            "current_tag": current_tag,
            "current_user": g.get("user"),
            "csrf_token": session.get("csrf_token", ""),
            "page_url": page_url,
            "nav_url": nav_url,
        }

    app.add_template_filter(
        lambda value: f"{int(value):,}" if str(value).lstrip("-").isdigit() else value,
        "num",
    )

    def _render_error(code: int, title: str, message: str):
        return render_template(
            "error.html", code=code, title=title, message=message,
        ), code

    @app.errorhandler(DatasetError)
    def handle_dataset_error(error):
        return _render_error(500, "Dataset unavailable", str(error))

    @app.errorhandler(400)
    def handle_400(error):
        message = getattr(error, "description", "") or "The request could not be understood."
        return _render_error(400, "Bad request", message)

    @app.errorhandler(403)
    def handle_403(error):
        message = getattr(error, "description", "") or "You do not have permission to view this page."
        return _render_error(403, "Access denied", message)

    @app.errorhandler(404)
    def handle_404(error):
        message = getattr(error, "description", "") or "The requested page was not found."
        if message.startswith("The requested URL was not found"):
            message = "The requested page was not found."
        return _render_error(404, "Page not found", message)

    @app.errorhandler(405)
    def handle_405(error):
        return _render_error(405, "Method not allowed", "That action is not allowed on this address.")

    @app.errorhandler(500)
    def handle_500(error):
        return _render_error(
            500, "Something went wrong",
            "An unexpected error occurred while preparing this page. Check the terminal running the dashboard for details.",
        )

    return app
