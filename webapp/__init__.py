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
    mapper_dir = (
        overrides.get("MAPPER_DIR")
        or os.getenv("ASN_RECON_MAPPER_DIR")
        or str(Path(database).resolve().parent / "mapper")
    )

    def _env_int(name: str, default: int) -> int:
        try:
            return int(os.getenv(name, str(default)))
        except (TypeError, ValueError):
            return default

    settings = {
        "ASN": os.getenv("ASN_RECON_ASN", DEFAULT_ASN).upper(),
        "CIDRS": os.getenv("ASN_RECON_CIDRS", DEFAULT_CIDRS),
        "REPORTS_DIR": os.getenv("ASN_RECON_REPORTS_DIR", str(DEFAULT_REPORTS)),
        "DATABASE": database,
        "SECRET_KEY": secret,
        "MAPPER_DIR": str(Path(mapper_dir).resolve()),
        "MAPPER_SYNC": os.getenv("ASN_RECON_MAPPER_SYNC", "") == "1",
        "MAPPER_MAX_IPS": _env_int("ASN_RECON_MAPPER_MAX_IPS", 4096),
        "MAPPER_MAX_ACTIVE_IPS": _env_int("ASN_RECON_MAPPER_MAX_ACTIVE_IPS", 1024),
        "MAPPER_MAX_HOSTNAMES": _env_int("ASN_RECON_MAPPER_MAX_HOSTNAMES", 1000),
        "MAPPER_MAX_SERVICES": _env_int("ASN_RECON_MAPPER_MAX_SERVICES", 3000),
        "MAPPER_DISCOVERY_CACHE_TTL": _env_int("ASN_RECON_DISCOVERY_CACHE_TTL", 21600),
        "MAPPER_DISCOVERY_SUBFINDER_TIMEOUT": _env_int("ASN_RECON_DISCOVERY_SUBFINDER_TIMEOUT", 25),
        "MAPPER_NUCLEI_BIN": os.getenv("ASN_RECON_NUCLEI_BIN", ""),
        "MAPPER_NUCLEI_TEMPLATES": os.getenv("ASN_RECON_NUCLEI_TEMPLATES", ""),
        "MAPPER_NUCLEI_TAGS": os.getenv("ASN_RECON_NUCLEI_TAGS", "cve,kev"),
        "MAPPER_NUCLEI_RATE_LIMIT": _env_int("ASN_RECON_NUCLEI_RATE_LIMIT", 50),
        "MAPPER_NUCLEI_CONCURRENCY": _env_int("ASN_RECON_NUCLEI_CONCURRENCY", 15),
        "MAPPER_NUCLEI_REQUEST_TIMEOUT": _env_int("ASN_RECON_NUCLEI_REQUEST_TIMEOUT", 10),
        "MAPPER_NUCLEI_TIMEOUT": _env_int("ASN_RECON_NUCLEI_TIMEOUT", 1800),
        "MAPPER_NMAP_BIN": os.getenv("ASN_RECON_NMAP_BIN", ""),
        "MAPPER_NMAP_SCRIPTS": os.getenv("ASN_RECON_NMAP_SCRIPTS", "vuln and not dos"),
        "MAPPER_NMAP_SCRIPT_TIMEOUT": os.getenv("ASN_RECON_NMAP_SCRIPT_TIMEOUT", "90s"),
        "MAPPER_NMAP_HOST_TIMEOUT": os.getenv("ASN_RECON_NMAP_HOST_TIMEOUT", "20m"),
        "MAPPER_NMAP_TIMEOUT": _env_int("ASN_RECON_NMAP_TIMEOUT", 7200),
        "DNS_SERVERS": os.getenv("ASN_RECON_DNS_SERVERS", ""),
        "SESSION_COOKIE_NAME": "asnrecon_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=12),
        "MAX_CONTENT_LENGTH": 64 * 1024,
    }
    settings.update(overrides)
    settings["ASN"] = str(settings["ASN"]).upper()
    settings["MAPPER_DIR"] = str(Path(settings["MAPPER_DIR"]).resolve())
    app.config.update(settings)

    from . import data as data_mod
    from . import db
    from . import recon
    from .data import DatasetError

    raw_dns = app.config.get("DNS_SERVERS")
    try:
        if isinstance(raw_dns, str):
            raw_dns = [part for part in raw_dns.replace(",", " ").split() if part]
        app.config["DNS_SERVERS"] = recon.parse_dns_servers(raw_dns or recon.IRANIAN_DNS_SERVERS)
    except ValueError:
        app.config["DNS_SERVERS"] = list(recon.IRANIAN_DNS_SERVERS)

    db.init_db(app.config["DATABASE"])
    app.teardown_appcontext(db.close_db)
    with app.app_context():
        db.mark_interrupted_jobs()
        db.ensure_default_scope(f"{app.config['ASN']} default scope", app.config.get("CIDRS", ""))

    from .admin import bp as admin_bp
    from .auth import bp as auth_bp
    from .mapper import JobRunner
    from .mapper import bp as mapper_bp
    from .views import bp as views_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(mapper_bp)

    app.extensions["mapper_runner"] = JobRunner(app.config)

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
