"""Administrator pages: user approvals/roles, settings and the audit log."""

from __future__ import annotations

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import db
from .auth import admin_required, client_ip

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _get_target_or_404(user_id: int):
    target = db.get_user_by_id(user_id)
    if target is None:
        abort(404, description="User not found.")
    return target


@bp.route("/users")
@admin_required
def users():
    rows = db.list_users()
    counts = {
        "total": len(rows),
        "active": sum(1 for r in rows if r["status"] == "active"),
        "pending": sum(1 for r in rows if r["status"] == "pending"),
        "disabled": sum(1 for r in rows if r["status"] == "disabled"),
        "admins": sum(1 for r in rows if r["role"] == "admin"),
    }
    return render_template(
        "admin_users.html", users=rows, counts=counts,
        active_admins=db.count_active_admins(),
        require_approval=db.get_setting("require_approval", "1") == "1",
    )


@bp.route("/users/<int:user_id>/approve", methods=["POST"])
@admin_required
def approve_user(user_id: int):
    target = _get_target_or_404(user_id)
    if target["status"] != "pending":
        flash(f"{target['username']} is not waiting for approval.", "info")
    else:
        db.update_user(target["id"], status="active")
        db.record_audit(
            "user.approved", f"target={target['username']}", user=g.user, ip=client_ip(),
        )
        flash(f"Approved {target['username']}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/disable", methods=["POST"])
@admin_required
def disable_user(user_id: int):
    target = _get_target_or_404(user_id)
    if target["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
    elif target["role"] == "admin" and target["status"] == "active" and db.count_active_admins() <= 1:
        flash("At least one active administrator is required.", "error")
    elif target["status"] == "disabled":
        flash(f"{target['username']} is already disabled.", "info")
    else:
        db.update_user(target["id"], status="disabled")
        db.record_audit(
            "user.disabled", f"target={target['username']}", user=g.user, ip=client_ip(),
        )
        flash(f"Disabled {target['username']}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/enable", methods=["POST"])
@admin_required
def enable_user(user_id: int):
    target = _get_target_or_404(user_id)
    if target["status"] == "active":
        flash(f"{target['username']} is already active.", "info")
    else:
        db.update_user(target["id"], status="active")
        db.record_audit(
            "user.enabled", f"target={target['username']}", user=g.user, ip=client_ip(),
        )
        flash(f"Enabled {target['username']}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def change_role(user_id: int):
    target = _get_target_or_404(user_id)
    role = (request.form.get("role") or "").strip().lower()
    if role not in ("admin", "user"):
        flash("Unknown role.", "error")
    elif target["id"] == g.user["id"] and role != "admin":
        flash("You cannot remove your own administrator role.", "error")
    elif (
        role == "user"
        and target["role"] == "admin"
        and target["status"] == "active"
        and db.count_active_admins() <= 1
    ):
        flash("At least one active administrator is required.", "error")
    elif target["role"] == role:
        flash(f"{target['username']} already has the {role} role.", "info")
    else:
        db.update_user(target["id"], role=role)
        db.record_audit(
            "user.role_changed", f"target={target['username']} role={role}",
            user=g.user, ip=client_ip(),
        )
        flash(f"{target['username']} is now {'an administrator' if role == 'admin' else 'a user'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id: int):
    target = _get_target_or_404(user_id)
    if target["id"] == g.user["id"]:
        flash("You cannot delete your own account.", "error")
    elif target["role"] == "admin" and target["status"] == "active" and db.count_active_admins() <= 1:
        flash("At least one active administrator is required.", "error")
    else:
        db.delete_user(target["id"])
        db.record_audit(
            "user.deleted", f"target={target['username']} email={target['email']}",
            user=g.user, ip=client_ip(),
        )
        flash(f"Deleted {target['username']}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    if request.method == "POST":
        site_name = (request.form.get("site_name") or "").strip()
        allow_registration = "1" if request.form.get("allow_registration") else "0"
        require_approval = "1" if request.form.get("require_approval") else "0"
        if not 1 <= len(site_name) <= 60:
            flash("Site name must be between 1 and 60 characters.", "error")
        else:
            db.set_setting("site_name", site_name)
            db.set_setting("allow_registration", allow_registration)
            db.set_setting("require_approval", require_approval)
            db.record_audit(
                "settings.updated",
                f"allow_registration={allow_registration} require_approval={require_approval} "
                f"site_name={site_name}",
                user=g.user, ip=client_ip(),
            )
            flash("Settings saved.", "success")
            return redirect(url_for("admin.settings"))
    values = db.get_settings()
    return render_template(
        "admin_settings.html",
        values=values,
        pending_count=sum(1 for r in db.list_users() if r["status"] == "pending"),
        db_label=db_name(),
    )


def db_name() -> str:
    from flask import current_app
    from pathlib import Path
    return Path(current_app.config["DATABASE"]).name


@bp.route("/audit")
@admin_required
def audit():
    query = (request.args.get("q") or "").strip()
    events = db.list_audit(limit=300, query=query)
    return render_template("admin_audit.html", events=events, query=query)
