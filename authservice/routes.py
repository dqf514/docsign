from flask import Blueprint, jsonify, request, render_template, abort
from flask_login import current_user, login_required
from functools import wraps

from .manager import PasswordManager

password_bp = Blueprint("password_bp", __name__, template_folder="templates")
manager = PasswordManager()


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or getattr(current_user, "role", None) != "admin":
            abort(403)
        return f(*args, **kwargs)

    return wrapper


def _parse_json_request():
    if request.is_json:
        return request.get_json()
    if request.form:
        return request.form.to_dict()
    return {}


@password_bp.route("/password-service/manage")
@login_required
@admin_required
def password_manager_page():
    return render_template("password_manager.html")


@password_bp.route("/password-service/api/passwords", methods=["GET"])
@login_required
@admin_required
def list_passwords():
    return jsonify({"success": True, "data": manager.list_passwords()})


@password_bp.route("/password-service/api/passwords", methods=["POST"])
@login_required
@admin_required
def create_password():
    data = _parse_json_request()
    resource_id = (data.get("resource_id") or "").strip()
    label = (data.get("label") or "").strip()
    password = (data.get("password") or "").strip()
    notes = (data.get("notes") or "").strip()

    if not resource_id or not label or not password:
        return jsonify({"success": False, "message": "resource_id, label, password are required"}), 400

    try:
        record = manager.create_password(resource_id, label, password, notes)
        return jsonify({"success": True, "data": record})
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400


@password_bp.route("/password-service/api/passwords/<resource_id>", methods=["PUT"])
@login_required
@admin_required
def update_password(resource_id):
    data = _parse_json_request()
    label = data.get("label")
    new_password = data.get("password")
    notes = data.get("notes")

    try:
        record = manager.update_password(resource_id, label=label, new_password=new_password, notes=notes)
        return jsonify({"success": True, "data": record})
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 404


@password_bp.route("/password-service/api/passwords/<resource_id>", methods=["DELETE"])
@login_required
@admin_required
def delete_password(resource_id):
    try:
        manager.delete_password(resource_id)
        return jsonify({"success": True})
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 404


@password_bp.route("/password-service/api/logs", methods=["GET"])
@login_required
@admin_required
def list_logs():
    limit = int(request.args.get("limit", 200))
    logs = manager.list_logs(limit=limit)
    return jsonify({"success": True, "data": logs})


def _add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    return response


@password_bp.route("/password-service/api/verify", methods=["POST", "OPTIONS"])
def verify_password():
    if request.method == "OPTIONS":
        return _add_cors_headers(jsonify({"success": True}))

    data = _parse_json_request()
    resource_id = (data.get("resource_id") or "").strip()
    password = (data.get("password") or "").strip()

    if not password:
        return _add_cors_headers(jsonify({"success": False, "message": "password is required"})), 400

    success, matched_resource = manager.verify_password(resource_id if resource_id else None, password)
    manager.record_log(
        resource_id=resource_id or matched_resource or "unknown",
        success=success,
        client_ip=request.headers.get("X-Forwarded-For", request.remote_addr or "unknown"),
        user_agent=request.headers.get("User-Agent", "unknown"),
    )

    message = None
    if not success and not resource_id:
        message = "Password not recognized"
    elif not success:
        message = "Invalid password"

    resp_body = {"success": success}
    if message:
        resp_body["message"] = message
    if success and matched_resource:
        resp_body["resource_id"] = matched_resource

    return _add_cors_headers(jsonify(resp_body))

