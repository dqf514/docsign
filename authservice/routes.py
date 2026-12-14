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
    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        limit = 200
    logs = manager.list_logs(limit=limit)
    return jsonify({"success": True, "data": logs})


def _add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
    return response


# ---- 简单进程内限流 ----
# 注意：按 gunicorn worker 进程各自计数；多 worker 部署如需精确全局限流，应换 Redis 等共享存储。
import time as _time
from collections import defaultdict as _defaultdict

_verify_attempts = _defaultdict(list)
_RATE_LIMIT_WINDOW = 300  # 统计窗口（秒）
_RATE_LIMIT_MAX = 20      # 窗口内允许的最大验证次数


def _is_rate_limited(ip: str) -> bool:
    now = _time.time()
    attempts = [t for t in _verify_attempts[ip] if now - t < _RATE_LIMIT_WINDOW]
    attempts.append(now)
    _verify_attempts[ip] = attempts
    if len(_verify_attempts) > 4096:  # 防止 IP 条目无限增长
        cutoff = now - _RATE_LIMIT_WINDOW
        for key in [k for k, v in _verify_attempts.items() if not v or v[-1] < cutoff]:
            del _verify_attempts[key]
    return len(attempts) > _RATE_LIMIT_MAX


def _client_ip() -> str:
    # 只取 X-Forwarded-For 的第一段（最接近真实客户端），缩小伪造面
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() or request.remote_addr or "unknown"


@password_bp.route("/password-service/api/verify", methods=["POST", "OPTIONS"])
def verify_password():
    if request.method == "OPTIONS":
        return _add_cors_headers(jsonify({"success": True}))

    client_ip = _client_ip()
    if _is_rate_limited(client_ip):
        return _add_cors_headers(
            jsonify({"success": False, "message": "Too many attempts, please try again later"})
        ), 429

    data = _parse_json_request()
    resource_id = (data.get("resource_id") or "").strip()
    password = (data.get("password") or "").strip()

    if not password:
        return _add_cors_headers(jsonify({"success": False, "message": "password is required"})), 400

    success, matched_resource = manager.verify_password(resource_id if resource_id else None, password)
    manager.record_log(
        resource_id=resource_id or matched_resource or "unknown",
        success=success,
        client_ip=client_ip,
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

