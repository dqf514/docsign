from flask import Flask, render_template, request, jsonify, send_file, url_for, redirect, flash, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, Integer
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_mail import Mail
from werkzeug.middleware.proxy_fix import ProxyFix
import os
import base64
import secrets
from PIL import Image, ImageDraw, ImageFont
import io
import fitz  # PyMuPDF
import tempfile
from werkzeug.utils import secure_filename
import uuid
import time
import json
from datetime import datetime, timedelta
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from timezone_utils import get_beijing_time_naive, get_beijing_timestamp, get_beijing_datetime_str, get_beijing_time_display, get_beijing_time_display_en, format_beijing_time
import qrcode
from dotenv import load_dotenv
from functools import wraps

# Import custom modules
from models import db, User, SignatureSession, SignatureArea, Signature, DistributionRecord, SystemEmailConfig, UserEmailConfig, SSOConfig, SSOUserMapping, GraphAPIConfig, SystemConfig
from forms import LoginForm, RegisterForm, EmailConfigForm, SignatureSessionForm, SingleSignatureForm, DistributeSignatureForm, CollaborativeSignatureForm, SequentialSignatureForm, PasswordChangeForm, ProfileForm, UploadForm, EmailPreferenceForm, UserEmailConfigForm, SystemEmailConfigForm, UserManagementForm, GraphAPIConfigForm
from utils import generate_captcha, create_captcha_image, create_large_captcha_image, hash_password, check_password, generate_qr_code, send_email, create_signature_email_template, create_sequential_signature_email_template, create_multilingual_signature_email_template, validate_captcha, clear_captcha, is_valid_email, get_user_email_config, send_email_with_config, merge_partial_signatures, convert_area_percent_to_pdf_rect, insert_image_signature_on_pdf_page, save_pdf_optimized, rotate_pdf_pages, normalize_pdf_pages
from translations import get_text, get_current_language, set_language
from sso_auth import SSOManager, SSOAuthError
from authservice.routes import password_bp, verify_password

# Load environment variables
load_dotenv()

app = Flask(__name__)

# Configure proxy support for Flask to properly handle HTTPS behind Nginx proxy
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Configuration
# 安全：SECRET_KEY 必须通过 .env 或环境变量显式设置，否则拒绝启动。
# 使用公开已知的默认值时，任何人可伪造 session cookie 冒充任意用户（含管理员）。
# 生成方式：python -c "import secrets; print(secrets.token_hex(32))"
_secret_key = os.environ.get('SECRET_KEY', '')
if not _secret_key or _secret_key == 'your-secret-key-change-this':
    raise RuntimeError(
        'SECRET_KEY 未设置：请在 .env 或运行环境中配置 SECRET_KEY 环境变量'
        '（生成方式：python -c "import secrets; print(secrets.token_hex(32))"，可参考 .env.example）'
    )
app.config['SECRET_KEY'] = _secret_key
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///docsign.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['OUTPUT_FOLDER'] = 'output'
app.config['SESSIONS_FOLDER'] = 'sessions'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# SAML 的 HTTP-POST 回调是 IdP 域发起的**跨站 POST**，浏览器默认的 SameSite=Lax
# 不会携带 session cookie，回调里读不到 session['sso_state']，导致
# “无效的状态参数” 而登录失败。生产经 HTTPS 网关访问时必须用
# SameSite=None + Secure；内网 HTTP 直连下浏览器会拒绝未加 Secure 的
# SameSite=None，故按请求协议动态选择，HTTP 下退回 Lax（内网密码登录不受影响）。
from flask.sessions import SecureCookieSessionInterface


class _SchemeAwareSessionInterface(SecureCookieSessionInterface):
    """HTTPS 下允许跨站携带 session cookie（SAML POST 回调需要），HTTP 下保持 Lax。"""

    def get_cookie_secure(self, app):
        from flask import has_request_context
        return bool(has_request_context() and request.is_secure)

    def get_cookie_samesite(self, app):
        from flask import has_request_context
        return 'None' if (has_request_context() and request.is_secure) else 'Lax'


app.session_interface = _SchemeAwareSessionInterface()

# Register internal blueprints
app.register_blueprint(password_bp)

# Email configuration
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.environ.get('MAIL_USE_TLS', 'true').lower() in ['true', 'on', '1']
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')

# Initialize extensions
db.init_app(app)
csrf = CSRFProtect(app)
mail = Mail(app)
csrf.exempt(verify_password)

# Login manager
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please login first'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# Ensure all directories exist
for folder in ['uploads', 'output', 'sessions', 'static']:
    os.makedirs(folder, exist_ok=True)

ALLOWED_EXTENSIONS = {'pdf'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def generate_session_id():
    """Generate unique session ID"""
    return str(uuid.uuid4()).replace('-', '')

def generate_long_token(nbytes=48):
    """生成加长随机令牌（用于访客随心签链接）"""
    return secrets.token_urlsafe(nbytes)

GUEST_FREE_SIGN_DAYS = 3
GUEST_SYSTEM_USERNAME = '__guest_freesign__'

def get_or_create_guest_user():
    """系统占位用户：满足 SQLite/MySQL 对 user_id NOT NULL 的约束，不用于登录"""
    user = User.query.filter_by(username=GUEST_SYSTEM_USERNAME).first()
    if user:
        return user
    user = User(
        username=GUEST_SYSTEM_USERNAME,
        email='guest.freesign@localhost',
        password_hash=None,
        display_name='FreeSign访客',
        language='zh',
        user_type='local',
        role='guest',
        is_active=False
    )
    db.session.add(user)
    db.session.commit()
    return user

def ensure_schema_migrations():
    """启动时补充缺失的数据库列（兼容无 Alembic 环境）"""
    from sqlalchemy import inspect, text
    inspector = inspect(db.engine)
    # sso_user_mappings.metadata_json（SSO 用户扩展信息；原实现赋值给不存在的列，数据静默丢失）
    try:
        if 'sso_user_mappings' in inspector.get_table_names():
            mapping_cols = {c['name'] for c in inspector.get_columns('sso_user_mappings')}
            if 'metadata_json' not in mapping_cols:
                with db.engine.connect() as conn:
                    conn.execute(text('ALTER TABLE sso_user_mappings ADD COLUMN metadata_json TEXT'))
                    conn.commit()
    except Exception as _mig_err:
        print(f'sso_user_mappings migration skipped: {_mig_err}')
    if 'signature_sessions' not in inspector.get_table_names():
        return
    columns = {c['name']: c for c in inspector.get_columns('signature_sessions')}
    alters = []
    if 'is_free_sign' not in columns:
        alters.append('ADD COLUMN is_free_sign BOOLEAN DEFAULT 0')
    if 'is_guest' not in columns:
        alters.append('ADD COLUMN is_guest BOOLEAN DEFAULT 0')
    if 'manage_token' not in columns:
        alters.append('ADD COLUMN manage_token VARCHAR(128) NULL')
    if 'sign_token' not in columns:
        alters.append('ADD COLUMN sign_token VARCHAR(128) NULL')
    if 'expires_at' not in columns:
        alters.append('ADD COLUMN expires_at DATETIME NULL')
    if alters:
        with db.engine.connect() as conn:
            for clause in alters:
                conn.execute(text(f'ALTER TABLE signature_sessions {clause}'))
            conn.commit()
    # 唯一索引（若不存在）
    try:
        with db.engine.connect() as conn:
            conn.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_signature_sessions_manage_token ON signature_sessions (manage_token)'))
            conn.commit()
    except Exception:
        try:
            with db.engine.connect() as conn:
                conn.execute(text('CREATE UNIQUE INDEX ix_signature_sessions_manage_token ON signature_sessions (manage_token)'))
                conn.commit()
        except Exception:
            pass
    try:
        with db.engine.connect() as conn:
            conn.execute(text('CREATE UNIQUE INDEX IF NOT EXISTS ix_signature_sessions_sign_token ON signature_sessions (sign_token)'))
            conn.commit()
    except Exception:
        try:
            with db.engine.connect() as conn:
                conn.execute(text('CREATE UNIQUE INDEX ix_signature_sessions_sign_token ON signature_sessions (sign_token)'))
                conn.commit()
        except Exception:
            pass
    # 确保系统访客用户存在（SQLite 无法轻易把 user_id 改为可空）
    try:
        get_or_create_guest_user()
    except Exception as e:
        print(f'guest user ensure skipped: {e}')
        db.session.rollback()

def create_session_folder(session_id):
    """Create dedicated folder for session"""
    session_folder = os.path.join(app.config['OUTPUT_FOLDER'], session_id)
    os.makedirs(session_folder, exist_ok=True)
    return session_folder

def create_pdf_preview(pdf_path, page_num=0, dpi=200):
    """Create real preview image of PDF page using PyMuPDF"""
    try:
        # Open PDF document
        doc = fitz.open(pdf_path)
        
        if page_num >= len(doc):
            doc.close()
            return None
            
        # Get specified page
        page = doc[page_num]
        
        # Set rendering parameters
        zoom = dpi / 72.0  # Convert DPI to zoom factor
        
        # get_pixmap 已自动应用页面旋转，勿再 prerotate，否则会方向错误
        mat = fitz.Matrix(zoom, zoom)
        
        # Render page as image
        pix = page.get_pixmap(matrix=mat)
        
        # Convert to PIL Image
        img_data = pix.tobytes("png")
        img = Image.open(io.BytesIO(img_data))
        
        # Close document
        doc.close()
        
        return img
        
    except Exception as e:
        print(f"Failed to create PDF preview: {e}")
        return None

# ===== 安全辅助 =====
def _is_safe_redirect_url(target):
    """只允许同站相对跳转，防开放重定向滥用（登录 next、SSO return_to 共用）"""
    if not target:
        return False
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(target)
    except ValueError:
        return False
    # 拒绝带协议/主机的 URL，以及 // 开头的协议相对地址
    return not parts.scheme and not parts.netloc and not target.startswith('//')


def _client_ip() -> str:
    """取客户端 IP：X-Forwarded-For 只信第一段（最接近真实客户端）"""
    xff = request.headers.get('X-Forwarded-For', '')
    return xff.split(',')[0].strip() or request.remote_addr or 'unknown'


# 登录失败限流（进程内计数，按 gunicorn worker 各自统计；
# 如需精确全局限流应换 Redis 等共享存储）
import time as _time_mod
from collections import defaultdict as _defaultdict_mod

_login_failures = _defaultdict_mod(list)
_LOGIN_FAIL_WINDOW = 900    # 统计窗口（秒）
_LOGIN_FAIL_MAX = 10        # 窗口内最大失败次数


def _login_rate_limited(ip):
    now = _time_mod.time()
    failures = [t for t in _login_failures[ip] if now - t < _LOGIN_FAIL_WINDOW]
    _login_failures[ip] = failures
    return len(failures) >= _LOGIN_FAIL_MAX


def _record_login_failure(ip):
    now = _time_mod.time()
    _login_failures[ip].append(now)
    if len(_login_failures) > 4096:  # 防止 IP 条目无限增长
        cutoff = now - _LOGIN_FAIL_WINDOW
        for key in [k for k, v in _login_failures.items() if not v or v[-1] < cutoff]:
            del _login_failures[key]


def _get_session_viewable(session_id):
    """获取当前用户可查看的会话：所有者或 admin。

    admin 的仪表盘列出所有人的会话，但详情路由原来只按所有者过滤，
    导致 admin 点开任何会话都提示"无权限"。注意：仅供查看；
    编辑/取消等操作仍限所有者本人（admin 的破坏性操作走 /admin/* 路由）。
    """
    session = SignatureSession.query.filter_by(id=session_id).first()
    if not session:
        return None
    if session.user_id == current_user.id or current_user.role == 'admin':
        return session
    return None


# ===== User Authentication Routes =====

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    form = LoginForm()
    
    # Get available SSO configurations
    sso_configs = SSOManager.get_enabled_configs()
    
    # Get registration settings
    registration_enabled = SystemConfig.is_registration_enabled()
    
    if form.validate_on_submit():
        # 登录限流：同一 IP 连续失败多次后暂时拒绝（防暴力破解）
        client_ip = _client_ip()
        if _login_rate_limited(client_ip):
            flash('Too many failed login attempts, please try again later', 'error')
            return render_template('auth/login.html', form=form, captcha_image=generate_captcha_view(), sso_configs=sso_configs, registration_enabled=registration_enabled)
        # Validate captcha
        if not validate_captcha(form.captcha.data):
            flash('Verification code error', 'error')
            return render_template('auth/login.html', form=form, captcha_image=generate_captcha_view(), sso_configs=sso_configs, registration_enabled=registration_enabled)
        
        # Validate user
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.password_hash and check_password(form.password.data, user.password_hash):
            login_user(user, remember=form.remember_me.data)
            user.last_login = get_beijing_time_naive()
            db.session.commit()
            clear_captcha()
            _login_failures.pop(client_ip, None)
            
            next_page = request.args.get('next')
            if next_page and _is_safe_redirect_url(next_page):
                return redirect(next_page)
            return redirect(url_for('dashboard'))
        else:
            _record_login_failure(client_ip)
            flash('Username or password error', 'error')
    
    return render_template('auth/login.html', form=form, captcha_image=generate_captcha_view(), sso_configs=sso_configs, registration_enabled=registration_enabled)

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    
    # Check if registration is enabled
    if not SystemConfig.is_registration_enabled():
        flash('User registration is currently disabled. Please contact an administrator.', 'error')
        return redirect(url_for('login'))
    
    form = RegisterForm()
    
    if form.validate_on_submit():
        # Validate captcha
        if not validate_captcha(form.captcha.data):
            flash('Verification code error', 'error')
            return render_template('auth/register.html', form=form, captcha_image=generate_captcha_view())
        
        # Check if username and email already exist
        if User.query.filter_by(username=form.username.data).first():
            flash('Username already exists', 'error')
            return render_template('auth/register.html', form=form, captcha_image=generate_captcha_view())
        
        if User.query.filter_by(email=form.email.data).first():
            flash('Email already registered', 'error')
            return render_template('auth/register.html', form=form, captcha_image=generate_captcha_view())
        
        # Create new user
        user = User(
            username=form.username.data,
            email=form.email.data,
            display_name=form.display_name.data or form.username.data,
            password_hash=hash_password(form.password.data),
            language=form.language.data
        )
        
        db.session.add(user)
        db.session.commit()
        
        # 注册成功后直接登录用户
        login_user(user)
        user.last_login = get_beijing_time_naive()
        db.session.commit()
        
        clear_captcha()
        flash('Registration successful, welcome to DocSign!', 'success')
        return redirect(url_for('dashboard'))
    
    return render_template('auth/register.html', form=form, captcha_image=generate_captcha_view())

@app.route('/logout')
@login_required
def logout():
    """用户登出"""
    logout_user()
    flash('Successfully logged out', 'info')
    return redirect(url_for('login'))

@app.route('/captcha')
def generate_captcha_view():
    """生成验证码图片"""
    captcha_text = generate_captcha()
    session['captcha'] = captcha_text
    
    # 检查是否需要大尺寸验证码（可以通过URL参数控制）
    size = request.args.get('size', 'normal')
    if size == 'large':
        captcha_image = create_large_captcha_image(captcha_text)
    else:
        captcha_image = create_captcha_image(captcha_text)
    
    return captcha_image

# SSO认证路由
@app.route('/auth/sso/<provider>')
def sso_login(provider):
    """SSO登录入口"""
    try:
        # 获取SSO配置
        sso_config = SSOConfig.query.filter_by(provider=provider, is_enabled=True).first()
        if not sso_config:
            flash(f'Unsupported SSO provider: {provider}', 'error')
            return redirect(url_for('login'))
        
        # 生成状态参数防止CSRF攻击（作为 RelayState 随 SAML 请求发送）
        state = secrets.token_urlsafe(32)
        session['sso_state'] = state
        session['sso_config_id'] = sso_config.id
        
        # 获取重定向URL（仅允许同站相对地址，防开放重定向）；
        # RelayState 只能携带一个值，真实跳转目标存入 session，回调时取回
        next_page = request.args.get('next')
        redirect_uri = next_page if next_page and _is_safe_redirect_url(next_page) else url_for('dashboard')
        session['sso_return_to'] = redirect_uri
        
        # 获取认证处理器
        auth_handler = SSOManager.get_auth_handler(sso_config)
        
        # 获取授权URL：state 作为 RelayState 发送
        auth_url = auth_handler.get_authorization_url(relay_state=state)
        
        return redirect(auth_url)
        
    except SSOAuthError as e:
        flash(f'SSO authentication error: {str(e)}', 'error')
        return redirect(url_for('login'))
    except Exception as e:
        flash(f'SSO authentication failed: {str(e)}', 'error')
        return redirect(url_for('login'))

@app.route('/auth/sso/callback/<provider>', methods=['GET', 'POST'])
@csrf.exempt  # 禁用CSRF保护，因为这是外部SSO回调
def sso_callback(provider):
    """SSO认证回调"""
    try:
        # 验证状态参数（强制校验：缺失或不匹配一律拒绝，防登录CSRF/伪造回调）
        # SAML HTTP-POST 绑定的 RelayState 在表单体中，同时兼容 GET 查询串
        relay_state = request.form.get('RelayState') or request.args.get('RelayState')
        try:
            config_id, return_to = SSOManager.validate_callback_state(relay_state)
        except SSOAuthError as e:
            flash(f'State verification failed: {str(e)}', 'error')
            return redirect(url_for('login'))
        
        # 获取SSO配置（优先用发起登录时那条，避免同 provider 多配置时不一致）
        sso_config = SSOConfig.query.get(config_id) if config_id else None
        if not sso_config or not sso_config.is_enabled:
            sso_config = SSOConfig.query.filter_by(provider=provider, is_enabled=True).first()
        if not sso_config:
            flash(f'Unsupported SSO provider: {provider}', 'error')
            return redirect(url_for('login'))
        
        # 获取认证处理器
        auth_handler = SSOManager.get_auth_handler(sso_config)
        
        # 处理SAML响应
        auth = auth_handler.process_saml_response()
        
        # 获取用户信息
        user_info = auth_handler.get_user_info_from_saml(auth)
        
        # 创建或更新用户
        user = auth_handler.create_or_update_user(user_info)
        
        # 登录用户
        login_user(user)
        
        # 跳转目标来自 session（发起时已校验为同站相对地址）
        flash('SSO authentication successful, welcome back!', 'success')
        return redirect(return_to if return_to and _is_safe_redirect_url(return_to) else url_for('dashboard'))
        
    except SSOAuthError as e:
        flash(f'SSO authentication error: {str(e)}', 'error')
        return redirect(url_for('login'))
    except Exception as e:
        flash(f'SSO authentication failed: {str(e)}', 'error')
        return redirect(url_for('login'))

@app.route('/captcha/large')
def generate_large_captcha_view():
    """生成大尺寸验证码图片"""
    captcha_text = generate_captcha()
    session['captcha'] = captcha_text
    captcha_image = create_large_captcha_image(captcha_text)
    return captcha_image

# ===== 主要页面路由 =====

@app.route('/')
def index():
    """首页 - 重定向到登录或仪表板"""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    """用户仪表板"""
    from flask import request
    from sqlalchemy import or_, and_
    
    # 分页参数
    page = request.args.get('page', 1, type=int)
    per_page = 10
    
    # 筛选参数
    status_filter = request.args.get('status', '')
    user_filter = request.args.get('user', '')
    search_filter = request.args.get('search', '')
    
    # 排序参数
    sort_by = request.args.get('sort', 'created_at')
    sort_order = request.args.get('order', 'desc')
    
    # 构建查询（排除免登录 FreeSign，避免混入登录用户仪表盘）
    if current_user.role == 'admin':
        query = SignatureSession.query.filter(
            (SignatureSession.is_guest.is_(False)) | (SignatureSession.is_guest.is_(None))
        )
    else:
        query = SignatureSession.query.filter_by(user_id=current_user.id).filter(
            (SignatureSession.is_guest.is_(False)) | (SignatureSession.is_guest.is_(None))
        )
    
    # 应用筛选条件
    if status_filter:
        query = query.filter(SignatureSession.status == status_filter)
    
    if user_filter:
        query = query.join(User).filter(User.username.ilike(f'%{user_filter}%'))
    
    if search_filter:
        query = query.filter(or_(
            SignatureSession.session_name.ilike(f'%{search_filter}%'),
            SignatureSession.filename.ilike(f'%{search_filter}%')
        ))
    
    # 应用排序
    if sort_by == 'created_at':
        if sort_order == 'desc':
            query = query.order_by(SignatureSession.created_at.desc())
        else:
            query = query.order_by(SignatureSession.created_at.asc())
    elif sort_by == 'session_name':
        if sort_order == 'desc':
            query = query.order_by(SignatureSession.session_name.desc())
        else:
            query = query.order_by(SignatureSession.session_name.asc())
    elif sort_by == 'status':
        if sort_order == 'desc':
            query = query.order_by(SignatureSession.status.desc())
        else:
            query = query.order_by(SignatureSession.status.asc())
    elif sort_by == 'user' and current_user.role == 'admin':
        if sort_order == 'desc':
            query = query.join(User).order_by(User.username.desc())
        else:
            query = query.join(User).order_by(User.username.asc())
    
    # 分页
    pagination = query.paginate(
        page=page, per_page=per_page, error_out=False
    )
    sessions = pagination.items
    
    # 统计信息（避免不必要的 .all() 以减少无数据场景下的等待时间）
    if current_user.role == 'admin':
        non_guest = SignatureSession.query.filter(
            (SignatureSession.is_guest.is_(False)) | (SignatureSession.is_guest.is_(None))
        )
        total_sessions = non_guest.count()
        # 修复：'active' 状态从未存在过（全仓库无写入点），统计恒为 0；
        # 改为统计所有未完结（非 completed/cancelled）的会话
        active_sessions = non_guest.filter(~SignatureSession.status.in_(['completed', 'cancelled'])).count()
        completed_sessions = non_guest.filter_by(status='completed').count()
    else:
        base_q = SignatureSession.query.filter_by(user_id=current_user.id).filter(
            (SignatureSession.is_guest.is_(False)) | (SignatureSession.is_guest.is_(None))
        )
        total_sessions = base_q.count()
        active_sessions = base_q.filter(~SignatureSession.status.in_(['completed', 'cancelled'])).count()
        completed_sessions = base_q.filter_by(status='completed').count()
    
    return render_template('dashboard.html', 
                         sessions=sessions,
                         pagination=pagination,
                         total_sessions=total_sessions,
                         active_sessions=active_sessions,
                         completed_sessions=completed_sessions,
                         status_filter=status_filter,
                         user_filter=user_filter,
                         search_filter=search_filter,
                         sort_by=sort_by,
                         sort_order=sort_order)

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_document():
    """文档上传页面"""
    from forms import UploadForm
    form = UploadForm()
    
    if request.method == 'POST':
        print(f"POST请求接收到，文件: {request.files}")
        print(f"表单数据: {request.form}")
        print(f"表单验证结果: {form.validate_on_submit()}")
        print(f"表单错误: {form.errors}")
    
    if form.validate_on_submit():
        file = form.file.data
        print(f"文件对象: {file}")
        print(f"原始文件名: {file.filename if file else 'None'}")
        
        if file and allowed_file(file.filename):
            # 生成会话ID和文件名
            session_id = generate_session_id()
            original_filename = file.filename
            filename = secure_filename(original_filename)
            
            print(f"原始文件名: {original_filename}")
            print(f"安全文件名: {filename}")
            
            # 如果secure_filename返回空或者只是扩展名，使用原始文件名的基础部分
            if not filename or filename in ['pdf', '.pdf', 'PDF', '.PDF']:
                # 提取原始文件名的基础部分（不含扩展名）
                base_name = os.path.splitext(original_filename)[0]
                if base_name:
                    filename = f"{base_name}.pdf"
                else:
                    filename = f"document_{session_id}.pdf"
                print(f"修正后文件名: {filename}")
            
            unique_filename = f"{session_id}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
            
            print(f"保存文件到: {filepath}")
            
            try:
                file.save(filepath)
                print(f"文件保存成功: {filepath}")

                normalize_pdf_pages(filepath)
                
                # 创建会话文件夹
                session_folder = create_session_folder(session_id)
                
                page_images = []
                
                # 处理PDF文件
                doc = fitz.open(filepath)
                num_pages = len(doc)
                doc.close()
                
                # 为每一页创建真实的预览图片
                doc_temp = fitz.open(filepath)
                for i in range(num_pages):
                    preview_img = create_pdf_preview(filepath, i, dpi=150)
                    if preview_img:
                        page_filename = f"{unique_filename}_page_{i}.png"
                        page_path = os.path.join('static', page_filename)
                        preview_img.save(page_path, 'PNG')
                        
                        # 获取页面的旋转角度
                        page = doc_temp[i]
                        rotation = page.rotation
                        
                        page_images.append({
                            'page_num': i,
                            'url': url_for('static', filename=page_filename),
                            'width': preview_img.width,
                            'height': preview_img.height,
                            'rotation': rotation  # 保存旋转角度
                        })
                doc_temp.close()
                
                # 创建签名会话
                signature_session = SignatureSession(
                    id=session_id,
                    user_id=current_user.id,
                    session_name=f"Signature Session_{get_beijing_timestamp()[4:10]}",
                    filename=filename,
                    unique_filename=unique_filename,
                    file_type='pdf',
                    status='draft'
                )
                signature_session.pages = page_images
                
                db.session.add(signature_session)
                db.session.commit()
                
                print(f"重定向到: define_areas, session_id: {session_id}")
                
                # 检查是否是AJAX请求
                if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.headers.get('Content-Type', '').startswith('application/json'):
                    return jsonify({
                        'success': True,
                        'session_id': session_id,
                        'message': 'File uploaded successfully'
                    })
                else:
                    return redirect(url_for('define_areas', session_id=session_id))
                
            except Exception as e:
                print(f"文件处理异常: {str(e)}")
                flash(f'File processing failed: {str(e)}', 'error')
                return redirect(request.url)
        else:
            print(f"文件验证失败: file={file}, allowed={allowed_file(file.filename) if file else False}")
            flash('Unsupported file format, please upload PDF files', 'error')
    elif request.method == 'POST':
        # 表单验证失败，显示错误
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'{field}: {error}', 'error')
    
    return render_template('upload.html', form=form)

@app.route('/define_areas/<session_id>')
@login_required
def define_areas(session_id):
    """定义签名区域页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        flash('Session does not exist or no access permission', 'error')
        return redirect(url_for('dashboard'))
    
    return render_template('define_areas.html', session=signature_session)

@app.route('/get_areas/<session_id>')
@login_required
def get_areas(session_id):
    """获取签名区域"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': 'Session does not exist or no access permission'})
    
    try:
        areas = SignatureArea.query.filter_by(session_id=session_id).all()
        areas_data = []
        
        for area in areas:
            areas_data.append({
                'id': area.id,
                'page_num': area.page_num,
                'area_type': area.area_type,
                'x': area.x,
                'y': area.y,
                'width': area.width,
                'height': area.height,
                'label': area.label or ''
            })
        
        return jsonify({'success': True, 'areas': areas_data})
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Failed to get areas: {str(e)}'})

@app.route('/rotate_pdf/<session_id>', methods=['POST'])
@login_required
def rotate_pdf(session_id):
    """旋转 PDF 页面并重新生成预览图"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': '会话不存在或无权限访问'})

    try:
        data = request.json or {}
        direction = int(data.get('direction', 90))
        if direction not in (90, -90, 180, 270):
            return jsonify({'success': False, 'message': '无效的旋转角度'})

        rotate_all = data.get('rotate_all', False)
        page_num = data.get('page_num')
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], signature_session.unique_filename)
        if not os.path.exists(filepath):
            return jsonify({'success': False, 'message': 'PDF 文件不存在'})

        doc = fitz.open(filepath)
        total_pages = len(doc)
        doc.close()

        if rotate_all:
            page_nums = list(range(total_pages))
        else:
            if page_num is None:
                return jsonify({'success': False, 'message': '请指定页码'})
            page_num = int(page_num)
            if page_num < 0 or page_num >= total_pages:
                return jsonify({'success': False, 'message': '页码无效'})
            page_nums = [page_num]

        rotation_result = rotate_pdf_pages(filepath, page_nums, direction)

        pages = signature_session.pages
        updated_pages = []
        cache_bust = str(int(time.time()))
        unique_filename = signature_session.unique_filename

        for p in pages:
            pn = p['page_num']
            if pn in rotation_result:
                preview_img = create_pdf_preview(filepath, pn, dpi=150)
                if not preview_img:
                    return jsonify({'success': False, 'message': f'第 {pn + 1} 页预览生成失败'})
                page_filename = f"{unique_filename}_page_{pn}.png"
                page_path = os.path.join('static', page_filename)
                preview_img.save(page_path, 'PNG')
                p = dict(p)
                p['rotation'] = rotation_result[pn]
                p['width'] = preview_img.width
                p['height'] = preview_img.height
                p['url'] = url_for('static', filename=page_filename) + '?v=' + cache_bust
            updated_pages.append(p)

        signature_session.pages = updated_pages

        for pn in page_nums:
            SignatureArea.query.filter_by(session_id=session_id, page_num=pn).delete()

        db.session.commit()

        return jsonify({
            'success': True,
            'pages': updated_pages,
            'message': '页面旋转成功'
        })

    except Exception as e:
        db.session.rollback()
        print(f"PDF旋转失败: {e}")
        return jsonify({'success': False, 'message': f'旋转失败: {str(e)}'})

@app.route('/save_areas/<session_id>', methods=['POST'])
@login_required
def save_areas(session_id):
    """保存签名区域"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': 'Session does not exist or no access permission'})
    
    try:
        areas_data = request.json.get('areas', [])
        
        # 删除现有区域
        SignatureArea.query.filter_by(session_id=session_id).delete()
        
        # 保存新区域
        for area_data in areas_data:
            area = SignatureArea(
                session_id=session_id,
                page_num=area_data['page_num'],  # 修复字段名
                area_type=area_data['area_type'],  # 修复字段名
                x=area_data['x'],
                y=area_data['y'],
                width=area_data['width'],
                height=area_data['height'],
                label=area_data.get('label', '')
            )
            db.session.add(area)
        
        # 更新会话状态
        signature_session.status = 'areas_defined'
        db.session.commit()
        
        return jsonify({'success': True, 'redirect_url': url_for('select_signature_type', session_id=session_id)})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Save failed: {str(e)}'})

@app.route('/setup_free_sign/<session_id>', methods=['POST'])
@login_required
def setup_free_sign(session_id):
    """随心签：跳过划区，自动启用单人签模式并生成签名链接和二维码"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': '会话不存在或无权限访问'})

    try:
        SignatureArea.query.filter_by(session_id=session_id).delete()

        for page_info in signature_session.pages:
            area = SignatureArea(
                session_id=session_id,
                page_num=page_info['page_num'],
                area_type='free_page',
                x=0,
                y=0,
                width=100,
                height=100,
                label=f'第{page_info["page_num"] + 1}页'
            )
            db.session.add(area)

        signature_url = url_for('sign_document', session_id=session_id, _external=True)
        qr_filename = f"qr_{session_id}.png"
        qr_path = os.path.join('static', qr_filename)
        generate_qr_code(signature_url, qr_path)

        signature_session.signature_type = 'single'
        signature_session.is_free_sign = True
        signature_session.status = 'ready'
        signature_session.signature_url = signature_url
        signature_session.qr_code_path = qr_filename

        db.session.commit()

        return jsonify({
            'success': True,
            'redirect_url': url_for('signature_status', session_id=session_id)
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'随心签设置失败: {str(e)}'})


def _process_guest_pdf_upload(file):
    """处理访客上传的 PDF，返回 (session, error_message)"""
    session_id = generate_session_id()
    original_filename = file.filename
    filename = secure_filename(original_filename)

    if not filename or filename in ['pdf', '.pdf', 'PDF', '.PDF']:
        base_name = os.path.splitext(original_filename)[0]
        filename = f"{base_name}.pdf" if base_name else f"document_{session_id}.pdf"

    unique_filename = f"{session_id}_{filename}"
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
    file.save(filepath)
    normalize_pdf_pages(filepath)
    create_session_folder(session_id)

    page_images = []
    doc_temp = fitz.open(filepath)
    num_pages = len(doc_temp)
    for i in range(num_pages):
        preview_img = create_pdf_preview(filepath, i, dpi=150)
        if preview_img:
            page_filename = f"{unique_filename}_page_{i}.png"
            page_path = os.path.join('static', page_filename)
            preview_img.save(page_path, 'PNG')
            page = doc_temp[i]
            page_images.append({
                'page_num': i,
                'url': url_for('static', filename=page_filename),
                'width': preview_img.width,
                'height': preview_img.height,
                'rotation': page.rotation
            })
    doc_temp.close()

    if not page_images:
        try:
            os.remove(filepath)
        except OSError:
            pass
        return None, get_text('guest_pdf_parse_failed')

    manage_token = generate_long_token(64)
    sign_token = generate_long_token(48)
    # 确保唯一
    while SignatureSession.query.filter_by(manage_token=manage_token).first():
        manage_token = generate_long_token(64)
    while SignatureSession.query.filter_by(sign_token=sign_token).first():
        sign_token = generate_long_token(48)

    now = get_beijing_time_naive()
    guest_user = get_or_create_guest_user()
    signature_session = SignatureSession(
        id=session_id,
        user_id=guest_user.id,
        session_name=f"访客随心签_{get_beijing_timestamp()[4:10]}",
        filename=filename,
        unique_filename=unique_filename,
        file_type='pdf',
        signature_type='single',
        status='ready',
        is_free_sign=True,
        is_guest=True,
        manage_token=manage_token,
        sign_token=sign_token,
        expires_at=now + timedelta(days=GUEST_FREE_SIGN_DAYS)
    )
    signature_session.pages = page_images

    for page_info in page_images:
        db.session.add(SignatureArea(
            session_id=session_id,
            page_num=page_info['page_num'],
            area_type='free_page',
            x=0, y=0, width=100, height=100,
            label=f'第{page_info["page_num"] + 1}页'
        ))

    signature_url = url_for('guest_sign_document', sign_token=sign_token, _external=True)
    qr_filename = f"qr_guest_{session_id}.png"
    generate_qr_code(signature_url, os.path.join('static', qr_filename))
    signature_session.signature_url = signature_url
    signature_session.qr_code_path = qr_filename

    db.session.add(signature_session)
    db.session.commit()
    return signature_session, None


@app.route('/guest_free_sign', methods=['GET', 'POST'])
def guest_free_sign():
    """免登录随心签：一次性上传 PDF，生成加长签名链接与管理页"""
    form = UploadForm()
    if form.validate_on_submit():
        file = form.file.data
        if not file or not allowed_file(file.filename):
            flash(get_text('guest_select_pdf'), 'error')
            return render_template('guest_free_sign.html', form=form)
        try:
            signature_session, err = _process_guest_pdf_upload(file)
            if err:
                flash(err, 'error')
                return render_template('guest_free_sign.html', form=form)
            return redirect(url_for('guest_free_sign_manage', manage_token=signature_session.manage_token))
        except Exception as e:
            db.session.rollback()
            flash(f"{get_text('guest_upload_failed')}：{str(e)}", 'error')
            return render_template('guest_free_sign.html', form=form)
    return render_template('guest_free_sign.html', form=form)


@app.route('/guest_free_sign/manage/<manage_token>')
def guest_free_sign_manage(manage_token):
    """上传人管理页：查看加长签名链接、二维码、刷新状态、下载（无需登录）"""
    signature_session = SignatureSession.query.filter_by(
        manage_token=manage_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_manage'), 'error')
        return redirect(url_for('guest_free_sign'))

    if request.args.get('ajax') == '1':
        return jsonify({
            'status': signature_session.status,
            'expired': signature_session.is_expired(),
            'signed_count': Signature.query.filter_by(session_id=signature_session.id).count()
        })

    signatures = Signature.query.filter_by(session_id=signature_session.id).all()
    areas = SignatureArea.query.filter_by(session_id=signature_session.id).all()
    manage_url = url_for('guest_free_sign_manage', manage_token=manage_token, _external=True)

    return render_template(
        'guest_free_sign_manage.html',
        session=signature_session,
        signatures=signatures,
        areas=areas,
        manage_url=manage_url,
        expired=signature_session.is_expired()
    )


@app.route('/guest/sign/<sign_token>')
def guest_sign_document(sign_token):
    """访客加长签名链接（公开，供被分享人使用）"""
    signature_session = SignatureSession.query.filter_by(
        sign_token=sign_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_sign'), 'error')
        return redirect(url_for('guest_free_sign'))

    if signature_session.is_expired():
        return render_template('guest_link_expired.html', session=signature_session)

    if signature_session.status == 'completed':
        return redirect(url_for('guest_signature_completed', sign_token=sign_token))

    areas_query = SignatureArea.query.filter_by(session_id=signature_session.id).all()
    areas = [{
        'id': area.id,
        'page_num': area.page_num,
        'area_type': area.area_type,
        'x': area.x,
        'y': area.y,
        'width': area.width,
        'height': area.height,
        'label': area.label or ''
    } for area in areas_query]

    return render_template(
        'sign_document.html',
        session=signature_session,
        distribution=None,
        areas=areas,
        is_free_sign=True,
        submit_url=url_for('guest_submit_signature', sign_token=sign_token)
    )


@app.route('/guest/submit/<sign_token>', methods=['POST'])
def guest_submit_signature(sign_token):
    """访客随心签提交（经加长 sign_token 鉴权）"""
    signature_session = SignatureSession.query.filter_by(
        sign_token=sign_token, is_guest=True
    ).first()
    if not signature_session:
        return jsonify({'success': False, 'message': get_text('guest_invalid_sign')})
    if signature_session.is_expired():
        return jsonify({'success': False, 'message': get_text('guest_link_expired_msg')})
    if signature_session.status == 'completed':
        return jsonify({
            'success': False,
            'message': get_text('guest_already_signed'),
            'redirect_url': url_for('guest_signature_completed', sign_token=sign_token)
        })

    # 复用既有提交逻辑：注入 session_id 后走同一处理
    return _submit_signature_core(signature_session)


def _submit_signature_core(signature_session):
    """签名提交核心逻辑（登录随心签与访客随心签共用）"""
    session_id = signature_session.id
    try:
        data = request.json or {}
        signatures_data = data.get('signatures', [])
        signer_name = data.get('signer_name') or '签名人'
        distribution_id = data.get('distribution_id') or None
        if distribution_id == '':
            distribution_id = None

        if signature_session.is_free_sign and not signatures_data:
            return jsonify({'success': False, 'message': '请先在文档上书写内容后再提交'})

        for sig_data in signatures_data:
            area_id = sig_data.get('area_id')
            signature_data = sig_data.get('signature_data')
            existing_signature = Signature.query.filter_by(
                session_id=session_id,
                area_id=area_id,
                distribution_id=distribution_id
            ).first()
            if existing_signature:
                existing_signature.signature_data = signature_data
                existing_signature.signed_at = get_beijing_time_naive()
            else:
                db.session.add(Signature(
                    session_id=session_id,
                    area_id=area_id,
                    signer_name=signer_name,
                    signature_data=signature_data,
                    distribution_id=distribution_id
                ))

        session_completed = False
        if signature_session.signature_type == 'single':
            if signature_session.is_free_sign:
                session_completed = len(signatures_data) > 0
            else:
                total_areas = SignatureArea.query.filter_by(session_id=session_id).count()
                signed_areas = Signature.query.filter_by(session_id=session_id).count()
                session_completed = signed_areas >= total_areas

        if session_completed:
            signature_session.status = 'completed'
            if signature_session.signature_type == 'single':
                try:
                    merge_partial_signatures(session_id)
                except Exception as e:
                    print(f"生成单人签名文档失败: {e}")

        db.session.commit()

        # 访客会话不发邮件通知
        if not signature_session.is_guest and session_completed:
            try:
                from utils import send_signature_completion_notification
                send_signature_completion_notification(
                    session_id=session_id,
                    signer_name=signer_name,
                    signature_type=signature_session.signature_type
                )
            except Exception as e:
                print(f"Failed to send completion notification email: {e}")

        if signature_session.is_guest:
            download_url = url_for(
                'guest_sign_download',
                sign_token=signature_session.sign_token,
                _external=True
            )
            return jsonify({
                'success': True,
                'message': get_text('guest_sign_submit_ok'),
                'redirect_url': url_for(
                    'guest_signature_completed',
                    sign_token=signature_session.sign_token,
                    signer_name=signer_name,
                    _external=True
                ),
                'download_url': download_url
            })

        return jsonify({
            'success': True,
            'message': '签名提交成功',
            'redirect_url': url_for('signature_completed', session_id=session_id, signer_name=signer_name, _external=True)
        })
    except Exception as e:
        db.session.rollback()
        print(f'提交签名失败: {e}')
        return jsonify({'success': False, 'message': f'提交失败：{str(e)}'})


@app.route('/guest/download/<sign_token>')
def guest_sign_download(sign_token):
    """签名完成后凭加长签名令牌下载已签 PDF（供签名人使用）"""
    return _guest_signed_pdf_response(sign_token, as_attachment=True)


@app.route('/guest/preview/<sign_token>')
def guest_sign_preview(sign_token):
    """签名完成后在浏览器内预览已签 PDF"""
    return _guest_signed_pdf_response(sign_token, as_attachment=False)


def _guest_signed_pdf_response(sign_token, as_attachment=True):
    signature_session = SignatureSession.query.filter_by(
        sign_token=sign_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_sign'), 'error')
        return redirect(url_for('guest_free_sign'))
    if signature_session.status != 'completed':
        flash(get_text('guest_no_sign_yet_flash'), 'warning')
        return redirect(url_for('guest_sign_document', sign_token=sign_token))

    try:
        output_path = merge_partial_signatures(signature_session.id)
        timestamp = get_beijing_timestamp()
        display_name = get_document_display_name(signature_session)
        download_filename = f"{display_name}_signed_{timestamp}.pdf"
        return send_file(
            output_path,
            as_attachment=as_attachment,
            download_name=download_filename,
            mimetype='application/pdf'
        )
    except Exception as e:
        flash(f"{get_text('guest_download_failed')}：{str(e)}", 'error')
        return redirect(url_for('guest_signature_completed', sign_token=sign_token))


@app.route('/guest/resign/<sign_token>', methods=['POST'])
def guest_resign(sign_token):
    """清除已有笔迹并重新进入签名页（未过期的访客 FreeSign）"""
    signature_session = SignatureSession.query.filter_by(
        sign_token=sign_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_sign'), 'error')
        return redirect(url_for('guest_free_sign'))
    if signature_session.is_expired():
        flash(get_text('guest_link_expired_msg'), 'error')
        return redirect(url_for('guest_signature_completed', sign_token=sign_token))

    try:
        Signature.query.filter_by(session_id=signature_session.id).delete()
        signature_session.status = 'ready'
        signature_session.updated_at = get_beijing_time_naive()
        db.session.commit()
        flash(get_text('guest_resign_ready'), 'info')
        return redirect(url_for('guest_sign_document', sign_token=sign_token))
    except Exception as e:
        db.session.rollback()
        flash(f"{get_text('guest_resign_failed')}：{str(e)}", 'error')
        return redirect(url_for('guest_signature_completed', sign_token=sign_token))


@app.route('/guest/completed/<sign_token>')
def guest_signature_completed(sign_token):
    """免登录 FreeSign 签名完成页：下载 / 预览 / 重签"""
    signature_session = SignatureSession.query.filter_by(
        sign_token=sign_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_sign'), 'error')
        return redirect(url_for('guest_free_sign'))

    document_name = get_document_display_name(signature_session)
    signer_name = request.args.get('signer_name') or get_text('signer')
    download_url = None
    preview_url = None
    can_resign = False
    if signature_session.status == 'completed':
        download_url = url_for('guest_sign_download', sign_token=sign_token)
        preview_url = url_for('guest_sign_preview', sign_token=sign_token)
        can_resign = not signature_session.is_expired()

    return render_template(
        'guest_signature_completed.html',
        session=signature_session,
        document_name=document_name,
        signer_name=signer_name,
        completion_time=get_beijing_datetime_str(),
        download_url=download_url,
        preview_url=preview_url,
        can_resign=can_resign,
        resign_url=url_for('guest_resign', sign_token=sign_token)
    )


@app.route('/guest_free_sign/download/<manage_token>')
def guest_free_sign_download(manage_token):
    """上传人凭管理令牌下载已签 PDF"""
    signature_session = SignatureSession.query.filter_by(
        manage_token=manage_token, is_guest=True
    ).first()
    if not signature_session:
        flash(get_text('guest_invalid_manage'), 'error')
        return redirect(url_for('guest_free_sign'))
    if signature_session.is_expired() and signature_session.status != 'completed':
        flash(get_text('guest_link_expired_msg'), 'error')
        return redirect(url_for('guest_free_sign_manage', manage_token=manage_token))

    signed_count = Signature.query.filter_by(session_id=signature_session.id).count()
    if signed_count == 0:
        flash(get_text('guest_no_sign_yet_flash'), 'warning')
        return redirect(url_for('guest_free_sign_manage', manage_token=manage_token))

    try:
        output_path = merge_partial_signatures(signature_session.id)
        timestamp = get_beijing_timestamp()
        display_name = get_document_display_name(signature_session)
        download_filename = f"{display_name}_signed_{timestamp}.pdf"
        return send_file(
            output_path,
            as_attachment=True,
            download_name=download_filename,
            mimetype='application/pdf'
        )
    except Exception as e:
        flash(f"{get_text('guest_download_failed')}：{str(e)}", 'error')
        return redirect(url_for('guest_free_sign_manage', manage_token=manage_token))


@app.route('/select_signature_type/<session_id>')
@login_required
def select_signature_type(session_id):
    """选择签名类型页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        flash('Session does not exist or no access permission', 'error')
        return redirect(url_for('dashboard'))
    
    # 获取已定义的区域
    areas = SignatureArea.query.filter_by(session_id=session_id).all()
    if not areas:
        flash('Please define signature areas first', 'warning')
        return redirect(url_for('define_areas', session_id=session_id))
    
    return render_template('select_signature_type.html', session=signature_session, areas=areas)

@app.route('/set_signature_type/<session_id>', methods=['POST'])
@login_required
def set_signature_type(session_id):
    """设置签名类型"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': 'Session does not exist or no access permission'})
    
    signature_type = request.json.get('signature_type')
    if signature_type not in ['single', 'distribute', 'collaborative', 'sequential']:
        return jsonify({'success': False, 'message': 'Invalid signature type'})
    
    signature_session.signature_type = signature_type
    signature_session.status = 'type_selected'
    db.session.commit()
    
    # 根据签名类型重定向到不同页面
    if signature_type == 'single':
        redirect_url = url_for('single_signature', session_id=session_id)
    elif signature_type == 'distribute':
        redirect_url = url_for('distribute_signature', session_id=session_id)
    elif signature_type == 'collaborative':
        redirect_url = url_for('collaborative_signature', session_id=session_id)
    else:  # sequential
        redirect_url = url_for('sequential_signature', session_id=session_id)
    
    return jsonify({'success': True, 'redirect_url': redirect_url})

@app.route('/single_signature/<session_id>', methods=['GET', 'POST'])
@login_required
def single_signature(session_id):
    """单人签名页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session or signature_session.signature_type != 'single':
        flash('Session does not exist or signature type mismatch', 'error')
        return redirect(url_for('dashboard'))
    
    form = SingleSignatureForm()
    
    # 添加调试信息
    if request.method == 'POST':
        print(f"POST请求接收到，表单数据: {request.form}")
        print(f"表单验证结果: {form.validate_on_submit()}")
        print(f"表单错误: {form.errors}")
    
    if form.validate_on_submit():
        try:
            print(f"开始处理单人签名设置...")
            
            # 生成签名链接
            signature_url = url_for('sign_document', session_id=session_id, _external=True)
            print(f"生成签名链接: {signature_url}")
            
            # 生成二维码
            qr_filename = f"qr_{session_id}.png"
            qr_path = os.path.join('static', qr_filename)
            print(f"生成二维码路径: {qr_path}")
            
            qr_result = generate_qr_code(signature_url, qr_path)
            print(f"二维码生成结果: {qr_result}")
            
            # 更新会话信息
            signature_session.signer_name = form.signer_name.data
            signature_session.signer_email = form.signer_email.data
            signature_session.signer_phone = form.signer_phone.data
            signature_session.status = 'ready'
            signature_session.signature_url = signature_url
            signature_session.qr_code_path = qr_filename
            
            print(f"更新会话信息完成")
            
            # 先提交再发邮件（避免事务回滚后签名人收到死链邮件）
            db.session.commit()
            print(f"数据库提交成功")
            
            # 发送邮件
            if form.signer_email.data:
                print(f"准备发送邮件到: {form.signer_email.data}")
                email_config = get_user_email_config(current_user)
                if email_config:
                    print(f"找到邮件配置")
                    
                    # 使用英文邮件模板
                    email_template = create_multilingual_signature_email_template(
                        signer_name=form.signer_name.data,
                        document_name=get_document_display_name(signature_session),
                        signature_url=signature_url,
                        sender_name=current_user.display_name,
                        language='en'
                    )
                    
                    # 使用英文邮件主题
                    email_subject = f"Document Signature Request: {get_document_display_name(signature_session)}"
                    
                    success, message = send_email_with_config(
                        to_email=form.signer_email.data,
                        subject=email_subject,
                        body=email_template,
                        email_config=email_config
                    )
                    
                    print(f"邮件发送结果: {success}, 消息: {message}")
                    
                    if success:
                        flash('Email sent', 'success')
                    else:
                        flash(f'Email sending failed: {message}', 'warning')
                else:
                    print(f"未找到邮件配置")
                    flash('Please configure email settings first', 'warning')
            else:
                print(f"跳过邮件发送: email={form.signer_email.data}")
            
            db.session.commit()
            print(f"数据库提交成功")
            flash('Single signature setup completed', 'success')
            return redirect(url_for('signature_status', session_id=session_id))
            
        except Exception as e:
            print(f"处理异常: {str(e)}")
            import traceback
            traceback.print_exc()
            db.session.rollback()
            flash(f'Setup failed: {str(e)}', 'error')
    elif request.method == 'POST':
        # 表单验证失败，显示错误
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'{field}: {error}', 'error')
    
    return render_template('single_signature.html', form=form, session=signature_session)

@app.route('/distribute_signature/<session_id>', methods=['GET', 'POST'])
@login_required
def distribute_signature(session_id):
    """分发签名页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session or signature_session.signature_type != 'distribute':
        flash('Session does not exist or signature type mismatch', 'error')
        return redirect(url_for('dashboard'))
    
    form = DistributeSignatureForm()
    
    # 添加调试信息
    if request.method == 'POST':
        print(f"分发签名POST请求接收到，表单数据: {request.form}")
        print(f"表单验证结果: {form.validate_on_submit()}")
        print(f"表单错误: {form.errors}")
    
    if form.validate_on_submit():
        try:
            print(f"开始处理分发签名设置...")
            
            # 处理动态签名人字段
            signers_data = []
            i = 0
            while True:
                name_key = f'signer_name_{i}'
                email_key = f'signer_email_{i}'
                phone_key = f'signer_phone_{i}'
                
                if name_key not in request.form:
                    break
                
                name = request.form.get(name_key, '').strip()
                email = request.form.get(email_key, '').strip()
                phone = request.form.get(phone_key, '').strip()
                
                if name and email:  # 至少需要姓名和邮箱
                    signers_data.append({
                        'name': name,
                        'email': email,
                        'phone': phone
                    })
                
                i += 1
            
            print(f"解析后的签名人数据: {signers_data}")
            
            if not signers_data:
                flash('Please add at least one signer', 'error')
                return render_template('distribute_signature.html', form=form, session=signature_session)
            
            # 检查是否已经存在分发记录，避免重复创建
            existing_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            if existing_distributions > 0:
                flash('This session has already set signers, please do not set again', 'error')
                return render_template('distribute_signature.html', form=form, session=signature_session)
            
            # 为每个签名人创建分发记录
            # 使用新的邮件配置系统
            email_config = get_user_email_config(current_user)
            print(f"邮件配置: {'存在' if email_config else '不存在'}")
            pending_emails = []  # 先收集、commit 后再统一发送（避免事务回滚后产生死链邮件）
            
            for signer in signers_data:
                print(f"处理签名人: {signer}")
                # 生成独立的签名链接
                distribution_id = str(uuid.uuid4()).replace('-', '')
                signature_url = url_for('sign_document', session_id=session_id, distribution_id=distribution_id, _external=True)
                print(f"生成签名链接: {signature_url}")
                
                # 创建分发记录
                distribution = DistributionRecord(
                    id=distribution_id,
                    session_id=session_id,
                    signer_name=signer['name'],
                    signer_email=signer['email'],
                    signer_phone=signer['phone'],
                    signature_url=signature_url,
                    status='pending'
                )
                db.session.add(distribution)
                print(f"创建分发记录: {distribution_id}")
                
                # 构建邮件内容（发送推迟到 commit 之后）
                if email_config:
                    print(f"准备发送邮件到: {signer['email']}")
                    
                    # 使用自定义邮件主题和内容，如果有的话
                    if form.email_subject.data:
                        email_subject = form.email_subject.data
                    else:
                        # 使用英文邮件主题
                        email_subject = f"Document Signature Request: {get_document_display_name(signature_session)}"
                    
                    if form.email_content.data:
                        # 如果用户提供了自定义内容，直接使用
                        email_template = form.email_content.data
                    else:
                        # 使用英文邮件模板
                        email_template = create_multilingual_signature_email_template(
                            signer_name=signer['name'],
                            document_name=get_document_display_name(signature_session),
                            signature_url=signature_url,
                            sender_name=current_user.display_name,
                            language='en'
                        )
                    
                    pending_emails.append((signer['email'], email_subject, email_template))
                else:
                    print(f"跳过邮件发送: email_config={'存在' if email_config else '不存在'}")
            
            # 更新会话状态
            signature_session.status = 'distributed'
            db.session.commit()
            print(f"数据库提交成功")
            
            # commit 成功后统一发送邀请邮件（单封失败不影响已创建的分发记录）
            for to_email, subject, body in pending_emails:
                try:
                    success, message = send_email_with_config(
                        to_email=to_email,
                        subject=subject,
                        body=body,
                        email_config=email_config
                    )
                    print(f"邮件发送结果: {success}, 消息: {message}")
                except Exception as email_err:
                    print(f"邮件发送失败: {email_err}")
            
            flash(f'Successfully distributed to {len(signers_data)} signers', 'success')
            return redirect(url_for('signature_status', session_id=session_id))
            
        except Exception as e:
            print(f"处理异常: {str(e)}")
            import traceback
            traceback.print_exc()
            db.session.rollback()
            flash(f'Distribution failed: {str(e)}', 'error')
    elif request.method == 'POST':
        # 表单验证失败，显示错误
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'{field}: {error}', 'error')
    
    return render_template('distribute_signature.html', form=form, session=signature_session)

@app.route('/collaborative_signature/<session_id>', methods=['GET', 'POST'])
@login_required
def collaborative_signature(session_id):
    """多人合签页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session or signature_session.signature_type != 'collaborative':
        flash('Session does not exist or signature type mismatch', 'error')
        return redirect(url_for('dashboard'))
    
    # 获取签名区域
    areas = SignatureArea.query.filter_by(session_id=session_id).all()
    form = CollaborativeSignatureForm()
    
    if form.validate_on_submit():
        try:
            # 处理区域分配数据
            assignments_data = request.form.get('assignments_data')
            if not assignments_data:
                flash('Please complete area assignment', 'error')
                return render_template('collaborative_signature.html', form=form, session=signature_session, areas=areas)
            
            assignments = json.loads(assignments_data)
            if not assignments:
                flash('Please complete area assignment', 'error')
                return render_template('collaborative_signature.html', form=form, session=signature_session, areas=areas)
            
            # 检查是否已经存在分发记录，避免重复创建
            existing_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            if existing_distributions > 0:
                flash('This session has already set signers, please do not set again', 'error')
                return render_template('collaborative_signature.html', form=form, session=signature_session, areas=areas)
            
            email_config = get_user_email_config(current_user)
            pending_emails = []  # 先收集、commit 后再统一发送（避免事务回滚后产生死链邮件）
            
            # 按签名人分组区域分配
            signer_assignments = {}
            for assignment in assignments:
                area_id = assignment['area_id']
                signer_name = assignment['signer_name']
                signer_email = assignment['signer_email']
                signer_phone = assignment.get('signer_phone', '')
                
                # 创建签名人标识（基于姓名和邮箱）
                signer_key = f"{signer_name}|{signer_email}"
                
                if signer_key not in signer_assignments:
                    signer_assignments[signer_key] = {
                        'name': signer_name,
                        'email': signer_email,
                        'phone': signer_phone,
                        'areas': []
                    }
                
                signer_assignments[signer_key]['areas'].append(area_id)
            
            # 为每个签名人创建一个分发记录，包含其负责的所有区域
            for signer_key, signer_info in signer_assignments.items():
                distribution_id = str(uuid.uuid4()).replace('-', '')
                
                # 创建包含所有负责区域的签名链接
                area_ids = ','.join(signer_info['areas'])
                signature_url = url_for('sign_document', 
                                      session_id=session_id, 
                                      distribution_id=distribution_id,
                                      area_ids=area_ids,
                                      _external=True)
                
                # 创建分发记录（使用第一个区域ID作为主要区域，其他区域在metadata中存储）
                distribution = DistributionRecord(
                    id=distribution_id,
                    session_id=session_id,
                    area_id=signer_info['areas'][0],  # 主要区域
                    signer_name=signer_info['name'],
                    signer_email=signer_info['email'],
                    signer_phone=signer_info['phone'],
                    signature_url=signature_url,
                    status='pending',
                    extra_data=json.dumps({'assigned_areas': signer_info['areas']})  # 存储所有分配的区域
                )
                db.session.add(distribution)
                
                # 发送邮件
                if email_config and signer_info['email']:
                    # 获取区域信息用于邮件内容
                    area_names = []
                    for area_id in signer_info['areas']:
                        area = next((a for a in areas if str(a.id) == area_id), None)
                        if area:
                            area_type = 'Signature' if area.area_type == 'signature' else 'Date'
                            area_name = area.label or f"{area_type} Area"
                            area_names.append(f"{area_name} (Page {area.page_num + 1})")
                    
                    area_info = ", ".join(area_names)
                    
                    # 使用英文区域信息
                    area_info_en = f"Assigned Areas: {area_info}"
                    
                    # 使用英文邮件模板
                    email_template = create_multilingual_signature_email_template(
                        signer_name=signer_info['name'],
                        document_name=get_document_display_name(signature_session),
                        signature_url=signature_url,
                        sender_name=current_user.display_name,
                        area_info=area_info_en,
                        language='en'
                    )
                    
                    # 使用英文邮件主题
                    email_subject = f"Document Signature Request: {get_document_display_name(signature_session)}"
                    
                    # 收集邮件，commit 后统一发送（单封失败不影响已创建的分发记录）
                    pending_emails.append((signer_info['email'], email_subject, email_template))
            
            # 更新会话状态
            signature_session.status = 'collaborative'
            db.session.commit()
            
            # commit 成功后统一发送邀请邮件（单封失败不影响已创建的分发记录）
            for to_email, subject, body in pending_emails:
                try:
                    send_email_with_config(
                        to_email=to_email,
                        subject=subject,
                        body=body,
                        email_config=email_config
                    )
                except Exception as email_err:
                    print(f"邮件发送失败: {email_err}")
            
            flash('Collaborative signature setup completed', 'success')
            return redirect(url_for('signature_status', session_id=session_id))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Setup failed: {str(e)}', 'error')
            print(f"Collaborative signature setup error: {e}")
    
    return render_template('collaborative_signature.html', form=form, session=signature_session, areas=areas)

@app.route('/sequential_signature/<session_id>', methods=['GET', 'POST'])
@login_required
def sequential_signature(session_id):
    """顺序签名页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session or signature_session.signature_type != 'sequential':
        flash('Session does not exist or signature type mismatch', 'error')
        return redirect(url_for('dashboard'))
    
    # 获取签名区域
    areas = SignatureArea.query.filter_by(session_id=session_id).all()
    form = SequentialSignatureForm()
    
    if form.validate_on_submit():
        try:
            # 处理顺序签名人数据
            signers_data = []
            i = 0
            while True:
                name_key = f'signer_name_{i}'
                email_key = f'signer_email_{i}'
                phone_key = f'signer_phone_{i}'
                order_key = f'signer_order_{i}'
                areas_key = f'signer_areas_{i}'
                
                if name_key not in request.form:
                    break
                
                name = request.form.get(name_key, '').strip()
                email = request.form.get(email_key, '').strip()
                phone = request.form.get(phone_key, '').strip()
                order = int(request.form.get(order_key, i + 1))
                area_ids = request.form.getlist(areas_key)  # 获取多选区域ID列表
                
                if name and email and area_ids:  # 需要姓名、邮箱和至少一个区域
                    signers_data.append({
                        'name': name,
                        'email': email,
                        'phone': phone,
                        'order': order,
                        'area_ids': area_ids  # 改为区域ID列表
                    })
                
                i += 1
            
            if not signers_data:
                flash('Please add at least one signer', 'error')
                return render_template('sequential_signature.html', form=form, session=signature_session, areas=areas)
            
            # 按顺序排序
            signers_data.sort(key=lambda x: x['order'])
            
            # 获取邮件配置
            email_config = get_user_email_config(current_user)
            pending_emails = []  # 先收集、commit 后再统一发送（避免事务回滚后产生死链邮件）
            
            # 检查是否已经存在分发记录，避免重复创建
            existing_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            if existing_distributions > 0:
                flash('This session has already set signers, please do not set again', 'error')
                return render_template('sequential_signature.html', form=form, session=signature_session, areas=areas)
            
            # 为每个签名人分配指定的签名区域并创建分发记录
            for index, signer in enumerate(signers_data):
                # 为每个签名人创建一个分发记录（包含所有区域）
                distribution_id = str(uuid.uuid4()).replace('-', '')
                
                # 更新所有分配给该签名人的区域信息
                for area_id in signer['area_ids']:
                    assigned_area = SignatureArea.query.filter_by(
                        id=area_id, 
                        session_id=session_id
                    ).first()
                    
                    if not assigned_area:
                        flash(f'Signature area does not exist: {area_id}', 'error')
                        return render_template('sequential_signature.html', form=form, session=signature_session, areas=areas)
                    
                    # 更新签名区域的分配信息
                    assigned_area.assigned_signer_name = signer['name']
                    assigned_area.assigned_signer_email = signer['email']
                    # 保存原始标签，避免影响后续处理
                    if not hasattr(assigned_area, 'original_label'):
                        assigned_area.original_label = assigned_area.label
                    assigned_area.label = f"{assigned_area.original_label or 'Signature Area'} - {signer['name']} (Step {signer['order']})"
                
                # 生成签名链接
                signature_url = url_for('sign_document', 
                                      session_id=session_id, 
                                      distribution_id=distribution_id,
                                      _external=True)
                
                # 为每个签名人创建一个分发记录（包含所有区域）
                distribution = DistributionRecord(
                    id=distribution_id,
                    session_id=session_id,
                    signer_name=signer['name'],
                    signer_email=signer['email'],
                    signer_phone=signer['phone'],
                    signature_url=signature_url,
                    status='pending' if index == 0 else 'waiting',  # 第一个为pending，其他为waiting
                    extra_data=json.dumps({
                        'order': signer['order'],
                        'is_sequential': True,
                        'current_step': index + 1,
                        'total_steps': len(signers_data),
                        'assigned_areas': signer['area_ids']  # 记录分配的所有区域
                    })
                )
                db.session.add(distribution)
                
                # 只给第一个签名人发送邮件（每个签名人只发送一次，不管有多少个区域）
                if index == 0 and email_config:
                    print(f"准备发送邮件给第一个签名人: {signer['name']} ({signer['email']})")
                    print(f"邮件配置存在: {email_config is not None}")
                    print(f"自动发送邮件通知")
                    
                    # 获取该签名人的分发记录
                    signer_distribution = DistributionRecord.query.filter_by(
                        session_id=session_id,
                        signer_email=signer['email']
                    ).first()
                    
                    if signer_distribution:
                        signature_url = signer_distribution.signature_url
                        print(f"使用签名链接: {signature_url}")
                        
                        # 获取所有分配给该签名人的区域信息
                        assigned_areas = []
                        if signer_distribution.extra_data:
                            extra_data = json.loads(signer_distribution.extra_data)
                            area_ids = extra_data.get('assigned_areas', [])
                        else:
                            # 如果没有extra_data，获取所有区域
                            area_ids = []
                        
                        # 获取区域详细信息
                        for area_id in area_ids:
                            area = SignatureArea.query.filter_by(id=area_id).first()
                            if area:
                                assigned_areas.append({
                                    'id': area.id,
                                    'label': area.label or 'Signature Area',
                                    'page_num': area.page_num + 1,
                                    'x': area.x,
                                    'y': area.y
                                })
                        
                        print(f"分配给签名人的区域: {assigned_areas}")
                        
                        # 使用英文顺序签名模板
                        email_template = create_sequential_signature_email_template(
                            signer_name=signer['name'],
                            document_name=get_document_display_name(signature_session),
                            signature_url=signature_url,
                            sender_name=current_user.display_name,
                            current_step=signer['order'],
                            total_steps=len(signers_data),
                            assigned_areas=assigned_areas
                        )
                        email_subject = f"Document Signature Request - Step {signer['order']} of {len(signers_data)}"
                        
                        # 收集邮件，commit 后统一发送（避免事务回滚后产生死链邮件）
                        pending_emails.append((signer['email'], email_subject, email_template))
                    else:
                        print(f"未找到第一个签名人的分发记录")
            
            # 更新会话状态
            signature_session.status = 'sequential'
            db.session.commit()
            
            # commit 成功后统一发送邀请邮件（单封失败不影响已创建的分发记录）
            for to_email, subject, body in pending_emails:
                try:
                    send_email_with_config(
                        to_email=to_email,
                        subject=subject,
                        body=body,
                        email_config=email_config
                    )
                except Exception as email_err:
                    print(f"邮件发送失败: {email_err}")
            
            flash('Sequential signature setup completed', 'success')
            return redirect(url_for('signature_status', session_id=session_id))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Setup failed: {str(e)}', 'error')
            print(f"顺序签名设置错误: {e}")
    
    return render_template('sequential_signature.html', form=form, session=signature_session, areas=areas)

@app.route('/signature_status/<session_id>')
@login_required
def signature_status(session_id):
    """签名状态页面"""
    signature_session = _get_session_viewable(session_id)  # 所有者或 admin 可查看
    if not signature_session:
        flash('Session does not exist or no access permission', 'error')
        return redirect(url_for('dashboard'))
    
    # 获取分发记录和签名记录
    distributions = DistributionRecord.query.filter_by(session_id=session_id).all()
    signatures = Signature.query.filter_by(session_id=session_id).all()
    areas = SignatureArea.query.filter_by(session_id=session_id).all()
    
    return render_template('signature_status.html', 
                         session=signature_session,
                         distributions=distributions,
                         signatures=signatures,
                         areas=areas)

@app.route('/sign_document/<session_id>')
def sign_document(session_id):
    """签名文档页面（公开访问）"""
    signature_session = SignatureSession.query.filter_by(id=session_id).first()
    if not signature_session:
        flash('签名会话不存在', 'error')
        return redirect(url_for('login'))

    # 访客随心签必须使用加长 sign_token 链接
    if signature_session.is_guest and signature_session.sign_token:
        return redirect(url_for('guest_sign_document', sign_token=signature_session.sign_token))

    if getattr(signature_session, 'is_expired', lambda: False)():
        return render_template('guest_link_expired.html', session=signature_session)

    if signature_session.is_free_sign and signature_session.status == 'completed':
        return redirect(url_for('signature_already_completed', session_id=session_id))
    
    distribution_id = request.args.get('distribution_id')
    area_id = request.args.get('area_id')  # 单个区域ID（向后兼容）
    area_ids = request.args.get('area_ids')  # 多个区域ID，逗号分隔
    
    # 如果有分发ID，验证分发记录
    distribution = None
    if distribution_id:
        distribution = DistributionRecord.query.filter_by(id=distribution_id, session_id=session_id).first()
        if not distribution:
            flash('签名链接无效', 'error')
            return redirect(url_for('login'))
        
        # 检查是否已经签名完成
        if distribution.status == 'signed':
            # 跳转到重复签名提示页面
            return redirect(url_for('signature_already_completed', session_id=session_id))
    
    # 获取签名区域
    areas_query = SignatureArea.query.filter_by(session_id=session_id).all()
    
    # 根据参数过滤区域
    if area_ids:
        # 多个区域ID（协同签名）
        area_id_list = area_ids.split(',')
        areas_query = [area for area in areas_query if str(area.id) in area_id_list]
    elif area_id:
        # 单个区域ID（向后兼容）
        areas_query = [area for area in areas_query if str(area.id) == area_id]
    elif distribution and distribution.extra_data:
        # 从分发记录的extra_data中获取分配的区域
        try:
            metadata = json.loads(distribution.extra_data)
            assigned_areas = metadata.get('assigned_areas', [])
            if assigned_areas:
                areas_query = [area for area in areas_query if str(area.id) in assigned_areas]
        except (json.JSONDecodeError, TypeError, AttributeError):
            # 如果JSON解析失败或extra_data为None，使用所有区域
            pass
    
    # 将SignatureArea对象转换为字典
    areas = []
    for area in areas_query:
        areas.append({
            'id': area.id,
            'page_num': area.page_num,
            'area_type': area.area_type,
            'x': area.x,
            'y': area.y,
            'width': area.width,
            'height': area.height,
            'label': area.label or ''
        })
    
    return render_template('sign_document.html', 
                         session=signature_session,
                         distribution=distribution,
                         areas=areas,
                         is_free_sign=signature_session.is_free_sign or False)

@app.route('/download_partial_signatures/<session_id>')
@login_required
def download_partial_signatures(session_id):
    """下载部分已签名的文档"""
    try:
        # 验证会话所有权
        signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
        if not signature_session:
            flash('Session does not exist or no access permission', 'error')
            return redirect(url_for('dashboard'))
        
        # 检查是否有已签名的区域
        signed_count = Signature.query.filter_by(session_id=session_id).count()
        if signed_count == 0:
            flash('没有找到已签名的区域', 'error')
            return redirect(url_for('signature_status', session_id=session_id))
        
        # 生成部分签名文档
        output_path = merge_partial_signatures(session_id)
        
        # 生成下载文件名
        timestamp = get_beijing_timestamp()
        display_name = get_document_display_name(signature_session)
        download_filename = f"{display_name}_partial_signed_{timestamp}.pdf"
        
        # 返回文件下载
        return send_file(
            output_path,
            as_attachment=True,
            download_name=download_filename,
            mimetype='application/pdf'
        )
        
    except Exception as e:
        print(f"下载部分签名文档失败: {e}")
        flash(f'下载失败: {str(e)}', 'error')
        return redirect(url_for('signature_status', session_id=session_id))

@app.route('/download_all_signatures/<session_id>')
@login_required
def download_all_signatures(session_id):
    """发起人下载所有签名合体文件"""
    try:
        # 验证会话所有权
        signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
        if not signature_session:
            flash('Session does not exist or no access permission', 'error')
            return redirect(url_for('dashboard'))
        
        # 检查是否有已签名的区域
        signed_count = Signature.query.filter_by(session_id=session_id).count()
        if signed_count == 0:
            flash('没有找到已签名的区域', 'error')
            return redirect(url_for('signature_status', session_id=session_id))
        
        # 生成所有签名合体文档
        output_path = merge_partial_signatures(session_id)
        
        # 生成下载文件名
        timestamp = get_beijing_timestamp()
        display_name = get_document_display_name(signature_session)
        download_filename = f"{display_name}_all_signatures_{timestamp}.pdf"
        
        # 返回文件下载
        return send_file(
            output_path,
            as_attachment=True,
            download_name=download_filename,
            mimetype='application/pdf'
        )
        
    except Exception as e:
        print(f"下载所有签名文档失败: {e}")
        flash(f'下载失败: {str(e)}', 'error')
        return redirect(url_for('signature_status', session_id=session_id))

@app.route('/submit_signature/<session_id>', methods=['POST'])
def submit_signature(session_id):
    """提交签名"""
    signature_session = SignatureSession.query.filter_by(id=session_id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': '签名会话不存在'})

    if signature_session.is_guest:
        return jsonify({'success': False, 'message': '请使用完整的访客签名链接提交'})

    if getattr(signature_session, 'is_expired', lambda: False)():
        return jsonify({'success': False, 'message': '此签名链接已过期'})

    # 安全：已取消/已完成的会话拒绝提交（与访客签名路径的行为保持一致）
    if signature_session.status in ('cancelled', 'completed'):
        return jsonify({'success': False, 'message': '此会话已取消或已完成，无法提交签名'})

    # 访客以外的完整多人签逻辑保留下方原实现
    try:
        data = request.json
        signatures_data = data.get('signatures', [])
        signer_name = data.get('signer_name')
        distribution_id = data.get('distribution_id')

        if signature_session.is_free_sign and not signatures_data:
            return jsonify({'success': False, 'message': '请先在文档上书写内容后再提交'})

        # 安全：校验分发记录——必须属于本会话且尚未签署；
        # 签名人姓名以分发记录为准，不信任客户端提交（防冒充与跨会话篡改）
        distribution = None
        if distribution_id:
            distribution = DistributionRecord.query.filter_by(
                id=distribution_id, session_id=session_id
            ).first()
            if not distribution:
                return jsonify({'success': False, 'message': '签名链接无效或已失效'})
            if distribution.status == 'signed':
                return jsonify({'success': False, 'message': '该分发记录已完成签名，请勿重复提交'})
            # 顺序签名：只有当前激活（pending）的步骤可提交，禁止越序签名
            if signature_session.signature_type == 'sequential' and distribution.status != 'pending':
                return jsonify({'success': False, 'message': '请按顺序签名，当前轮到您之前的签名人尚未完成'})
            signer_name = distribution.signer_name

        # 安全：提交的 area_id 必须全部属于本会话
        for sig_data in signatures_data:
            area_id = sig_data.get('area_id')
            if not SignatureArea.query.filter_by(id=area_id, session_id=session_id).first():
                return jsonify({'success': False, 'message': '签名区域无效'})
        
        # 处理多个签名
        for sig_data in signatures_data:
            area_id = sig_data.get('area_id')
            signature_data = sig_data.get('signature_data')
            
            # 检查该区域是否已经有签名
            existing_signature = Signature.query.filter_by(
                session_id=session_id,
                area_id=area_id,
                distribution_id=distribution_id if distribution_id else None
            ).first()
            
            if existing_signature:
                # 更新现有签名
                existing_signature.signature_data = signature_data
                existing_signature.signed_at = get_beijing_time_naive()
            else:
                # 创建新签名记录
                signature = Signature(
                    session_id=session_id,
                    area_id=area_id,
                    signer_name=signer_name,
                    signature_data=signature_data,
                    distribution_id=distribution_id if distribution_id else None
                )
                db.session.add(signature)
        
        # 更新分发记录状态
        if distribution:
            # 检查该签名人的所有区域是否都已签名
            if distribution.extra_data:
                extra_data = json.loads(distribution.extra_data)
                assigned_areas = extra_data.get('assigned_areas', [])
            else:
                # 简单分发签名：会话的所有区域都需要签名
                # （修复：原先这里是空列表，导致下方检查恒通过、零签名也被标记为已签）
                assigned_areas = [a.id for a in SignatureArea.query.filter_by(session_id=session_id).all()]

            # 检查所有分配的区域是否都已签名
            all_signed = bool(assigned_areas)
            for area_id in assigned_areas:
                area_signature = Signature.query.filter_by(
                    session_id=session_id,
                    area_id=area_id,
                    signer_name=distribution.signer_name
                ).first()
                if not area_signature:
                    all_signed = False
                    break

            # 只有当该签名人的所有区域都签名完成后，才标记分发记录为已签名
            if all_signed:
                distribution.status = 'signed'
                distribution.signed_at = get_beijing_time_naive()
                print(f"签名人 {distribution.signer_name} 的所有区域已完成签名")
            else:
                print(f"签名人 {distribution.signer_name} 还有区域未完成签名")
        
        # 检查会话是否完成的逻辑
        session_completed = False
        
        if signature_session.signature_type == 'single':
            if signature_session.is_free_sign:
                session_completed = len(signatures_data) > 0
            else:
                total_areas = SignatureArea.query.filter_by(session_id=session_id).count()
                signed_areas = Signature.query.filter_by(session_id=session_id).count()
                session_completed = signed_areas >= total_areas
            
        elif signature_session.signature_type == 'distribute':
            # 分发签名：检查是否所有分发记录都已签名
            total_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            signed_distributions = DistributionRecord.query.filter_by(session_id=session_id, status='signed').count()
            session_completed = signed_distributions >= total_distributions
            
        elif signature_session.signature_type == 'collaborative':
            # 协作签名：检查是否所有分发记录都已签名（每个区域分配给特定签名人）
            total_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            signed_distributions = DistributionRecord.query.filter_by(session_id=session_id, status='signed').count()
            session_completed = signed_distributions >= total_distributions
            
        elif signature_session.signature_type == 'sequential':
            # 顺序签名：检查是否所有分发记录都已签名
            total_distributions = DistributionRecord.query.filter_by(session_id=session_id).count()
            signed_distributions = DistributionRecord.query.filter_by(session_id=session_id, status='signed').count()
            session_completed = signed_distributions >= total_distributions
            
            # 如果当前签名人完成签名，激活下一个签名人
            if distribution and not session_completed:
                try:
                    current_distribution = distribution  # 上方已校验其属于本会话
                    if current_distribution and current_distribution.status == 'signed':
                        # 查找下一个等待中的签名人（按顺序排序）
                        waiting_distributions = DistributionRecord.query.filter_by(
                            session_id=session_id,
                            status='waiting'
                        ).all()
                        
                        # 按顺序排序
                        next_distribution = None
                        if waiting_distributions:
                            # 解析extra_data中的order字段进行排序
                            def get_order(x):
                                if x.extra_data:
                                    try:
                                        return json.loads(x.extra_data).get('order', 999)
                                    except (json.JSONDecodeError, TypeError):
                                        return 999
                                else:
                                    return 999
                            
                            sorted_distributions = sorted(waiting_distributions, key=get_order)
                            next_distribution = sorted_distributions[0]
                        
                        if next_distribution:
                            print(f"找到下一个签名人: {next_distribution.signer_name} ({next_distribution.signer_email})")
                            # 激活下一个签名人
                            next_distribution.status = 'pending'
                            
                            # 先提交状态变更再发邮件（避免事务回滚后下一位收到死链邮件）
                            db.session.commit()
                            
                            # 发送邮件通知下一个签名人
                            # 获取文档发起人的邮件配置
                            session_owner = User.query.filter_by(id=signature_session.user_id).first()
                            email_config = get_user_email_config(session_owner) if session_owner else None
                            print(f"邮件配置存在: {email_config is not None}")
                            if email_config:
                                try:
                                    # 解析extra_data获取顺序信息
                                    if next_distribution.extra_data:
                                        extra_data = json.loads(next_distribution.extra_data)
                                        order = extra_data.get('order', 1)
                                        total_steps = extra_data.get('total_steps', 1)
                                    else:
                                        order = 1
                                        total_steps = 1
                                    
                                    # 获取下一个签名人的区域信息
                                    assigned_areas = []
                                    if next_distribution.extra_data:
                                        extra_data = json.loads(next_distribution.extra_data)
                                        area_ids = extra_data.get('assigned_areas', [])
                                    else:
                                        # 如果没有extra_data，获取所有区域
                                        area_ids = []
                                    
                                    # 获取区域详细信息
                                    for area_id in area_ids:
                                        area = SignatureArea.query.filter_by(id=area_id).first()
                                        if area:
                                            assigned_areas.append({
                                                'id': area.id,
                                                'label': area.label or 'Signature Area',
                                                'page_num': area.page_num + 1,
                                                'x': area.x,
                                                'y': area.y
                                            })
                                    
                                    print(f"下一个签名人的区域: {assigned_areas}")
                                    
                                    # 使用英文顺序签名模板
                                    email_template = create_sequential_signature_email_template(
                                        signer_name=next_distribution.signer_name,
                                        document_name=get_document_display_name(signature_session),
                                        signature_url=next_distribution.signature_url,
                                        sender_name=session_owner.display_name if session_owner else 'Document Initiator',
                                        current_step=order,
                                        total_steps=total_steps,
                                        assigned_areas=assigned_areas
                                    )
                                    email_subject = f"Document Signature Request - Step {order} of {total_steps}"
                                    
                                    print(f"发送邮件到下一个签名人: {next_distribution.signer_email}")
                                    print(f"邮件主题: {email_subject}")
                                    send_email_with_config(
                                        to_email=next_distribution.signer_email,
                                        subject=email_subject,
                                        body=email_template,
                                        email_config=email_config
                                    )
                                    print(f"下一个签名人邮件发送成功: {next_distribution.signer_email}")
                                except Exception as e:
                                    print(f"发送下一个签名人邮件失败: {e}")
                            
                            db.session.commit()
                except Exception as e:
                    print(f"激活下一个签名人失败: {e}")
        
        # 获取签字人姓名用于重定向（分发签名已在上方取自分发记录，不信任客户端值）
        if not signer_name:
            signer_name = data.get('signer_name', 'Signer')
        
        # 判断是否应该发送邮件通知
        should_send_email = False
        
        if signature_session.signature_type == 'single':
            # 单人签名：一个人完成就算完成
            should_send_email = True
            
        elif signature_session.signature_type == 'distribute':
            # 分发签名：每个人签完都算一次完成
            should_send_email = True
            
        elif signature_session.signature_type in ['collaborative', 'sequential']:
            # 协作签名和顺序签名：所有人签完才算完成。
            # 按分发记录状态判断（原实现按 distinct signer_name 计数，
            # 重名或一人两名时完成邮件永远不发）
            should_send_email = session_completed
            
            print(f"Signature completion check - session_completed: {session_completed}")
        
        # 更新会话状态
        if session_completed:
            signature_session.status = 'completed'
            
            # 生成包含所有签名的最终文档
            if signature_session.signature_type in ['collaborative', 'sequential']:
                try:
                    generate_final_collaborative_document(signature_session.id)
                except Exception as e:
                    print(f"生成最终文档失败: {e}")
            elif signature_session.signature_type == 'single':
                try:
                    merge_partial_signatures(session_id)
                    print(f"单人/随心签文档已生成: {session_id}")
                except Exception as e:
                    print(f"生成单人签名文档失败: {e}")
        
        db.session.commit()
        
        # 发送签名完成通知邮件（在最终文档生成后发送）
        if should_send_email:
            try:
                from utils import send_signature_completion_notification
                
                send_signature_completion_notification(
                    session_id=session_id,
                    signer_name=signer_name,
                    signature_type=signature_session.signature_type
                )
                print(f"Signature completion notification sent for {signature_session.signature_type} signature")
            except Exception as e:
                print(f"Failed to send completion notification email: {e}")
        else:
            print(f"Signature completion notification not sent - {signature_session.signature_type} signature not fully completed")
        
        return jsonify({
            'success': True, 
            'message': '签名提交成功',
            'redirect_url': url_for('signature_completed', session_id=session_id, signer_name=signer_name, _external=True)
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'签名提交失败: {str(e)}'})

def generate_final_collaborative_document(session_id):
    """生成协作签名和顺序签名的最终文档（包含所有签名）"""
    try:
        import fitz  # PyMuPDF
        from PIL import Image
        import io
        import base64
        import json
        import time
        
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            return None
        
        # 查找原始PDF文件
        original_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], signature_session.unique_filename)
        if not os.path.exists(original_pdf_path):
            print(f"原始PDF文件不存在: {original_pdf_path}")
            return None
            
        print(f"生成最终协作文档，原始文件: {original_pdf_path}")
        doc = fitz.open(original_pdf_path)
        
        # 获取所有签名和签名区域
        signatures = Signature.query.filter_by(session_id=session_id).all()
        signature_areas = SignatureArea.query.filter_by(session_id=session_id).all()
        
        # 创建区域ID到签名的映射
        area_signatures = {sig.area_id: sig for sig in signatures}
        
        # 处理每个签名区域
        for area in signature_areas:
            if area.id not in area_signatures:
                continue
            
            signature = area_signatures[area.id]
            signature_data = json.loads(signature.signature_data)
            
            # 获取对应页面
            page = doc[area.page_num]
            
            pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
                page, area.x, area.y, area.width, area.height
            )
            
            if signature_data['type'] in ('draw', 'free_page'):
                if insert_image_signature_on_pdf_page(
                    page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height
                ):
                    print(f"已插入签名: page {area.page_num}, type={signature_data['type']}")
                
            elif signature_data['type'] == 'date':
                # 处理日期签名
                date_text = signature_data['display']
                
                # 计算字体大小
                font_size = min(pdf_height * 0.6, pdf_width / len(date_text) * 1.2)
                font_size = max(font_size, 8)
                
                # 在PDF中插入日期文本
                text_y = pdf_y + pdf_height * 0.7
                page.insert_text(
                    (pdf_x + 5, text_y),
                    date_text,
                    fontsize=font_size,
                    color=(0, 0, 0)
                )
        
        # 生成最终文档文件名
        timestamp = int(time.time())
        final_filename = f"{session_id}_final_collaborative_{timestamp}.pdf"
        final_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], final_filename)
        save_pdf_optimized(doc, final_pdf_path)
        doc.close()
        
        print(f"最终协作文档已生成: {final_pdf_path}")
        return final_filename
        
    except Exception as e:
        print(f"生成最终文档失败: {e}")
        import traceback
        traceback.print_exc()
        return None

# ===== 设置页面路由 =====


@app.route('/settings/email', methods=['GET', 'POST'])
@login_required
def email_settings():
    """邮件设置页面"""
    # 获取系统默认邮件配置
    system_config = SystemEmailConfig.get_default()
    
    # 获取用户的邮件配置列表
    user_configs = UserEmailConfig.query.filter_by(
        user_id=current_user.id, 
        is_active=True
    ).all()
    
    # 邮件偏好表单
    preference_form = EmailPreferenceForm()
    if preference_form.validate_on_submit():
        return redirect(url_for('email_preference'))
    
    return render_template('settings/email.html', 
                         system_config=system_config,
                         user_configs=user_configs,
                         preference_form=preference_form)

@app.route('/settings/email_preference', methods=['POST'])
@login_required
def email_preference():
    """更新邮件偏好设置"""
    try:
        preference = request.form.get('email_preference')
        default_config_id = request.form.get('default_email_config_id')
        
        if preference not in ['system', 'custom']:
            flash('无效的邮件偏好设置', 'error')
            return redirect(url_for('email_settings'))
        
        current_user.email_preference = preference
        
        if preference == 'custom' and default_config_id:
            # 验证配置是否属于当前用户
            config = UserEmailConfig.query.filter_by(
                id=int(default_config_id),
                user_id=current_user.id,
                is_active=True
            ).first()
            if config:
                current_user.default_email_config_id = config.id
            else:
                flash('选择的邮件配置无效', 'error')
                return redirect(url_for('email_settings'))
        else:
            current_user.default_email_config_id = None
        
        db.session.commit()
        flash('邮件偏好设置已保存', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'保存失败: {str(e)}', 'error')
    
    return redirect(url_for('email_settings'))

@app.route('/settings/manage_email_config', methods=['POST'])
@login_required
def manage_email_config():
    """管理用户邮件配置（新增/编辑）"""
    try:
        config_id = request.form.get('config_id')
        name = request.form.get('name')
        smtp_server = request.form.get('smtp_server')
        smtp_port = int(request.form.get('smtp_port', 587))
        smtp_username = request.form.get('smtp_username')
        smtp_password = request.form.get('smtp_password')
        use_tls = 'use_tls' in request.form
        sender_name = request.form.get('sender_name')
        sender_email = request.form.get('sender_email')
        theme_color = request.form.get('theme_color', '#007bff')
        email_signature = request.form.get('email_signature', '')
        
        if config_id:
            # 编辑现有配置
            config = UserEmailConfig.query.filter_by(
                id=int(config_id),
                user_id=current_user.id
            ).first()
            
            if not config:
                flash('配置不存在', 'error')
                return redirect(url_for('email_settings'))
            
            # 保留原密码如果没有输入新密码
            original_password = config.smtp_password
        else:
            # 创建新配置
            config = UserEmailConfig(user_id=current_user.id)
            original_password = None
        
        # 更新配置
        config.name = name
        config.smtp_server = smtp_server
        config.smtp_port = smtp_port
        config.smtp_username = smtp_username
        config.use_tls = use_tls
        config.sender_name = sender_name
        config.sender_email = sender_email
        config.theme_color = theme_color
        config.email_signature = email_signature
        
        # 处理密码
        if smtp_password and smtp_password.strip():
            config.smtp_password = smtp_password
        elif original_password:
            config.smtp_password = original_password
        
        if not config_id:
            db.session.add(config)
        
        db.session.commit()
        flash('邮件配置已保存', 'success')
        
    except Exception as e:
        db.session.rollback()
        flash(f'保存失败: {str(e)}', 'error')
    
    return redirect(url_for('email_settings'))

@app.route('/api/email_config/<int:config_id>')
@login_required
def get_email_config(config_id):
    """获取邮件配置详情"""
    try:
        config = UserEmailConfig.query.filter_by(
            id=config_id,
            user_id=current_user.id
        ).first()
        
        if not config:
            return jsonify({'success': False, 'message': '配置不存在'})
        
        return jsonify({
            'success': True,
            'config': {
                'id': config.id,
                'name': config.name,
                'smtp_server': config.smtp_server,
                'smtp_port': config.smtp_port,
                'smtp_username': config.smtp_username,
                'use_tls': config.use_tls,
                'sender_name': config.sender_name,
                'sender_email': config.sender_email,
                'theme_color': config.theme_color,
                'email_signature': config.email_signature
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/email_config/<int:config_id>', methods=['DELETE'])
@login_required
def delete_email_config(config_id):
    """删除邮件配置"""
    try:
        config = UserEmailConfig.query.filter_by(
            id=config_id,
            user_id=current_user.id
        ).first()
        
        if not config:
            return jsonify({'success': False, 'message': '配置不存在'})
        
        # 如果是默认配置，先清除默认设置
        if current_user.default_email_config_id == config.id:
            current_user.default_email_config_id = None
            current_user.email_preference = 'system'
        
        db.session.delete(config)
        db.session.commit()
        
        return jsonify({'success': True, 'message': '配置已删除'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/test_email', methods=['POST'])
@login_required
def test_email():
    """测试邮件发送"""
    try:
        data = request.json
        test_email_addr = data.get('test_email')
        config_id = data.get('config_id')  # 可选的配置ID
        
        if not test_email_addr:
            return jsonify({'success': False, 'message': '请提供测试邮箱地址'})
        
        # 如果指定了config_id，使用特定的配置
        if config_id:
            email_config = UserEmailConfig.query.filter_by(
                id=int(config_id),
                user_id=current_user.id,
                is_active=True
            ).first()
            if not email_config:
                return jsonify({'success': False, 'message': '指定的邮件配置不存在'})
        else:
            # 否则使用用户的默认邮件配置
            email_config = get_user_email_config(current_user)
            if not email_config:
                return jsonify({'success': False, 'message': '请先配置邮件设置'})
        
        # 发送测试邮件
        success, message = send_email_with_config(
            to_email=test_email_addr,
            subject='DocSign Email Configuration Test',
            body=f'''
            <h2>Email Configuration Test Successful!</h2>
            <p>Congratulations! Your SMTP configuration has been set up correctly.</p>
            <p>Configuration Details:</p>
            <ul>
                <li>Configuration Name: {email_config.name}</li>
                <li>SMTP Server: {email_config.smtp_server}:{email_config.smtp_port}</li>
                <li>Sender: {email_config.sender_name} &lt;{email_config.sender_email}&gt;</li>
            </ul>
            <p>You can now use DocSign to send signature invitation emails.</p>
            <hr>
            <small>This is an automatically sent test email, please do not reply.</small>
            ''',
            email_config=email_config
        )
        
        return jsonify({'success': success, 'message': message})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/test_email_config', methods=['POST'])
@login_required
def test_email_config():
    """测试特定的邮件配置（管理员功能）"""
    # 权限检查 - 只有admin用户可以访问
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        data = request.json
        config_id = data.get('config_id')
        test_email_addr = data.get('test_email')
        
        if not config_id:
            return jsonify({'success': False, 'message': '配置ID不能为空'})
        
        if not test_email_addr:
            return jsonify({'success': False, 'message': '请提供测试邮箱地址'})
        
        # 获取用户邮件配置
        user_config = UserEmailConfig.query.filter_by(id=config_id, is_active=True).first()
        if not user_config:
            return jsonify({'success': False, 'message': '邮件配置不存在'})
        
        # 使用指定的配置发送测试邮件
        success, message = send_email_with_config(
            to_email=test_email_addr,
            subject='DocSign Email Configuration Test',
            body=f'''
            <h2>Email Configuration Test Successful!</h2>
            <p>Congratulations! Configuration "{user_config.name}" has been set up correctly.</p>
            <p>Configuration Details:</p>
            <ul>
                <li>SMTP Server: {user_config.smtp_server}:{user_config.smtp_port}</li>
                <li>Sender: {user_config.sender_name} &lt;{user_config.sender_email}&gt;</li>
                <li>Owner: {user_config.user.username}</li>
            </ul>
            <p>This configuration can now be set as the system default configuration.</p>
            <hr>
            <small>This is an automatically sent test email, please do not reply.</small>
            ''',
            email_config=user_config
        )
        
        return jsonify({'success': success, 'message': message})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/settings/profile', methods=['GET', 'POST'])
@login_required
def profile_settings():
    """个人资料设置"""
    form = ProfileForm(obj=current_user)
    
    # 确保语言字段正确初始化
    if request.method == 'GET':
        # 如果用户没有设置语言偏好，使用当前session中的语言
        if not current_user.language:
            form.language.data = get_current_language()
        else:
            form.language.data = current_user.language
    
    if form.validate_on_submit():
        try:
            current_user.display_name = form.display_name.data
            
            # SSO用户不允许修改邮箱地址
            if current_user.user_type != 'sso':
                current_user.email = form.email.data
            else:
                # 对于SSO用户，确保邮箱地址不被修改
                if form.email.data != current_user.email:
                    flash('SSO用户的邮箱地址不能修改', 'warning')
                    return redirect(url_for('profile_settings'))
            
            # 如果语言设置发生变化，同时更新session
            old_language = current_user.language
            new_language = form.language.data
            current_user.language = new_language
            
            db.session.commit()
            
            # 同步更新session中的语言设置
            if old_language != new_language:
                session['language'] = new_language
            
            flash('个人资料已更新', 'success')
            return redirect(url_for('profile_settings'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'更新失败: {str(e)}', 'error')
    
    return render_template('settings/profile.html', form=form)

# 添加路由别名以保持兼容性
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    """个人资料页面（别名）"""
    return profile_settings()

@app.route('/settings/password', methods=['GET', 'POST'])
@login_required
def password_settings():
    """密码设置"""
    form = PasswordChangeForm()
    
    if form.validate_on_submit():
        if not current_user.password_hash:
            # SSO 用户没有本地密码（password_hash=None），原实现直接 .encode() 导致 500
            flash('该账号通过 SSO 创建，未设置本地密码，不支持修改密码', 'warning')
        elif check_password(form.current_password.data, current_user.password_hash):
            current_user.password_hash = hash_password(form.new_password.data)
            db.session.commit()
            flash('密码已更新', 'success')
            return redirect(url_for('password_settings'))
        else:
            flash('当前密码错误', 'error')
    
    return render_template('settings/password.html', form=form)

# 添加路由别名以保持兼容性
@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    """修改密码页面（别名）"""
    return password_settings()

@app.route('/my_signatures')
@login_required
def my_signatures():
    """我签过的文档页面"""
    try:
        from flask import request
        from sqlalchemy import and_, or_
        
        # 获取分页参数
        page = request.args.get('page', 1, type=int)
        per_page = 10
        
        # 查询当前用户签过的文档
        # 通过DistributionRecord表查找，然后关联到Signature、SignatureSession和User表
        signatures_query = db.session.query(
            Signature,
            SignatureSession,
            User,
            DistributionRecord
        ).join(
            DistributionRecord, Signature.distribution_id == DistributionRecord.id
        ).join(
            SignatureSession, Signature.session_id == SignatureSession.id
        ).join(
            User, SignatureSession.user_id == User.id
        ).filter(
            DistributionRecord.signer_email == current_user.email
        ).order_by(
            Signature.signed_at.desc()
        )
        
        # 分页
        pagination = signatures_query.paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        # 处理数据
        signatures = []
        for signature, session, initiator, distribution in pagination.items:
            # 获取文档显示名称
            document_name = get_document_display_name(session)
            
            # 格式化日期
            from timezone_utils import get_beijing_datetime_str
            initiated_datetime = session.created_at.strftime('%Y-%m-%d %H:%M:%S')
            signed_datetime = signature.signed_at.strftime('%Y-%m-%d %H:%M:%S') if signature.signed_at else 'N/A'
            
            # 签名类型显示
            type_display_map = {
                'single': 'Single Signature',
                'distribute': 'Distributed Signature', 
                'collaborative': 'Collaborative Signature',
                'sequential': 'Sequential Signature'
            }
            
            # 签名类型徽章颜色
            type_badge_map = {
                'single': 'primary',
                'distribute': 'info',
                'collaborative': 'success', 
                'sequential': 'warning'
            }
            
            signatures.append({
                'session_id': session.id,
                'area_id': signature.area_id,
                'document_name': document_name,
                'session_name': session.session_name,
                'initiator_name': initiator.display_name or initiator.username,
                'initiator_email': initiator.email,
                'signature_type': session.signature_type,
                'signature_type_display': type_display_map.get(session.signature_type, session.signature_type),
                'type_badge_color': type_badge_map.get(session.signature_type, 'secondary'),
                'initiated_date': initiated_datetime.split(' ')[0],
                'initiated_time': initiated_datetime.split(' ')[1],
                'signed_date': signed_datetime.split(' ')[0] if signed_datetime != 'N/A' else 'N/A',
                'signed_time': signed_datetime.split(' ')[1] if signed_datetime != 'N/A' else 'N/A',
                'session_status': session.status
            })
        
        return render_template('my_signatures.html', 
                             signatures=signatures, 
                             pagination=pagination)
                             
    except Exception as e:
        print(f"Error in my_signatures: {e}")
        import traceback
        traceback.print_exc()
        flash('Failed to load signatures', 'error')
        return redirect(url_for('dashboard'))

@app.route('/api/view_signed_document/<session_id>/<area_id>')
@login_required
def view_signed_document(session_id, area_id):
    """查看签名文档的API"""
    try:
        # 验证用户是否有权限查看这个文档
        # 通过DistributionRecord来验证用户权限
        signature = db.session.query(Signature).join(
            DistributionRecord, Signature.distribution_id == DistributionRecord.id
        ).filter(
            Signature.session_id == session_id,
            Signature.area_id == area_id,
            DistributionRecord.signer_email == current_user.email
        ).first()
        
        if not signature:
            return jsonify({'success': False, 'message': 'Signature not found or access denied'})
        
        # 获取会话信息
        session = SignatureSession.query.get(session_id)
        if not session:
            return jsonify({'success': False, 'message': 'Session not found'})
        
        # 获取区域信息
        area = SignatureArea.query.get(area_id)
        if not area:
            return jsonify({'success': False, 'message': 'Area not found'})
        
        # 格式化签名时间
        signed_datetime = signature.signed_at.strftime('%Y-%m-%d %H:%M:%S') if signature.signed_at else 'N/A'
        
        return jsonify({
            'success': True,
            'document_name': get_document_display_name(session),
            'area_label': area.label or 'Signature Area',
            'signer_name': signature.signer_name,
            'signed_date': signed_datetime,
            'signature_type': session.signature_type
        })
        
    except Exception as e:
        print(f"Error in view_signed_document: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/view_my_signature/<session_id>/<area_id>')
@login_required
def view_my_signature(session_id, area_id):
    """查看我的签名API"""
    try:
        # 验证用户是否有权限查看这个签名
        signature = db.session.query(Signature).join(
            DistributionRecord, Signature.distribution_id == DistributionRecord.id
        ).filter(
            Signature.session_id == session_id,
            Signature.area_id == area_id,
            DistributionRecord.signer_email == current_user.email
        ).first()
        
        if not signature:
            return jsonify({'success': False, 'message': 'Signature not found or access denied'})
        
        # 获取会话信息
        session = SignatureSession.query.get(session_id)
        if not session:
            return jsonify({'success': False, 'message': 'Session not found'})
        
        # 获取区域信息
        area = SignatureArea.query.get(area_id)
        if not area:
            return jsonify({'success': False, 'message': 'Area not found'})
        
        # 格式化签名时间
        signed_datetime = signature.signed_at.strftime('%Y-%m-%d %H:%M:%S') if signature.signed_at else 'N/A'
        
        return jsonify({
            'success': True,
            'document_name': get_document_display_name(session),
            'area_label': area.label or 'Signature Area',
            'signer_name': signature.signer_name,
            'signed_date': signed_datetime,
            'signature_type': session.signature_type
        })
        
    except Exception as e:
        print(f"Error in view_my_signature: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/download_my_signature/<session_id>/<area_id>')
@login_required
def download_my_signature(session_id, area_id):
    """下载只包含我的签名的PDF"""
    try:
        from flask import send_file
        import os
        import tempfile
        
        # 验证用户权限 - 支持所有签名类型
        signature_session = SignatureSession.query.get(session_id)
        if not signature_session:
            return jsonify({'success': False, 'message': 'Session not found'})
        
        signature = None
        if signature_session.signature_type == 'single':
            # 单人签名：直接查询Signature，验证session的signer_email
            signature = Signature.query.filter_by(
                session_id=session_id,
                area_id=area_id
            ).first()
            if signature and signature_session.signer_email != current_user.email:
                signature = None
        else:
            # 其他类型：通过DistributionRecord查询
            signature = db.session.query(Signature).join(
                DistributionRecord, Signature.distribution_id == DistributionRecord.id
            ).filter(
                Signature.session_id == session_id,
                Signature.area_id == area_id,
                DistributionRecord.signer_email == current_user.email
            ).first()
        
        if not signature:
            return jsonify({'success': False, 'message': 'Signature not found or access denied'})
        
        # 获取会话信息
        session = SignatureSession.query.get(session_id)
        if not session:
            return jsonify({'success': False, 'message': 'Session not found'})
        
        # 生成只包含用户签名的PDF
        from utils import generate_my_signature_pdf
        pdf_path = generate_my_signature_pdf(session_id, area_id, current_user.email)
        
        if not pdf_path or not os.path.exists(pdf_path):
            return jsonify({'success': False, 'message': 'Failed to generate PDF'})
        
        # 生成文件名
        document_name = get_document_display_name(session)
        safe_filename = "".join(c for c in document_name if c.isalnum() or c in (' ', '-', '_')).rstrip()
        filename = f"{safe_filename}_my_signature.pdf"
        
        return send_file(
            pdf_path,
            as_attachment=True,
            download_name=filename,
            mimetype='application/pdf'
        )
        
    except Exception as e:
        print(f"Error in download_my_signature: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/generate_my_signature_pdf/<session_id>/<area_id>')
@login_required
def generate_my_signature_pdf_api(session_id, area_id):
    """生成我的签名PDF并返回URL"""
    try:
        # 验证用户权限 - 支持所有签名类型
        signature_session = SignatureSession.query.get(session_id)
        if not signature_session:
            return jsonify({'success': False, 'message': 'Session not found'})
        
        signature = None
        if signature_session.signature_type == 'single':
            # 单人签名：直接查询Signature，验证session的signer_email
            signature = Signature.query.filter_by(
                session_id=session_id,
                area_id=area_id
            ).first()
            if signature and signature_session.signer_email != current_user.email:
                signature = None
        else:
            # 其他类型：通过DistributionRecord查询
            signature = db.session.query(Signature).join(
                DistributionRecord, Signature.distribution_id == DistributionRecord.id
            ).filter(
                Signature.session_id == session_id,
                Signature.area_id == area_id,
                DistributionRecord.signer_email == current_user.email
            ).first()
        
        if not signature:
            return jsonify({'success': False, 'message': 'Signature not found or access denied'})
        
        # 生成只包含用户签名的PDF
        from utils import generate_my_signature_pdf
        pdf_path = generate_my_signature_pdf(session_id, area_id, current_user.email)
        
        if not pdf_path or not os.path.exists(pdf_path):
            return jsonify({'success': False, 'message': 'Failed to generate PDF'})
        
        # 生成PDF访问URL
        pdf_url = f"/api/view_pdf/{os.path.basename(pdf_path)}"
        
        return jsonify({
            'success': True,
            'pdf_url': pdf_url
        })  # 不返回服务器文件系统路径（信息泄露）
        
    except Exception as e:
        print(f"Error in generate_my_signature_pdf_api: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/view_pdf/<filename>')
@login_required
def view_pdf(filename):
    """查看PDF文件（仅允许访问本人会话目录下的文件；admin 可访问全部）"""
    try:
        from flask import send_file
        import os
        
        # 查找PDF文件（output/ 按 output/<session_id>/xxx.pdf 组织）
        # 安全：校验文件所属会话的归属，防止任何登录用户凭文件名读取他人的已签文档
        pdf_path = None
        for root, dirs, files in os.walk('output'):
            if filename in files:
                candidate = os.path.join(root, filename)
                rel = os.path.relpath(candidate, 'output')
                owner_session_id = rel.split(os.sep)[0]
                owner_session = SignatureSession.query.filter_by(id=owner_session_id).first()
                if owner_session and (current_user.role == 'admin' or owner_session.user_id == current_user.id):
                    pdf_path = candidate
                    break
        
        if not pdf_path or not os.path.exists(pdf_path):
            return "PDF file not found or access denied", 404
        
        return send_file(
            pdf_path,
            mimetype='application/pdf',
            as_attachment=False
        )
        
    except Exception as e:
        print(f"Error in view_pdf: {e}")
        return "Error loading PDF", 500

@app.route('/api/generate_signed_document_pdf/<session_id>')
@login_required
def generate_signed_document_pdf_api(session_id):
    """生成签名文档PDF并返回URL"""
    try:
        signer_name = request.args.get('signer')
        
        # 验证用户权限
        session = SignatureSession.query.get(session_id)
        if not session or session.user_id != current_user.id:
            return jsonify({'success': False, 'message': 'Access denied'})
        
        # 生成PDF文件
        from utils import generate_signed_pdf_for_email
        pdf_path = generate_signed_pdf_for_email(session_id, signer_filter=signer_name)
        
        if not pdf_path or not os.path.exists(pdf_path):
            return jsonify({'success': False, 'message': 'Failed to generate PDF'})
        
        # 生成PDF访问URL
        pdf_url = f"/api/view_pdf/{os.path.basename(pdf_path)}"
        
        return jsonify({
            'success': True,
            'pdf_url': pdf_url
        })  # 不返回服务器文件系统路径（信息泄露）
        
    except Exception as e:
        print(f"Error in generate_signed_document_pdf_api: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/generate_all_signatures_pdf/<session_id>')
@login_required
def generate_all_signatures_pdf_api(session_id):
    """生成所有签名合并PDF并返回URL"""
    try:
        # 验证用户权限
        session = SignatureSession.query.get(session_id)
        if not session or session.user_id != current_user.id:
            return jsonify({'success': False, 'message': 'Access denied'})
        
        # 生成PDF文件
        from utils import generate_signed_pdf_for_email
        pdf_path = generate_signed_pdf_for_email(session_id, signer_filter=None)
        
        if not pdf_path or not os.path.exists(pdf_path):
            return jsonify({'success': False, 'message': 'Failed to generate PDF'})
        
        # 生成PDF访问URL
        pdf_url = f"/api/view_pdf/{os.path.basename(pdf_path)}"
        
        return jsonify({
            'success': True,
            'pdf_url': pdf_url
        })  # 不返回服务器文件系统路径（信息泄露）
        
    except Exception as e:
        print(f"Error in generate_all_signatures_pdf_api: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/generate_partial_signatures_pdf/<session_id>')
@login_required
def generate_partial_signatures_pdf_api(session_id):
    """生成部分签名PDF并返回URL"""
    try:
        # 验证用户权限
        session = SignatureSession.query.get(session_id)
        if not session or session.user_id != current_user.id:
            return jsonify({'success': False, 'message': 'Access denied'})
        
        # 生成PDF文件
        from utils import generate_signed_pdf_for_email
        pdf_path = generate_signed_pdf_for_email(session_id, signer_filter=None)
        
        if not pdf_path or not os.path.exists(pdf_path):
            return jsonify({'success': False, 'message': 'Failed to generate PDF'})
        
        # 生成PDF访问URL
        pdf_url = f"/api/view_pdf/{os.path.basename(pdf_path)}"
        
        return jsonify({
            'success': True,
            'pdf_url': pdf_url
        })  # 不返回服务器文件系统路径（信息泄露）
        
    except Exception as e:
        print(f"Error in generate_partial_signatures_pdf_api: {e}")
        return jsonify({'success': False, 'message': str(e)})

@app.route('/api/delete_account', methods=['DELETE'])
@login_required
def delete_account():
    """删除用户账户"""
    try:
        print(f"删除账户请求 - 用户ID: {current_user.id}, 用户名: {current_user.username}")
        
        user_id = current_user.id
        username = current_user.username
        
        # 删除用户相关的所有数据
        # 首先删除签名记录
        signatures_deleted = Signature.query.join(SignatureSession).filter(SignatureSession.user_id == user_id).delete(synchronize_session=False)
        print(f"Deleted {signatures_deleted} signature records")
        
        # 删除分发记录
        distributions_deleted = DistributionRecord.query.join(SignatureSession).filter(SignatureSession.user_id == user_id).delete(synchronize_session=False)
        print(f"Deleted {distributions_deleted} distribution records")
        
        # 删除签名区域
        areas_deleted = SignatureArea.query.join(SignatureSession).filter(SignatureSession.user_id == user_id).delete(synchronize_session=False)
        print(f"Deleted {areas_deleted} signature areas")
        
        # 删除签名会话
        sessions_deleted = SignatureSession.query.filter_by(user_id=user_id).delete()
        print(f"Deleted {sessions_deleted} signature sessions")
        
        # 删除用户邮件配置
        user_email_configs_deleted = UserEmailConfig.query.filter_by(user_id=user_id).delete()
        print(f"Deleted {user_email_configs_deleted} user email configurations")
        
        # 删除用户
        db.session.delete(current_user)
        db.session.commit()
        
        print(f"用户 {username} 已成功删除")
        
        # 登出用户
        logout_user()
        
        return jsonify({'success': True, 'message': '账户已删除'})
        
    except Exception as e:
        print(f"删除账户失败: {str(e)}")
        import traceback
        traceback.print_exc()
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)})

@app.route('/edit_session/<session_id>')
@login_required
def edit_session(session_id):
    """编辑会话页面"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        flash('Session does not exist or no access permission', 'error')
        return redirect(url_for('dashboard'))
    
    # 根据会话状态决定可以编辑的内容
    if signature_session.status == 'completed':
        flash('已完成的会话无法编辑', 'warning')
        return redirect(url_for('signature_status', session_id=session_id))
    
    # 重定向到相应的编辑页面
    if signature_session.status in ['draft', 'areas_defined']:
        return redirect(url_for('define_areas', session_id=session_id))
    elif signature_session.status == 'type_selected':
        return redirect(url_for('select_signature_type', session_id=session_id))
    elif signature_session.is_free_sign and signature_session.status == 'ready':
        return redirect(url_for('signature_status', session_id=session_id))
    elif signature_session.signature_type == 'single':
        return redirect(url_for('single_signature', session_id=session_id))
    elif signature_session.signature_type == 'distribute':
        return redirect(url_for('distribute_signature', session_id=session_id))
    elif signature_session.signature_type == 'collaborative':
        return redirect(url_for('collaborative_signature', session_id=session_id))
    elif signature_session.signature_type == 'sequential':
        return redirect(url_for('sequential_signature', session_id=session_id))
    else:
        return redirect(url_for('signature_status', session_id=session_id))

@app.route('/cancel_session/<session_id>', methods=['POST'])
@login_required
def cancel_session(session_id):
    """取消会话"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': 'Session does not exist or no access permission'})
    
    if signature_session.status == 'completed':
        return jsonify({'success': False, 'message': '已完成的会话无法取消'})
    
    try:
        # 更新会话状态为已取消
        signature_session.status = 'cancelled'
        db.session.commit()
        
        return jsonify({'success': True, 'message': '会话已取消'})
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'取消失败: {str(e)}'})

@app.route('/send_reminder/<session_id>', methods=['POST'])
@login_required
def send_reminder(session_id):
    """发送提醒邮件"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        return jsonify({'success': False, 'message': 'Session does not exist or no access permission'})
    
    try:
        # 获取邮件配置
        email_config = get_user_email_config(current_user)
        if not email_config:
            flash('请先配置邮件设置', 'error')
            return redirect(url_for('signature_status', session_id=session_id))
        
        # 获取待签名的分发记录
        pending_distributions = DistributionRecord.query.filter_by(
            session_id=session_id, 
            status='pending'
        ).all()
        
        # single（单人签名）会话从不写 distribution_records，签名人信息保存在会话本身上。
        # 因此无分发记录时回退到会话的签名人作为提醒对象，否则 single 会话永远发不出提醒。
        remind_targets = [
            {
                'signer_name': d.signer_name,
                'signer_email': d.signer_email,
                'signature_url': d.signature_url,
            }
            for d in pending_distributions
        ]
        
        if not remind_targets and signature_session.signature_type == 'single':
            if signature_session.status == 'completed':
                return jsonify({'success': False, 'message': '所有签名都已完成，无需发送提醒邮件'})
            if not signature_session.signer_email:
                return jsonify({'success': False, 'message': '该会话未填写签名人邮箱，无法发送提醒邮件'})
            remind_targets = [{
                'signer_name': signature_session.signer_name or 'Signer',
                'signer_email': signature_session.signer_email,
                'signature_url': signature_session.signature_url,
            }]
        
        if not remind_targets:
            return jsonify({'success': False, 'message': '没有待签名的记录'})
        
        sent_count = 0
        failed_messages = []
        for target in remind_targets:
            # 创建英文提醒邮件模板
            email_template = f"""
            <h2>Signature Reminder</h2>
            <p>Dear {target['signer_name']},</p>
            <p>This is a friendly reminder that you have a document pending your signature:</p>
            <p><strong>Document Name:</strong> {get_document_display_name(signature_session)}</p>
            <p>Please click the link below to complete your signature:</p>
            <p><a href="{target['signature_url']}" class="btn btn-primary">Sign Now</a></p>
            <p>If you have any questions, please contact us.</p>
            <p>Thank you!</p>
            <hr>
            <small>This is an automatically sent reminder email.</small>
            """
            
            success, message = send_email_with_config(
                to_email=target['signer_email'],
                subject=f"Signature Reminder: {get_document_display_name(signature_session)}",
                body=email_template,
                email_config=email_config
            )
            
            if success:
                sent_count += 1
            else:
                failed_messages.append(message)
        
        if sent_count == 0:
            detail = failed_messages[0] if failed_messages else '未知错误'
            return jsonify({'success': False, 'message': f'提醒邮件发送失败: {detail}'})
        
        return jsonify({
            'success': True, 
            'message': f'已发送 {sent_count} 封提醒邮件'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'发送失败: {str(e)}'})

@app.route('/session_detail/<session_id>')
@login_required
def session_detail(session_id):
    """会话详情页面"""
    return signature_status(session_id)

@app.route('/download_signed_document/<session_id>')
@login_required
def download_signed_document(session_id):
    """下载已签名的文档"""
    signature_session = SignatureSession.query.filter_by(id=session_id, user_id=current_user.id).first()
    if not signature_session:
        flash('签名会话不存在', 'error')
        return redirect(url_for('dashboard'))
    
    # 获取签名人过滤参数
    signer_filter = request.args.get('signer')
    
    # 如果指定了签名人，检查是否有该签名人的签名
    if signer_filter:
        signer_signatures = Signature.query.filter_by(session_id=session_id, signer_name=signer_filter).all()
        if not signer_signatures:
            flash(f'未找到签名人 {signer_filter} 的签名', 'warning')
            return redirect(url_for('signature_status', session_id=session_id))
    else:
        # 如果没有指定签名人，检查是否有任何签名
        all_signatures = Signature.query.filter_by(session_id=session_id).all()
        if not all_signatures:
            flash('文档尚未有任何签名', 'warning')
            return redirect(url_for('signature_status', session_id=session_id))

    try:
        import fitz  # PyMuPDF
        from PIL import Image
        import io
        import base64
        import json
        
        # 未指定签名人时：复用统一合并逻辑——正确处理同一区域多人的多个签名。
        # （下方自定义渲染路径按 area_id 字典折叠，distribute 模式会静默丢失其他签名人的签名）
        if not signer_filter:
            output_path = merge_partial_signatures(signature_session.id)
            if not output_path or not os.path.exists(output_path):
                flash('生成签名文档失败', 'error')
                return redirect(url_for('signature_status', session_id=session_id))
            download_name = f"{get_document_display_name(signature_session)}_signed.pdf"
            return send_file(
                output_path,
                as_attachment=True,
                download_name=download_name,
                mimetype='application/pdf'
            )

        # 修复：正确查找原始PDF文件路径
        # 首先尝试使用unique_filename（这是正确的存储方式）
        original_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], signature_session.unique_filename)
        
        # 如果不存在，尝试其他可能的路径
        if not os.path.exists(original_pdf_path):
            # 尝试旧的错误路径（向后兼容）
            original_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{signature_session.id}_pdf")
            
            # 如果还是不存在，尝试在子目录中查找
            if not os.path.exists(original_pdf_path):
                original_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], signature_session.id, signature_session.filename)
        
        if not os.path.exists(original_pdf_path):
            flash('原始文档文件不存在', 'error')
            return redirect(url_for('signature_status', session_id=session_id))
            
        print(f"找到原始PDF文件: {original_pdf_path}")
        doc = fitz.open(original_pdf_path)
        
        # 获取签名和签名区域（根据签名人过滤）
        if signer_filter:
            signatures = Signature.query.filter_by(session_id=signature_session.id, signer_name=signer_filter).all()
        else:
            signatures = Signature.query.filter_by(session_id=signature_session.id).all()
            
        signature_areas = SignatureArea.query.filter_by(session_id=signature_session.id).all()
        
        # 创建区域ID到签名列表的映射（不折叠：一个区域可能有多条签名记录）
        area_signatures = {}
        for sig in signatures:
            area_signatures.setdefault(sig.area_id, []).append(sig)

        # 收集所有签名人邮箱用于文件命名
        signer_emails = set()

        # 处理每个签名区域
        for area in signature_areas:
            if area.id not in area_signatures:
                continue
            if area.page_num >= len(doc):
                continue

            # 获取对应页面
            page = doc[area.page_num]

            print(f"PDF页面 {area.page_num} 尺寸: {page.rect.width} x {page.rect.height}")

            pdf_x, pdf_y, pdf_width, pdf_height = convert_area_percent_to_pdf_rect(
                page, area.x, area.y, area.width, area.height
            )

            print(f"转换后PDF坐标: ({pdf_x:.1f}, {pdf_y:.1f}, {pdf_width:.1f}x{pdf_height:.1f})")

            # 逐条渲染该区域的所有签名
            for signature in area_signatures[area.id]:
                signature_data = json.loads(signature.signature_data)

                # 收集签名人邮箱
                if signature.distribution_id:
                    sig_distribution = DistributionRecord.query.filter_by(id=signature.distribution_id).first()
                    if sig_distribution and sig_distribution.signer_email:
                        signer_emails.add(sig_distribution.signer_email)
                elif signature_session.signer_email:
                    signer_emails.add(signature_session.signer_email)

                if signature_data['type'] in ('draw', 'free_page'):
                    if insert_image_signature_on_pdf_page(
                        page, signature_data, pdf_x, pdf_y, pdf_width, pdf_height
                    ):
                        print(f"已插入签名: page {area.page_num}, type={signature_data['type']}")

                elif signature_data['type'] == 'date':
                    # 处理日期签名
                    date_text = signature_data['display']

                    # 固定字体大小为10号
                    font_size = 10

                    # 计算文本的精确居中位置
                    text_width = len(date_text) * font_size * 0.6
                    text_x = pdf_x + (pdf_width - text_width) / 2
                    text_height = font_size * 1.2
                    text_y = pdf_y + (pdf_height - text_height) / 2 + text_height * 0.8

                    page.insert_text(
                        (text_x, text_y),
                        date_text,
                        fontsize=font_size,
                        color=(0.4, 0.4, 0.4),
                        fontname="Times-Italic"
                    )
        
        # 生成随机文件名保存已签名PDF（加随机后缀，避免同一秒内并发生成时互相覆盖）
        timestamp = f"{int(time.time())}_{uuid.uuid4().hex[:8]}"
        if signer_filter:
            signed_filename = f"{signature_session.id}_signed_{signer_filter}_{timestamp}.pdf"
        else:
            signed_filename = f"{signature_session.id}_signed_{timestamp}.pdf"
        signed_pdf_path = os.path.join(app.config['UPLOAD_FOLDER'], signed_filename)
        save_pdf_optimized(doc, signed_pdf_path)
        doc.close()
        
        print(f"已签名PDF保存到: {signed_pdf_path}")
        
        # 生成下载文件名：原始文件名+签名人+signed.pdf
        original_name = get_document_display_name(signature_session)
        if signer_filter:
            download_name = f"{original_name}_{signer_filter}_signed.pdf"
        else:
            download_name = f"{original_name}_signed.pdf"
        
        print(f"下载文件名: {download_name}")
        
        return send_file(
            signed_pdf_path,
            as_attachment=True,
            download_name=download_name,
            mimetype='application/pdf'
        )
        
    except Exception as e:
        print(f"下载失败: {str(e)}")
        import traceback
        traceback.print_exc()
        flash(f'下载失败: {str(e)}', 'error')
        return redirect(url_for('signature_status', session_id=session_id))

def cleanup_old_signed_files():
    """清理超过24小时的已签名PDF文件"""
    try:
        import glob
        import time
        
        # 查找所有已签名的PDF文件
        signed_files = glob.glob(os.path.join(app.config['UPLOAD_FOLDER'], "*_signed_*.pdf"))
        current_time = time.time()
        
        cleaned_count = 0
        for file_path in signed_files:
            try:
                # 获取文件修改时间
                file_mtime = os.path.getmtime(file_path)
                
                # 如果文件超过24小时（86400秒），删除它
                if current_time - file_mtime > 86400:
                    os.remove(file_path)
                    print(f"清理旧签名文件: {file_path}")
                    cleaned_count += 1
            except Exception as e:
                print(f"清理文件失败 {file_path}: {e}")
        
        return cleaned_count
                
    except Exception as e:
        print(f"清理旧签名文件失败: {e}")
        return 0

def run_startup_maintenance():
    """启动时的轻量文件生命周期维护（幂等；逐条容错，多 worker 并发执行安全）

    - output/：<session_id>/ 子目录下的合并/生成产物可由 uploads 原件与签名记录
      按需重新生成，超过 30 天未写入的会话目录予以清理（下载路由需要时会自动重建）。
    - 其余目录不自动清理：uploads/ 是用户原始文档、authservice/data 是密码与日志，
      均不可再生，只允许通过管理功能显式删除。
    """
    try:
        import shutil
        import time
        now = time.time()
        
        output_root = app.config['OUTPUT_FOLDER']
        if not os.path.isdir(output_root):
            return
        for name in os.listdir(output_root):
            dir_path = os.path.join(output_root, name)
            try:
                if not os.path.isdir(dir_path):
                    continue
                # 目录 mtime 会在其条目增删时更新，可近似代表"最后一次生成时间"
                if now - os.path.getmtime(dir_path) > 30 * 86400:
                    shutil.rmtree(dir_path, ignore_errors=True)
                    print(f"startup maintenance: removed stale output dir {dir_path}")
            except Exception as e:
                print(f"startup maintenance: skip {dir_path}: {e}")
    except Exception as e:
        print(f"startup maintenance skipped: {e}")

@app.template_global()
def _(key):
    """翻译函数"""
    try:
        result = get_text(key)
        # 确保结果不为None，并且是字符串类型
        if result is None or not isinstance(result, str):
            print(f"警告: 翻译键 '{key}' 返回了无效值: {result}")
            return str(key)  # 返回键本身作为备用，确保是字符串
        return result
    except Exception as e:
        print(f"翻译函数出错: key='{key}', error={e}")
        return str(key)  # 返回键本身作为备用，确保是字符串

@app.template_global()
def get_lang():
    """获取当前语言"""
    return get_current_language()

@app.template_global()
def get_filename_without_ext(filename):
    """获取不带扩展名的文件名"""
    if filename:
        return os.path.splitext(filename)[0]
    return filename

@app.template_global()
def get_document_display_name(signature_session):
    """获取文档的显示名称"""
    if not signature_session:
        return "Document"
    
    # 如果filename是"pdf"，尝试从unique_filename中提取
    if signature_session.filename == 'pdf' and signature_session.unique_filename:
        # unique_filename格式: session_id_原始文件名
        parts = signature_session.unique_filename.split('_', 1)
        if len(parts) > 1:
            # 获取原始文件名部分，去掉扩展名
            original_name = os.path.splitext(parts[1])[0]
            if original_name and original_name != 'pdf':
                return original_name
    
    # 如果filename不是"pdf"，直接使用
    if signature_session.filename and signature_session.filename != 'pdf':
        return os.path.splitext(signature_session.filename)[0]
    
    # 最后的回退选项
    return signature_session.session_name or "Document"

# 语言切换路由
@app.route('/switch_language/<lang>')
def switch_language(lang):
    """切换语言（登录/未登录均可，返回来源页）"""
    if set_language(lang):
        # 未登录访客减少打断，不强制 flash
        if current_user.is_authenticated:
            flash(get_text('language_switched', lang), 'success')
    referrer = request.referrer
    if referrer and referrer.startswith(request.host_url):
        return redirect(referrer)
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('guest_free_sign'))

@app.route('/admin/system_email_config', methods=['GET', 'POST'])
@login_required
def admin_system_email_config():
    """系统邮件配置管理（管理员功能）"""
    # 简单权限检查 - 只有admin用户可以访问
    if current_user.role != 'admin':
        flash('您没有权限访问此页面', 'error')
        return redirect(url_for('dashboard'))
    
    from forms import SystemEmailConfigForm
    
    # 获取当前系统默认配置
    system_config = SystemEmailConfig.get_default()
    
    # 获取所有用户的邮件配置
    user_configs = UserEmailConfig.query.filter_by(is_active=True).all()
    
    form = SystemEmailConfigForm()
    
    if form.validate_on_submit():
        try:
            if system_config:
                # 更新现有配置
                system_config.name = form.name.data
                system_config.smtp_server = form.smtp_server.data
                system_config.smtp_port = form.smtp_port.data
                system_config.smtp_username = form.smtp_username.data
                if form.smtp_password.data:  # 只有输入了新密码才更新
                    system_config.smtp_password = form.smtp_password.data
                system_config.use_tls = form.use_tls.data
                system_config.sender_name = form.sender_name.data
                system_config.sender_email = form.sender_email.data
                system_config.email_signature = form.email_signature.data or ''
                system_config.is_active = True  # 简化：总是激活
                system_config.updated_at = get_beijing_time_naive()
            else:
                # 创建新的系统配置
                system_config = SystemEmailConfig(
                    name=form.name.data,
                    smtp_server=form.smtp_server.data,
                    smtp_port=form.smtp_port.data,
                    smtp_username=form.smtp_username.data,
                    smtp_password=form.smtp_password.data,
                    use_tls=form.use_tls.data,
                    sender_name=form.sender_name.data,
                    sender_email=form.sender_email.data,
                    email_signature=form.email_signature.data or '',
                    is_active=True,
                    is_default=True
                )
                db.session.add(system_config)
            
            db.session.commit()
            
            # Check if this is an AJAX request (from modal)
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'success': True, 'message': 'System email configuration updated successfully'})
            else:
                flash('System email configuration updated successfully', 'success')
                return redirect(url_for('admin_system_email_config'))
            
        except Exception as e:
            db.session.rollback()
            # Check if this is an AJAX request (from modal)
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'success': False, 'message': f'Failed to save configuration: {str(e)}'})
            else:
                flash(f'Failed to save configuration: {str(e)}', 'error')
    else:
        # Form validation failed
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
            # Return validation errors for AJAX requests
            error_messages = []
            for field, errors in form.errors.items():
                for error in errors:
                    error_messages.append(f"{field}: {error}")
            return jsonify({'success': False, 'message': 'Form validation failed: ' + '; '.join(error_messages)})
        else:
            # For regular form submissions, flash errors
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'error')
    
    # 预填充表单数据
    if system_config and request.method == 'GET':
        form.name.data = system_config.name
        form.smtp_server.data = system_config.smtp_server
        form.smtp_port.data = system_config.smtp_port
        form.smtp_username.data = system_config.smtp_username
        form.use_tls.data = system_config.use_tls
        form.sender_name.data = system_config.sender_name
        form.sender_email.data = system_config.sender_email
        form.email_signature.data = system_config.email_signature or ''
    
    return render_template('admin/system_email_config.html', 
                         form=form, 
                         system_config=system_config,
                         user_configs=user_configs)

@app.route('/admin/set_system_default', methods=['POST'])
@login_required
def set_system_default():
    """将用户配置设为系统默认配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        data = request.json
        config_id = data.get('config_id')
        
        if not config_id:
            return jsonify({'success': False, 'message': '配置ID不能为空'})
        
        # 获取用户配置
        user_config = UserEmailConfig.query.filter_by(id=config_id, is_active=True).first()
        if not user_config:
            return jsonify({'success': False, 'message': '用户配置不存在'})
        
        # 获取或创建系统配置
        system_config = SystemEmailConfig.get_default()
        
        if system_config:
            # 更新现有系统配置
            system_config.name = f"系统默认 - {user_config.name}"
            system_config.smtp_server = user_config.smtp_server
            system_config.smtp_port = user_config.smtp_port
            system_config.smtp_username = user_config.smtp_username
            system_config.smtp_password = user_config.smtp_password
            system_config.use_tls = user_config.use_tls
            system_config.sender_name = user_config.sender_name
            system_config.sender_email = user_config.sender_email
            system_config.theme_color = user_config.theme_color
            system_config.email_signature = user_config.email_signature
            system_config.updated_at = get_beijing_time_naive()
        else:
            # 创建新的系统配置
            system_config = SystemEmailConfig(
                name=f"系统默认 - {user_config.name}",
                smtp_server=user_config.smtp_server,
                smtp_port=user_config.smtp_port,
                smtp_username=user_config.smtp_username,
                smtp_password=user_config.smtp_password,
                use_tls=user_config.use_tls,
                sender_name=user_config.sender_name,
                sender_email=user_config.sender_email,
                theme_color=user_config.theme_color,
                email_signature=user_config.email_signature,
                is_active=True,
                is_default=True
            )
            db.session.add(system_config)
        
        db.session.commit()
        
        return jsonify({
            'success': True, 
            'message': f'已将"{user_config.name}"设为系统默认配置'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

# SSO配置管理
@app.route('/admin/sso')
@login_required
def admin_sso():
    """SSO配置管理页面"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('dashboard'))
    
    sso_configs = SSOConfig.query.all()
    return render_template('admin/sso_config.html', sso_configs=sso_configs)

@app.route('/admin/sso/create', methods=['GET', 'POST'])
@login_required
def admin_sso_create():
    """创建SSO配置"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('admin_sso'))
    
    if request.method == 'POST':
        try:
            # 手动验证CSRF token
            from flask_wtf.csrf import validate_csrf
            validate_csrf(request.form.get('csrf_token'))
            
            data = request.form
            
            # 创建新的SSO配置
            sso_config = SSOConfig(
                name=data['name'],
                provider=data['provider'],
                sso_type=data['sso_type'],
                saml_login_url=data.get('saml_login_url'),
                saml_logout_url=data.get('saml_logout_url'),
                entity_id=data.get('entity_id'),
                saml_certificate=data.get('saml_certificate'),
                callback_url=data.get('callback_url'),
                auto_create_user=data.get('auto_create_user') == 'on',
                default_role=data.get('default_role', 'user'),
                is_enabled=data.get('is_enabled') == 'on',
                is_default=data.get('is_default') == 'on'
            )
            
            # 如果设置为默认，取消其他默认配置
            if sso_config.is_default:
                SSOConfig.query.filter_by(is_default=True).update({'is_default': False})
            
            db.session.add(sso_config)
            db.session.commit()
            
            flash('SSO配置创建成功', 'success')
            return redirect(url_for('admin_sso'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'创建SSO配置失败: {str(e)}', 'error')
    
    return render_template('admin/sso_create.html')

@app.route('/admin/sso/<int:config_id>/edit', methods=['GET', 'POST'])
@login_required
def admin_sso_edit(config_id):
    """编辑SSO配置"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('admin_sso'))
    
    sso_config = SSOConfig.query.get_or_404(config_id)
    
    if request.method == 'POST':
        try:
            # 手动验证CSRF token
            from flask_wtf.csrf import validate_csrf
            validate_csrf(request.form.get('csrf_token'))
            
            data = request.form
            
            # 更新SSO配置
            sso_config.name = data['name']
            sso_config.provider = data['provider']
            sso_config.sso_type = data['sso_type']
            sso_config.saml_login_url = data.get('saml_login_url')
            sso_config.saml_logout_url = data.get('saml_logout_url')
            sso_config.entity_id = data.get('entity_id')
            sso_config.saml_certificate = data.get('saml_certificate')
            sso_config.callback_url = data.get('callback_url')
            sso_config.auto_create_user = data.get('auto_create_user') == 'on'
            sso_config.default_role = data.get('default_role', 'user')
            sso_config.is_enabled = data.get('is_enabled') == 'on'
            sso_config.is_default = data.get('is_default') == 'on'
            sso_config.updated_at = get_beijing_time_naive()
            
            # 如果设置为默认，取消其他默认配置
            if sso_config.is_default:
                SSOConfig.query.filter(SSOConfig.id != config_id, SSOConfig.is_default == True).update({'is_default': False})
            
            db.session.commit()
            
            flash('SSO配置更新成功', 'success')
            return redirect(url_for('admin_sso'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'更新SSO配置失败: {str(e)}', 'error')
    
    return render_template('admin/sso_edit.html', sso_config=sso_config)

@app.route('/admin/sso/<int:config_id>/delete', methods=['POST'])
@login_required
def admin_sso_delete(config_id):
    """删除SSO配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        sso_config = SSOConfig.query.get_or_404(config_id)
        
        # 检查是否有用户映射
        if SSOUserMapping.query.filter_by(sso_config_id=config_id).first():
            return jsonify({'success': False, 'message': '该配置下还有用户映射，无法删除'})
        
        db.session.delete(sso_config)
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'SSO配置删除成功'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'删除失败: {str(e)}'})

@app.route('/admin/sso/<int:config_id>/test')
@login_required
def admin_sso_test(config_id):
    """测试SSO配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        sso_config = SSOConfig.query.get_or_404(config_id)
        
        # 测试配置
        success, message = SSOManager.test_config(sso_config, 'config')
        
        return jsonify({
            'success': success,
            'message': message
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'测试失败: {str(e)}'})

@app.route('/admin/sso/<int:config_id>/diagnose')
@login_required
def admin_sso_diagnose(config_id):
    """SSO配置诊断"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        sso_config = SSOConfig.query.get_or_404(config_id)
        
        # 详细诊断信息
        diagnosis = {
            'config_id': config_id,
            'name': sso_config.name,
            'provider': sso_config.provider,
            'sso_type': sso_config.sso_type,
            'is_enabled': sso_config.is_enabled,
            'issues': [],
            'recommendations': []
        }
        
        # 检查基本配置
        if not sso_config.saml_login_url:
            diagnosis['issues'].append("SAML登录URL未配置")
            diagnosis['recommendations'].append("请在Azure AD中获取SAML登录URL并配置")
        elif not sso_config.saml_login_url.startswith('https://'):
            diagnosis['issues'].append("SAML登录URL不是HTTPS格式")
            diagnosis['recommendations'].append("SAML登录URL必须是HTTPS格式")
        elif 'login.microsoftonline.com' not in sso_config.saml_login_url:
            diagnosis['issues'].append("SAML登录URL格式可能不正确")
            diagnosis['recommendations'].append("Microsoft 365的SAML登录URL应包含login.microsoftonline.com")
        
        if not sso_config.entity_id:
            diagnosis['issues'].append("SAML实体ID未配置")
            diagnosis['recommendations'].append("请配置SAML实体ID为https://docs.tsaopc.cn")
        elif not sso_config.entity_id.startswith('https://'):
            diagnosis['issues'].append("SAML实体ID不是HTTPS格式")
            diagnosis['recommendations'].append("SAML实体ID必须是HTTPS格式")
        
        if not sso_config.saml_certificate:
            diagnosis['issues'].append("SAML证书未配置")
            diagnosis['recommendations'].append("请在Azure AD中下载SAML证书并配置")
        elif 'BEGIN CERTIFICATE' not in sso_config.saml_certificate:
            diagnosis['issues'].append("SAML证书格式可能不正确")
            diagnosis['recommendations'].append("SAML证书应包含BEGIN CERTIFICATE和END CERTIFICATE标记")
        
        # 检查回调URL配置
        if not sso_config.callback_url:
            diagnosis['recommendations'].append("建议配置回调URL为https://docs.tsaopc.cn/auth/sso/callback/microsoft365")
        
        # 测试认证流程
        try:
            auth_handler = SSOManager.get_auth_handler(sso_config)
            auth_url = auth_handler.get_authorization_url()
            diagnosis['auth_flow_test'] = "通过"
            diagnosis['auth_url_generated'] = True
        except Exception as e:
            diagnosis['auth_flow_test'] = f"失败: {str(e)}"
            diagnosis['auth_url_generated'] = False
            diagnosis['issues'].append(f"认证流程测试失败: {str(e)}")
        
        # 总体状态
        diagnosis['overall_status'] = "正常" if not diagnosis['issues'] else "需要修复"
        
        return jsonify({
            'success': True,
            'diagnosis': diagnosis
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'诊断失败: {str(e)}'})

# Graph API 管理路由
@app.route('/admin/graph-api')
@login_required
def admin_graph_api():
    """Graph API配置管理页面"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('dashboard'))
    
    graph_configs = GraphAPIConfig.query.all()
    return render_template('admin/graph_api_config.html', graph_configs=graph_configs)

@app.route('/admin/graph-api/create', methods=['GET', 'POST'])
@login_required
def admin_graph_api_create():
    """创建Graph API配置"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('admin_graph_api'))
    
    form = GraphAPIConfigForm()
    
    if form.validate_on_submit():
        try:
            # 如果设置为默认配置，先取消其他默认配置
            if form.is_default.data:
                GraphAPIConfig.query.update({'is_default': False})
            
            # 设置默认权限
            default_permissions = [
                'User.Read.All',
                'Directory.Read.All'
            ]
            
            graph_config = GraphAPIConfig(
                name=form.name.data,
                description=form.description.data,
                tenant_id=form.tenant_id.data,
                client_id=form.client_id.data,
                client_secret=form.client_secret.data,
                enable_user_search=form.enable_user_search.data,
                max_search_results=form.max_search_results.data,
                search_timeout=form.search_timeout.data,
                is_enabled=form.is_enabled.data,
                is_default=form.is_default.data
            )
            
            graph_config.set_required_permissions(default_permissions)
            
            db.session.add(graph_config)
            db.session.commit()
            
            flash('Graph API configuration created successfully', 'success')
            return redirect(url_for('admin_graph_api'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Failed to create Graph API configuration: {str(e)}', 'error')
    
    return render_template('admin/graph_api_create.html', form=form)

@app.route('/admin/graph-api/<int:config_id>/edit', methods=['GET', 'POST'])
@login_required
def admin_graph_api_edit(config_id):
    """编辑Graph API配置"""
    # 权限检查
    if current_user.role != 'admin':
        flash('Insufficient permissions', 'error')
        return redirect(url_for('admin_graph_api'))
    
    graph_config = GraphAPIConfig.query.get_or_404(config_id)
    form = GraphAPIConfigForm(is_edit=True, obj=graph_config)
    
    if form.validate_on_submit():
        try:
            # 如果设置为默认配置，先取消其他默认配置
            if form.is_default.data:
                GraphAPIConfig.query.filter(GraphAPIConfig.id != config_id).update({'is_default': False})
            
            graph_config.name = form.name.data
            graph_config.description = form.description.data
            graph_config.tenant_id = form.tenant_id.data
            graph_config.client_id = form.client_id.data
            
            # 只有在提供了新的客户端密钥时才更新
            if form.client_secret.data:
                graph_config.client_secret = form.client_secret.data
            
            graph_config.enable_user_search = form.enable_user_search.data
            graph_config.max_search_results = form.max_search_results.data
            graph_config.search_timeout = form.search_timeout.data
            graph_config.is_enabled = form.is_enabled.data
            graph_config.is_default = form.is_default.data
            
            db.session.commit()
            
            flash('Graph API configuration updated successfully', 'success')
            return redirect(url_for('admin_graph_api'))
            
        except Exception as e:
            db.session.rollback()
            flash(f'Failed to update Graph API configuration: {str(e)}', 'error')
    
    return render_template('admin/graph_api_edit.html', form=form, graph_config=graph_config)

@app.route('/admin/graph-api/<int:config_id>/delete', methods=['POST'])
@login_required
def admin_graph_api_delete(config_id):
    """删除Graph API配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        graph_config = GraphAPIConfig.query.get_or_404(config_id)
        db.session.delete(graph_config)
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'Graph API configuration deleted successfully'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Delete failed: {str(e)}'})

@app.route('/admin/graph-api/<int:config_id>/test')
@login_required
def admin_graph_api_test(config_id):
    """测试Graph API配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        graph_config = GraphAPIConfig.query.get_or_404(config_id)
        
        # 测试配置
        is_valid, errors = graph_config.validate_config()
        
        if not is_valid:
            return jsonify({
                'success': False,
                'message': 'Configuration validation failed',
                'errors': errors
            })
        
        # 测试API连接
        from ms_graph_api import MSGraphUserSearch
        
        try:
            client = MSGraphUserSearch(
                graph_config.tenant_id,
                graph_config.client_id,
                graph_config.client_secret
            )
            
            # 尝试获取访问令牌
            access_token = client.get_access_token()
            
            # 更新使用统计
            graph_config.last_used_at = get_beijing_time_naive()
            graph_config.usage_count += 1
            graph_config.last_error = None
            db.session.commit()
            
            return jsonify({
                'success': True,
                'message': 'Graph API connection test successful',
                'access_token_length': len(access_token)
            })
            
        except Exception as api_error:
            # 记录错误
            graph_config.last_error = str(api_error)
            db.session.commit()
            
            return jsonify({
                'success': False,
                'message': f'API connection test failed: {str(api_error)}'
            })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Test failed: {str(e)}'})

@app.route('/admin/graph-api/<int:config_id>/set-default', methods=['POST'])
@login_required
def admin_graph_api_set_default(config_id):
    """设置默认Graph API配置"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        # 取消所有默认配置
        GraphAPIConfig.query.update({'is_default': False})
        
        # 设置新的默认配置
        graph_config = GraphAPIConfig.query.get_or_404(config_id)
        graph_config.is_default = True
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'Default configuration set successfully'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': f'Setting failed: {str(e)}'})

@app.route('/admin/cleanup_files', methods=['POST'])
@login_required
def admin_cleanup_files():
    """管理员手动清理旧文件"""
    # 权限检查
    if current_user.role != 'admin':
        return jsonify({'success': False, 'message': '权限不足'})
    
    try:
        cleaned_count = cleanup_old_signed_files()
        return jsonify({
            'success': True, 
            'message': f'清理完成，删除了 {cleaned_count} 个文件'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

# 管理员权限装饰器
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('需要管理员权限', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/admin/users')
@login_required
@admin_required
def user_management():
    """用户管理页面"""
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    users = User.query.paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    return render_template('admin/user_management.html', users=users.items, pagination=users)

@app.route('/admin/registration-settings', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_registration_settings():
    """Registration settings management page"""
    if request.method == 'POST':
        try:
            # Get form data
            registration_enabled = request.form.get('registration_enabled') == 'on'
            require_email_verification = request.form.get('require_email_verification') == 'on'
            auto_approve_users = request.form.get('auto_approve_users') == 'on'
            
            # Save settings
            SystemConfig.set_registration_enabled(registration_enabled)
            SystemConfig.set_config('require_email_verification', 'true' if require_email_verification else 'false', 'Require email verification for new users')
            SystemConfig.set_config('auto_approve_users', 'true' if auto_approve_users else 'false', 'Auto-approve new user accounts')
            
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'success': True, 'message': 'Settings saved successfully'})
            else:
                flash('Settings saved successfully', 'success')
                return redirect(url_for('admin_registration_settings'))
                
        except Exception as e:
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'success': False, 'message': f'Failed to save settings: {str(e)}'})
            else:
                flash(f'Failed to save settings: {str(e)}', 'error')
                return redirect(url_for('admin_registration_settings'))
    
    # GET request - show settings page
    registration_enabled = SystemConfig.is_registration_enabled()
    require_email_verification = SystemConfig.get_config('require_email_verification', 'true').lower() == 'true'
    auto_approve_users = SystemConfig.get_config('auto_approve_users', 'true').lower() == 'true'
    
    return render_template('admin/registration_settings.html', 
                         registration_enabled=registration_enabled,
                         require_email_verification=require_email_verification,
                         auto_approve_users=auto_approve_users)

@app.route('/admin/users', methods=['POST'])
@login_required
@admin_required
def create_user():
    """创建用户"""
    try:
        username = request.form.get('username')
        email = request.form.get('email')
        display_name = request.form.get('display_name')
        password = request.form.get('password')
        language = request.form.get('language', 'zh')
        user_type = request.form.get('user_type', 'local')
        role = request.form.get('role', 'user')
        is_active = request.form.get('is_active') == 'on'
        
        # 验证必填字段
        if not all([username, email, display_name, password]):
            return jsonify({'success': False, 'message': '请填写所有必填字段'})
        
        # Check if username and email already exist
        if User.query.filter_by(username=username).first():
            return jsonify({'success': False, 'message': '用户名已存在'})
        
        if User.query.filter_by(email=email).first():
            return jsonify({'success': False, 'message': '邮箱已存在'})
        
        # Create new user
        new_user = User(
            username=username,
            email=email,
            display_name=display_name,
            password_hash=hash_password(password),
            language=language,
            user_type=user_type,
            role=role,
            is_active=is_active
        )
        
        db.session.add(new_user)
        db.session.commit()
        
        return jsonify({'success': True, 'message': '用户创建成功'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

@app.route('/admin/users/<int:user_id>', methods=['GET'])
@login_required
@admin_required
def get_user(user_id):
    """获取用户信息"""
    try:
        user = User.query.get_or_404(user_id)
        return jsonify({
            'success': True,
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'display_name': user.display_name,
                'language': user.language,
                'user_type': user.user_type,
                'role': user.role,
                'is_active': user.is_active
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@app.route('/admin/users/<int:user_id>', methods=['PUT'])
@login_required
@admin_required
def update_user(user_id):
    """更新用户信息"""
    try:
        user = User.query.get_or_404(user_id)
        
        username = request.form.get('username')
        email = request.form.get('email')
        display_name = request.form.get('display_name')
        password = request.form.get('password')
        language = request.form.get('language', 'zh')
        user_type = request.form.get('user_type', 'local')
        role = request.form.get('role', 'user')
        is_active = request.form.get('is_active') == 'on'
        
        # 验证必填字段
        if not all([username, email, display_name]):
            return jsonify({'success': False, 'message': '请填写所有必填字段'})
        
        # 检查用户名和邮箱是否被其他用户使用
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email),
            User.id != user_id
        ).first()
        
        if existing_user:
            if existing_user.username == username:
                return jsonify({'success': False, 'message': '用户名已被其他用户使用'})
            else:
                return jsonify({'success': False, 'message': '邮箱已被其他用户使用'})
        
        # 更新用户信息
        user.username = username
        user.email = email
        user.display_name = display_name
        user.language = language
        user.user_type = user_type
        user.role = role
        user.is_active = is_active
        
        # 如果提供了新密码，则更新密码
        if password:
            user.password_hash = hash_password(password)
        
        db.session.commit()
        
        return jsonify({'success': True, 'message': '用户信息更新成功'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

@app.route('/admin/users/<int:user_id>', methods=['DELETE'])
@login_required
@admin_required
def delete_user(user_id):
    """删除用户"""
    try:
        # 不能删除自己
        if user_id == current_user.id:
            return jsonify({'success': False, 'message': '不能删除自己的账户'})
        
        user = User.query.get_or_404(user_id)
        
        # 删除用户相关的数据
        db.session.delete(user)
        db.session.commit()
        
        return jsonify({'success': True, 'message': '用户删除成功'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

@app.route('/admin/users/<int:user_id>/toggle-status', methods=['POST'])
@login_required
@admin_required
def toggle_user_status(user_id):
    """切换用户激活状态"""
    try:
        # 不能禁用自己
        if user_id == current_user.id:
            return jsonify({'success': False, 'message': '不能禁用自己的账户'})
        
        user = User.query.get_or_404(user_id)
        user.is_active = not user.is_active
        
        db.session.commit()
        
        status = '激活' if user.is_active else '禁用'
        return jsonify({'success': True, 'message': f'用户已{status}'})
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'message': str(e)})

@app.route('/debug/user-info')
@login_required
def debug_user_info():
    """调试用户信息页面"""
    return render_template('debug_user_info.html')

@app.route('/signature-completed/<session_id>')
def signature_completed(session_id):
    """签名完成提示页面"""
    try:
        # 获取签名会话信息
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            flash('Session not found', 'error')
            return redirect(url_for('index'))
        
        # 获取文档显示名称
        document_name = get_document_display_name(signature_session)
        
        # 获取真实完成时间（原实现渲染"当前时间"，稍后重访会显示编造的时间戳）
        latest_sig = Signature.query.filter_by(session_id=session_id).order_by(Signature.created_at.desc()).first()
        if latest_sig and latest_sig.signed_at:
            completion_time = format_beijing_time(latest_sig.signed_at)
        else:
            completion_time = get_beijing_datetime_str()
        
        # 获取联系邮箱（从会话创建者或系统配置）
        contact_email = "support@tpc.com"  # 可以配置为系统邮箱
        
        # 获取签字人姓名
        signer_name = "Signer"  # 默认值
        
        # 尝试从URL参数获取签字人姓名
        if request.args.get('signer_name'):
            signer_name = request.args.get('signer_name')
        # 如果是单人签名，从会话中获取
        elif signature_session.signature_type == 'single' and signature_session.signer_name:
            signer_name = signature_session.signer_name
        # 如果是分发签名，尝试从最新的签名记录中获取
        elif signature_session.signature_type in ['distribute', 'collaborative', 'sequential']:
            # 查找最近完成的签名记录
            latest_signature = Signature.query.filter_by(session_id=session_id).order_by(Signature.created_at.desc()).first()
            if latest_signature and latest_signature.signer_name:
                signer_name = latest_signature.signer_name
        
        return render_template('signature_completed.html',
                             document_name=document_name,
                             signer_name=signer_name,
                             completion_time=completion_time,
                             contact_email=contact_email)
    except Exception as e:
        print(f"Error in signature_completed: {e}")
        return redirect(url_for('index'))

@app.route('/signature-already-completed/<session_id>')
def signature_already_completed(session_id):
    """重复签名提示页面"""
    try:
        # 获取签名会话信息
        signature_session = SignatureSession.query.filter_by(id=session_id).first()
        if not signature_session:
            flash('Session not found', 'error')
            return redirect(url_for('index'))
        
        # 获取文档显示名称
        document_name = get_document_display_name(signature_session)
        
        # 获取真实完成时间（原实现渲染"当前时间"，稍后重访会显示编造的时间戳）
        latest_sig = Signature.query.filter_by(session_id=session_id).order_by(Signature.created_at.desc()).first()
        if latest_sig and latest_sig.signed_at:
            completion_time = format_beijing_time(latest_sig.signed_at)
        else:
            completion_time = get_beijing_datetime_str()
        
        # 获取联系邮箱
        contact_email = "support@tpc.com"  # 可以配置为系统邮箱
        
        # 获取签字人姓名
        signer_name = "Signer"  # 默认值
        
        # 尝试从URL参数获取签字人姓名
        if request.args.get('signer_name'):
            signer_name = request.args.get('signer_name')
        # 如果是单人签名，从会话中获取
        elif signature_session.signature_type == 'single' and signature_session.signer_name:
            signer_name = signature_session.signer_name
        # 如果是分发签名，尝试从最新的签名记录中获取
        elif signature_session.signature_type in ['distribute', 'collaborative', 'sequential']:
            # 查找最近完成的签名记录
            latest_signature = Signature.query.filter_by(session_id=session_id).order_by(Signature.created_at.desc()).first()
            if latest_signature and latest_signature.signer_name:
                signer_name = latest_signature.signer_name
        
        return render_template('signature_already_completed.html',
                             document_name=document_name,
                             signer_name=signer_name,
                             completion_time=completion_time,
                             contact_email=contact_email)
    except Exception as e:
        print(f"Error in signature_already_completed: {e}")
        return redirect(url_for('index'))

@app.route('/admin/delete_session/<session_id>', methods=['POST'])
@admin_required
def admin_delete_session(session_id):
    """管理员删除会话及所有相关数据"""
    try:
        # 查找会话
        session = SignatureSession.query.get_or_404(session_id)
        session_name = session.session_name
        
        # 删除相关文件
        import os
        import shutil
        
        # 删除上传的PDF文件
        if session.unique_filename and os.path.exists(f'uploads/{session.unique_filename}'):
            os.remove(f'uploads/{session.unique_filename}')
        
        # 删除PDF页面图片（预览文件名为 {unique_filename}_page_{i}.png，
        # unique_filename 本身已含 {session_id}_ 前缀；原实现多拼了一层 session_id 永远匹配不到）
        if session.unique_filename:
            base_name = session.unique_filename.replace('.pdf', '')
            static_dir = 'static'
            for file in os.listdir(static_dir):
                if file.startswith(f'{base_name}_page_') and file.endswith('.png'):
                    os.remove(os.path.join(static_dir, file))
        
        # 删除QR码图片（普通与访客签名两种命名都覆盖）
        for qr_file in (f'static/qr_{session_id}.png', f'static/qr_guest_{session_id}.png'):
            if os.path.exists(qr_file):
                os.remove(qr_file)
        
        # 删除输出目录
        output_dir = f'output/{session_id}'
        if os.path.exists(output_dir):
            shutil.rmtree(output_dir)
        
        # 删除数据库记录（按依赖关系顺序删除）
        
        # 1. 删除签名记录
        Signature.query.filter_by(session_id=session_id).delete()
        
        # 2. 删除分发记录
        DistributionRecord.query.filter_by(session_id=session_id).delete()
        
        # 3. 删除签名区域
        SignatureArea.query.filter_by(session_id=session_id).delete()
        
        # 4. 最后删除会话记录（页面信息存储在会话的pages_json字段中，会随会话一起删除）
        db.session.delete(session)
        
        # 提交所有更改
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'会话 "{session_name}" 及其所有相关数据已成功删除'
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({
            'success': False,
            'message': f'删除失败: {str(e)}'
        }), 500

@app.route('/help')
def help_page():
    """帮助页面"""
    return render_template('help.html')

@app.route('/help/en')
def help_page_en():
    """English help page"""
    return render_template('help_en.html')

@app.route('/api/qrcode/<session_id>')
def generate_qrcode_api(session_id):
    """生成二维码API"""
    try:
        # 获取当前页面的完整URL（包括查询参数）
        current_url = request.url
        
        # 生成二维码
        qr_code_data = generate_qr_code(current_url, size=200)
        
        # 返回base64编码的图片
        return qr_code_data
        
    except Exception as e:
        print(f"二维码生成失败: {str(e)}")
        return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==", 500

@app.route('/api/qrcode/current')
def generate_qrcode_current():
    """生成当前页面URL的二维码API"""
    try:
        # 从查询参数获取URL
        target_url = request.args.get('url')
        if not target_url:
            return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==", 400
        
        # 生成二维码
        qr_code_data = generate_qr_code(target_url, size=200)
        
        # 返回base64编码的图片
        return qr_code_data
        
    except Exception as e:
        print(f"二维码生成失败: {str(e)}")
        return "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==", 500

# 修复：session_id 是 32 位 hex 字符串，<int:> 转换器导致前端每 3 秒的完成轮询永远 404（功能全灭）
@app.route('/api/signature_status/<session_id>')
def check_signature_status(session_id):
    """检查签名状态API"""
    try:
        # 获取签名会话
        signature_session = SignatureSession.query.get(session_id)
        if not signature_session:
            return jsonify({'success': False, 'message': '签名会话不存在'}), 404
        
        # 获取distribution_id参数（如果有）
        distribution_id = request.args.get('distribution_id')
        
        # 检查签名状态
        if distribution_id:
            # 检查特定签名人的状态
            distribution = DistributionRecord.query.get(distribution_id)
            if not distribution:
                return jsonify({'success': False, 'message': '签名记录不存在'}), 404
            
            # 检查该签名人是否已完成签名
            completed = distribution.status == 'signed'
            
            if completed:
                # 生成跳转URL
                redirect_url = url_for('signature_completed', 
                                     session_id=session_id,
                                     signer_name=distribution.signer_name,
                                     document_name=signature_session.session_name,
                                     completion_time=get_beijing_datetime_str())
                
                return jsonify({
                    'success': True,
                    'completed': True,
                    'redirect_url': redirect_url
                })
            else:
                return jsonify({
                    'success': True,
                    'completed': False
                })
        else:
            # 检查整个会话的状态
            if signature_session.status == 'completed':
                return jsonify({
                    'success': True,
                    'completed': True,
                    'redirect_url': url_for('signature_status', session_id=session_id)
                })
            else:
                return jsonify({
                    'success': True,
                    'completed': False
                })
                
    except Exception as e:
        print(f"检查签名状态失败: {str(e)}")
        return jsonify({'success': False, 'message': '检查签名状态失败'}), 500

@app.route('/api/search_users', methods=['POST'])
@login_required
@csrf.exempt
def search_users():
    """搜索Microsoft 365用户API"""
    try:
        # 从POST请求体中获取参数
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'message': 'Invalid request data'}), 400
            
        query = data.get('query', '').strip()
        max_results = min(int(data.get('limit', 10)), 20)  # 限制最大结果数
        
        # 安全：搜索必须绑定到调用者自己拥有的签名会话（admin 豁免），
        # 防止任意注册账号把此接口当作开放的 Azure AD 目录枚举入口
        session_id = data.get('session_id')
        if current_user.role != 'admin' and (
            not session_id or not SignatureSession.query.filter_by(
                id=session_id, user_id=current_user.id).first()
        ):
            return jsonify({'success': False, 'message': '无权限'}), 403
        
        if not query or len(query) < 2:
            return jsonify({'success': True, 'users': []})
        
        # 导入Microsoft Graph API模块
        from ms_graph_api import search_azure_users
        
        # 搜索用户
        users = search_azure_users(query, max_results)
        
        return jsonify({
            'success': True,
            'users': users,
            'query': query,
            'count': len(users)
        })
        
    except Exception as e:
        print(f"User search failed: {str(e)}")
        return jsonify({
            'success': False,
            'message': '搜索用户失败',
            'error': str(e)
        }), 500

# 应用启动时尽量执行一次 schema 补充（兼容 gunicorn 等非 __main__ 启动）
try:
    with app.app_context():
        db.create_all()
        ensure_schema_migrations()
except Exception as _schema_err:
    print(f'schema migration on import skipped: {_schema_err}')

# 启动时的文件生命周期维护（清理 output/ 下可再生的过期产物；幂等，多 worker 并发安全）
try:
    run_startup_maintenance()
except Exception as _maint_err:
    print(f'startup maintenance on import skipped: {_maint_err}')

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        ensure_schema_migrations()
    app.run(debug=True, host='0.0.0.0', port=5016)