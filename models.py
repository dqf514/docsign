from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from datetime import datetime
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from timezone_utils import get_beijing_time_naive
import json

db = SQLAlchemy()

class User(UserMixin, db.Model):
    """User model"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=True)  # Allow null for SSO users
    display_name = db.Column(db.String(100), nullable=False)
    language = db.Column(db.String(10), default='en')
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    last_login = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    
    # User type and role
    user_type = db.Column(db.String(20), default='local')  # local, sso
    role = db.Column(db.String(50), default='user')  # user, admin, etc.
    
    # Email configuration preference
    email_preference = db.Column(db.String(20), default='system')  # system, custom
    default_email_config_id = db.Column(db.Integer, db.ForeignKey('user_email_configs.id'), nullable=True)
    
    # Relationship definitions
    signature_sessions = db.relationship('SignatureSession', backref='user', lazy=True, cascade='all, delete-orphan')
    user_email_configs = db.relationship('UserEmailConfig', foreign_keys='UserEmailConfig.user_id', backref='user', lazy=True, cascade='all, delete-orphan')
    default_email_config = db.relationship('UserEmailConfig', foreign_keys=[default_email_config_id], post_update=True)
    
    def get_active_email_config(self):
        """Get user's current email configuration"""
        if self.email_preference == 'system':
            return SystemEmailConfig.get_default()
        elif self.default_email_config:
            return self.default_email_config
        else:
            # If user chooses custom but has no default config, fall back to system config
            return SystemEmailConfig.get_default()
    
    def __repr__(self):
        return f'<User {self.username}>'

class SystemEmailConfig(db.Model):
    """System email configuration model (admin settings)"""
    __tablename__ = 'system_email_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)  # Configuration name
    
    # SMTP configuration
    smtp_server = db.Column(db.String(255), nullable=False)
    smtp_port = db.Column(db.Integer, default=587)
    smtp_username = db.Column(db.String(255), nullable=False)
    smtp_password = db.Column(db.String(255), nullable=False)
    use_tls = db.Column(db.Boolean, default=True)
    
    # Sender information
    sender_name = db.Column(db.String(100), nullable=False)
    sender_email = db.Column(db.String(255), nullable=False)
    
    # Email template settings
    theme_color = db.Column(db.String(7), default='#007bff')
    email_signature = db.Column(db.Text)
    custom_template = db.Column(db.Text)
    
    # Status
    is_active = db.Column(db.Boolean, default=True)
    is_default = db.Column(db.Boolean, default=False)
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    @classmethod
    def get_default(cls):
        """Get default system email configuration"""
        return cls.query.filter_by(is_default=True, is_active=True).first()
    
    def __repr__(self):
        return f'<SystemEmailConfig {self.name}>'

class SystemConfig(db.Model):
    """System configuration model"""
    __tablename__ = 'system_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False)
    value = db.Column(db.Text, nullable=False)
    description = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    @classmethod
    def get_config(cls, key, default=None):
        """Get system configuration value"""
        config = cls.query.filter_by(key=key).first()
        return config.value if config else default
    
    @classmethod
    def set_config(cls, key, value, description=None):
        """Set system configuration value"""
        config = cls.query.filter_by(key=key).first()
        if config:
            config.value = value
            config.description = description or config.description
            config.updated_at = get_beijing_time_naive()
        else:
            config = cls(key=key, value=value, description=description)
            db.session.add(config)
        db.session.commit()
        return config
    
    @classmethod
    def is_registration_enabled(cls):
        """Check if user registration is enabled"""
        return cls.get_config('registration_enabled', 'true').lower() == 'true'
    
    @classmethod
    def set_registration_enabled(cls, enabled):
        """Set user registration enabled status"""
        return cls.set_config(
            'registration_enabled', 
            'true' if enabled else 'false',
            'Enable or disable user registration'
        )
    
    def __repr__(self):
        return f'<SystemConfig {self.key}={self.value}>'

class UserEmailConfig(db.Model):
    """User email configuration model"""
    __tablename__ = 'user_email_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    name = db.Column(db.String(100), nullable=False)  # Configuration name
    
    # SMTP configuration
    smtp_server = db.Column(db.String(255), nullable=False)
    smtp_port = db.Column(db.Integer, default=587)
    smtp_username = db.Column(db.String(255), nullable=False)
    smtp_password = db.Column(db.String(255), nullable=False)
    use_tls = db.Column(db.Boolean, default=True)
    
    # Sender information
    sender_name = db.Column(db.String(100), nullable=False)
    sender_email = db.Column(db.String(255), nullable=False)
    
    # Email template settings
    theme_color = db.Column(db.String(7), default='#007bff')
    email_signature = db.Column(db.Text)
    custom_template = db.Column(db.Text)
    
    # Status
    is_active = db.Column(db.Boolean, default=True)
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    def __repr__(self):
        return f'<UserEmailConfig {self.name} for User {self.user_id}>'

class SignatureSession(db.Model):
    """签名会话模型"""
    __tablename__ = 'signature_sessions'
    
    id = db.Column(db.String(32), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)  # FreeSign 访客使用系统占位用户
    
    # 会话基本信息
    session_name = db.Column(db.String(255), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    unique_filename = db.Column(db.String(255), nullable=False)
    file_type = db.Column(db.String(10), default='pdf')
    
    # 签名类型和状态
    signature_type = db.Column(db.String(20))  # single, distribute, collaborative, sequential
    status = db.Column(db.String(20), default='draft')  # draft, areas_defined, type_selected, ready, active, distributed, collaborative, sequential, completed
    is_free_sign = db.Column(db.Boolean, default=False)  # 随心签模式：无需划区，直接在文档上自由书写
    is_guest = db.Column(db.Boolean, default=False)  # 免登录访客随心签
    
    # 访客随心签：加长令牌与有效期（仅上传人持有 manage_token）
    manage_token = db.Column(db.String(128), unique=True, index=True, nullable=True)
    sign_token = db.Column(db.String(128), unique=True, index=True, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    
    # 单人签名信息
    signer_name = db.Column(db.String(100))
    signer_email = db.Column(db.String(255))
    signer_phone = db.Column(db.String(20))
    signature_url = db.Column(db.String(500))
    qr_code_path = db.Column(db.String(255))
    
    # 页面信息（JSON格式存储）
    pages_json = db.Column(db.Text)
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    def is_expired(self):
        """判断访客会话是否已过期"""
        if not self.expires_at:
            return False
        return get_beijing_time_naive() > self.expires_at
    
    # 关联关系
    signature_areas = db.relationship('SignatureArea', backref='session', lazy=True, cascade='all, delete-orphan')
    signatures = db.relationship('Signature', backref='session', lazy=True, cascade='all, delete-orphan')
    distributions = db.relationship('DistributionRecord', backref='session', lazy=True, cascade='all, delete-orphan')
    
    @property
    def pages(self):
        """获取页面数据"""
        if self.pages_json:
            return json.loads(self.pages_json)
        return []
    
    @pages.setter
    def pages(self, value):
        """设置页面数据"""
        self.pages_json = json.dumps(value, ensure_ascii=False)
    
    def __repr__(self):
        return f'<SignatureSession {self.id}>'

class SignatureArea(db.Model):
    """签名区域模型"""
    __tablename__ = 'signature_areas'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(32), db.ForeignKey('signature_sessions.id'), nullable=False)
    
    # 位置信息
    page_num = db.Column(db.Integer, nullable=False)
    x = db.Column(db.Float, nullable=False)
    y = db.Column(db.Float, nullable=False)
    width = db.Column(db.Float, nullable=False)
    height = db.Column(db.Float, nullable=False)
    
    # 区域类型：signature(签名), date(日期), free_page(随心签整页)
    area_type = db.Column(db.String(20), default='signature')
    
    # 指定签名人（用于多人合签）
    assigned_signer_name = db.Column(db.String(100), nullable=True)
    assigned_signer_email = db.Column(db.String(255), nullable=True)
    
    # 区域标签
    label = db.Column(db.String(100), nullable=True)
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    
    # 关联关系
    signatures = db.relationship('Signature', backref='area', lazy=True)
    
    def __repr__(self):
        return f'<SignatureArea {self.id} on page {self.page_num}>'

class Signature(db.Model):
    """签名记录模型"""
    __tablename__ = 'signatures'
    
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(32), db.ForeignKey('signature_sessions.id'), nullable=False)
    area_id = db.Column(db.Integer, db.ForeignKey('signature_areas.id'), nullable=False)
    distribution_id = db.Column(db.String(32), db.ForeignKey('distribution_records.id'))
    
    # 签名信息
    signer_name = db.Column(db.String(100), nullable=False)
    signature_data = db.Column(db.Text, nullable=False)  # JSON格式存储签名数据
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    signed_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    
    def __repr__(self):
        return f'<Signature {self.id} by {self.signer_name}>'

class DistributionRecord(db.Model):
    """分发记录模型"""
    __tablename__ = 'distribution_records'
    
    id = db.Column(db.String(32), primary_key=True)
    session_id = db.Column(db.String(32), db.ForeignKey('signature_sessions.id'), nullable=False)
    area_id = db.Column(db.Integer, db.ForeignKey('signature_areas.id'))  # 多人合签时指定区域
    
    # 签名人信息
    signer_name = db.Column(db.String(100), nullable=False)
    signer_email = db.Column(db.String(255), nullable=False)
    signer_phone = db.Column(db.String(20))
    
    # 签名链接和状态
    signature_url = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), default='pending')  # pending, signed, expired
    
    # 元数据（JSON格式存储额外信息，如分配的多个区域）
    extra_data = db.Column(db.Text)
    
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    signed_at = db.Column(db.DateTime)
    
    # 关系
    signatures = db.relationship('Signature', backref='distribution', lazy=True, cascade='all, delete-orphan')
    
    def __repr__(self):
        return f'<DistributionRecord {self.id}>' 

class SSOConfig(db.Model):
    """SSO配置模型"""
    __tablename__ = 'sso_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)  # Configuration name
    provider = db.Column(db.String(50), nullable=False)  # 提供商：microsoft365, google, etc.
    sso_type = db.Column(db.String(20), default='saml')  # 认证类型：saml, oauth2, etc.
    
    # SAML配置
    saml_login_url = db.Column(db.String(500))  # SAML登录URL
    saml_logout_url = db.Column(db.String(500))  # SAML登出URL
    entity_id = db.Column(db.String(500))  # 实体ID
    saml_certificate = db.Column(db.Text)  # SAML证书
    
    # OAuth2配置
    client_id = db.Column(db.String(255))
    client_secret = db.Column(db.String(255))
    authorization_url = db.Column(db.String(500))
    token_url = db.Column(db.String(500))
    userinfo_url = db.Column(db.String(500))
    
    # 回调URL配置
    callback_url = db.Column(db.String(500))
    
    # 字段映射配置（JSON格式）
    field_mapping = db.Column(db.Text)  # 存储字段映射的JSON字符串
    
    # 用户管理配置
    auto_create_user = db.Column(db.Boolean, default=True)  # 是否自动创建用户
    default_role = db.Column(db.String(50), default='user')  # 默认用户角色
    
    # Status配置
    is_enabled = db.Column(db.Boolean, default=True)  # 是否启用
    is_default = db.Column(db.Boolean, default=False)  # 是否为默认配置
    
    # 时间戳
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    def get_field_mapping(self):
        """获取字段映射配置"""
        if self.field_mapping:
            try:
                return json.loads(self.field_mapping)
            except (json.JSONDecodeError, TypeError):
                return {}
        return {}
    
    def set_field_mapping(self, mapping_dict):
        """设置字段映射配置"""
        self.field_mapping = json.dumps(mapping_dict)
    
    def __repr__(self):
        return f'<SSOConfig {self.name} ({self.provider})>'

class SSOUserMapping(db.Model):
    """SSO用户映射模型"""
    __tablename__ = 'sso_user_mappings'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    sso_config_id = db.Column(db.Integer, db.ForeignKey('sso_configs.id'), nullable=False)
    
    # SSO提供商返回的用户信息
    sso_user_id = db.Column(db.String(255), nullable=False)  # SSO提供商的用户ID
    sso_email = db.Column(db.String(255))  # SSO提供商的邮箱
    sso_username = db.Column(db.String(255))  # SSO提供商的用户名
    
    # 扩展信息（JSON字符串：部门/职位/电话等）
    # 修复：原实现赋值给不存在的 metadata 列（实为声明基类保留属性），数据静默丢失
    metadata_json = db.Column(db.Text)
    
    # 统计信息
    login_count = db.Column(db.Integer, default=0)  # 登录次数
    last_login_at = db.Column(db.DateTime)  # 最后登录时间
    
    # 时间戳
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    # Relationship definitions
    user = db.relationship('User', backref='sso_mappings')
    sso_config = db.relationship('SSOConfig', backref='user_mappings')
    
    # 唯一约束：一个SSO配置下的一个SSO用户ID只能映射到一个本地用户
    __table_args__ = (
        db.UniqueConstraint('sso_config_id', 'sso_user_id', name='uq_sso_user_mapping'),
    )
    
    def __repr__(self):
        return f'<SSOUserMapping {self.sso_user_id} -> User {self.user_id}>'

class GraphAPIConfig(db.Model):
    """Microsoft Graph API 配置模型"""
    __tablename__ = 'graph_api_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)  # Configuration name
    description = db.Column(db.String(255))  # 配置描述
    
    # Azure AD 配置
    tenant_id = db.Column(db.String(255), nullable=False)  # 租户ID
    client_id = db.Column(db.String(255), nullable=False)  # 应用程序客户端ID
    client_secret = db.Column(db.String(255), nullable=False)  # 应用程序客户端密钥
    
    # 功能配置
    enable_user_search = db.Column(db.Boolean, default=True)  # 启用用户搜索
    max_search_results = db.Column(db.Integer, default=10)  # 最大搜索结果数
    search_timeout = db.Column(db.Integer, default=30)  # 搜索超时时间（秒）
    
    # 权限配置
    required_permissions = db.Column(db.Text)  # 所需权限列表（JSON格式）
    
    # Status配置
    is_enabled = db.Column(db.Boolean, default=True)  # 是否启用
    is_default = db.Column(db.Boolean, default=False)  # 是否为默认配置
    
    # 统计信息
    last_used_at = db.Column(db.DateTime)  # 最后使用时间
    usage_count = db.Column(db.Integer, default=0)  # 使用次数
    last_error = db.Column(db.Text)  # 最后错误信息
    
    # 时间戳
    created_at = db.Column(db.DateTime, default=get_beijing_time_naive)
    updated_at = db.Column(db.DateTime, default=get_beijing_time_naive, onupdate=get_beijing_time_naive)
    
    def get_required_permissions(self):
        """获取所需权限列表"""
        if self.required_permissions:
            try:
                return json.loads(self.required_permissions)
            except (json.JSONDecodeError, TypeError):
                return []
        return []
    
    def set_required_permissions(self, permissions_list):
        """设置所需权限列表"""
        self.required_permissions = json.dumps(permissions_list, ensure_ascii=False)
    
    def is_configured(self):
        """检查配置是否完整"""
        return bool(self.tenant_id and self.client_id and self.client_secret)
    
    def validate_config(self):
        """验证配置是否有效"""
        errors = []
        
        if not self.tenant_id:
            errors.append("缺少Azure租户ID")
        
        if not self.client_id:
            errors.append("缺少Azure客户端ID")
        
        if not self.client_secret:
            errors.append("缺少Azure客户端密钥")
        
        # 验证GUID格式
        import re
        guid_pattern = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        
        if self.tenant_id and not re.match(guid_pattern, self.tenant_id):
            errors.append("Azure租户ID格式不正确，应为GUID格式")
        
        if self.client_id and not re.match(guid_pattern, self.client_id):
            errors.append("Azure客户端ID格式不正确，应为GUID格式")
        
        return len(errors) == 0, errors
    
    @classmethod
    def get_default(cls):
        """获取默认配置"""
        return cls.query.filter_by(is_default=True, is_enabled=True).first()
    
    @classmethod
    def get_active_config(cls):
        """获取活跃配置"""
        # 优先返回默认配置
        default_config = cls.get_default()
        if default_config and default_config.is_configured():
            return default_config
        
        # 如果没有默认配置，返回第一个启用的配置
        return cls.query.filter_by(is_enabled=True).first()
    
    def __repr__(self):
        return f'<GraphAPIConfig {self.name}>' 