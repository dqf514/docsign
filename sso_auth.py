import requests
import secrets
import base64
import json
from urllib.parse import urlencode, parse_qs, urlparse
from datetime import datetime, timedelta
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from timezone_utils import get_beijing_time_naive
from flask import session, current_app, url_for, request
from models import db, SSOConfig, SSOUserMapping, User
from werkzeug.security import generate_password_hash

try:
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    from onelogin.saml2.utils import OneLogin_Saml2_Utils
    SAML_AVAILABLE = True
except ImportError:
    SAML_AVAILABLE = False

class SSOAuthError(Exception):
    """SSO authentication exception"""
    pass

class Microsoft365SAMLAuth:
    """Microsoft 365 SAML2.0 authentication handler"""
    
    def __init__(self, sso_config):
        if not SAML_AVAILABLE:
            raise SSOAuthError("SAML2 library not installed, please install python3-saml")
            
        self.config = sso_config
        
        # Validate SAML configuration completeness
        if not all([self.config.saml_login_url, 
                   self.config.entity_id,
                   self.config.saml_certificate]):
            raise SSOAuthError("Microsoft 365 SAML configuration incomplete")
    
    def _init_saml_req(self, req):
        """Initialize SAML request object"""
        return {
            'https': 'on' if req.get('HTTPS') == 'on' else 'off',
            'http_host': req.get('HTTP_HOST', ''),
            'server_port': req.get('SERVER_PORT', ''),
            'script_name': req.get('SCRIPT_NAME', ''),
            'get_data': req.get('GET', {}),
            'post_data': req.get('POST', {})
        }
    
    def _get_saml_settings(self):
        """Get SAML settings"""
        from flask import has_request_context, request, current_app
        
        # Validate required SAML configuration
        if not self.config.saml_login_url:
            raise SSOAuthError("SAML login URL not configured")
        
        if not self.config.entity_id:
            raise SSOAuthError("SAML entity ID not configured")
        
        if not self.config.saml_certificate:
            raise SSOAuthError("SAML certificate not configured")
        
        # Validate SAML login URL format
        if not self.config.saml_login_url.startswith('https://'):
            raise SSOAuthError("SAML login URL must be HTTPS format")
        
        # Dynamically generate callback URL
        base_url = self._get_base_url()
        callback_url = f"{base_url}/auth/sso/callback/microsoft365"
        
        # In production environment, if callback_url is configured in database, use it first
        is_production = (hasattr(self.config, 'callback_url') and 
                        self.config.callback_url and 
                        self.config.callback_url.startswith('https://'))
        
        # In development environment, if current request is local request, use HTTP callback URL
        if (has_request_context() and 
            (request.host.startswith('127.0.0.1') or request.host.startswith('localhost'))):
            # Development environment: use HTTP protocol
            callback_url = f"http://{request.host}/auth/sso/callback/microsoft365"
        elif is_production:
            # Production environment: use database configured HTTPS callback URL
            callback_url = self.config.callback_url
        else:
            # Production environment: force use correct domain name without port number
            callback_url = "https://docs.tsaopc.cn/auth/sso/callback/microsoft365"
        
        # Use the application identifier registered in Azure AD as entityId
        # Entity ID should be the application identifier, not tenant ID
        entity_id = self.config.entity_id or "https://docs.tsaopc.cn"
        
        # Validate entity ID format, ensure it's not tenant ID
        if entity_id and 'sts.windows.net' in entity_id:
            raise SSOAuthError("Entity ID cannot be Azure AD tenant ID, should be application identifier (e.g.: https://docs.tsaopc.cn)")
        
        # 清理SAML证书格式
        saml_cert = self.config.saml_certificate.replace('\n', '').replace('\r', '').strip()
        if not saml_cert:
            raise SSOAuthError("SAML证书内容为空")
        
        # 安全：强制校验 IdP 签名，防伪造 SAMLResponse 账户接管。
        # python3-saml 默认 wantMessagesSigned/wantAssertionsSigned=False，不显式声明时会接受未签名响应。
        # 本租户实测：Azure AD 只签 Assertion、不签外层 Response，
        # 故默认只强制断言签名（断言携带全部声明，无私钥无法伪造签名，防护依然成立）；
        # Response 签名作为可选加强项。
        # 环境变量开关：
        #   SAML_WANT_SIGNED_RESPONSE=1  连 Response 一起强制验签（Azure AD 开启签名后启用）
        #   SAML_ALLOW_UNSIGNED_SAML=1   允许未签名（仅租户确实无法签名时使用，须明确知悉风险）
        _want_response_signed = os.environ.get('SAML_WANT_SIGNED_RESPONSE', '') == '1'
        _allow_unsigned = os.environ.get('SAML_ALLOW_UNSIGNED_SAML', '') == '1'
        if _allow_unsigned:
            print('WARNING: SAML_ALLOW_UNSIGNED_SAML=1 — SAML 验签已关闭，伪造响应可登录任意用户（含管理员）')
        return {
            'security': {
                'wantMessagesSigned': _want_response_signed,
                'wantAssertionsSigned': not _allow_unsigned,
            },
            'sp': {
                'entityId': entity_id,
                'assertionConsumerService': {
                    'url': callback_url,
                    'binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'
                },
                # 未实现单点注销（/logout 只清本地会话、不处理 SAML LogoutRequest），
                # 不在元数据中声明不存在的 SLO 端点，避免误导 IdP
                'NameIDFormat': 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
                'x509cert': '',
                'privateKey': ''
            },
            'idp': {
                'entityId': self._get_azure_ad_issuer(),
                'singleSignOnService': {
                    'url': self.config.saml_login_url,
                    'binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'
                },
                'singleLogoutService': {
                    'url': self.config.saml_logout_url or '',
                    'binding': 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect'
                },
                'x509cert': saml_cert
            }
        }
    
    def get_authorization_url(self, redirect_uri=None, relay_state=None):
        """获取SAML授权URL"""
        try:
            from flask import has_request_context
            
            # 检查是否在请求上下文中
            if has_request_context():
                # 构建Flask请求对象，确保包含所有必需字段
                req = {
                    'https': 'on' if request.is_secure else 'off',
                    'http_host': request.host,
                    'server_port': str(request.environ.get('SERVER_PORT', 80)),
                    'script_name': request.script_root or '',
                    'get_data': request.args.to_dict(),
                    'post_data': request.form.to_dict(),
                    'request_uri': request.full_path,
                    'query_string': request.query_string.decode('utf-8') if request.query_string else ''
                }
                
                # 生成并存储SAML请求ID
                session['sso_config_id'] = self.config.id
            else:
                # 没有请求上下文时的默认值，确保包含所有必需字段
                req = {
                    'https': 'off',
                    'http_host': '127.0.0.1:5000',
                    'server_port': '5000',
                    'script_name': '',
                    'get_data': {},
                    'post_data': {},
                    'request_uri': '/sso/microsoft365',
                    'query_string': ''
                }
            
            # 初始化SAML认证
            saml_settings = self._get_saml_settings()
            auth = OneLogin_Saml2_Auth(req, saml_settings)
            
            # 返回SAML SSO URL
            # state 作为 RelayState 随 SAML 请求发送（调用方已把真实跳转目标存入 session['sso_return_to']）；
            # 兼容旧调用：未传 relay_state 时仍以 redirect_uri 作为 RelayState
            return auth.login(return_to=relay_state or redirect_uri)
            
        except Exception as e:
            raise SSOAuthError(f"生成SAML授权URL失败: {str(e)}")
    
    def process_saml_response(self):
        """处理SAML响应"""
        try:
            # 检查是否为生产环境
            is_production = (hasattr(self.config, 'callback_url') and 
                            self.config.callback_url and 
                            self.config.callback_url.startswith('https://'))
            
            # 在生产环境中，强制使用正确的主机名和HTTPS协议
            if is_production:
                http_host = 'docs.tsaopc.cn'
                https_flag = 'on'
                server_port = '443'
            else:
                http_host = request.host
                https_flag = 'on' if request.is_secure else 'off'
                server_port = str(request.environ.get('SERVER_PORT', 80))
            
            # 构建Flask请求对象，确保包含所有必需字段
            req = {
                'https': https_flag,
                'http_host': http_host,
                'server_port': server_port,
                'script_name': request.script_root or '',
                'get_data': request.args.to_dict(),
                'post_data': request.form.to_dict(),
                'request_uri': request.full_path,
                'query_string': request.query_string.decode('utf-8') if request.query_string else ''
            }
            
            # 初始化SAML认证
            saml_settings = self._get_saml_settings()
            auth = OneLogin_Saml2_Auth(req, saml_settings)
            
            # 处理SAML响应
            auth.process_response()
            
            # 检查错误
            errors = auth.get_errors()
            if errors:
                error_msg = f"SAML认证错误: {', '.join(errors)}"
                if auth.get_last_error_reason():
                    error_msg += f" - {auth.get_last_error_reason()}"
                raise SSOAuthError(error_msg)
            
            # 验证认证状态
            if not auth.is_authenticated():
                raise SSOAuthError("SAML认证失败")
            
            return auth
            
        except Exception as e:
            if isinstance(e, SSOAuthError):
                raise
            raise SSOAuthError(f"处理SAML响应失败: {str(e)}")
    
    def get_user_info_from_saml(self, auth):
        """从SAML断言中获取用户信息"""
        try:
            # 获取用户属性
            attributes = auth.get_attributes()
            nameid = auth.get_nameid()
            
            # 获取字段映射配置
            field_mapping = self.config.get_field_mapping()
            
            # 默认字段映射
            default_mapping = {
                'email': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                'name': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                'username': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                'first_name': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname',
                'last_name': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname',
                'department': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/department',
                'job_title': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/jobtitle',
                'phone': 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/telephonenumber'
            }
            
            # 合并字段映射
            mapping = {**default_mapping, **field_mapping}
            
            # 提取用户信息
            user_info = {
                'id': nameid,  # 使用NameID作为唯一标识
                'sub': nameid,
                'email': self._get_attribute_value(attributes, mapping.get('email')),
                'name': self._get_attribute_value(attributes, mapping.get('name')),
                'preferred_username': self._get_attribute_value(attributes, mapping.get('username')),
                'first_name': self._get_attribute_value(attributes, mapping.get('first_name')),
                'last_name': self._get_attribute_value(attributes, mapping.get('last_name')),
                'department': self._get_attribute_value(attributes, mapping.get('department')),
                'job_title': self._get_attribute_value(attributes, mapping.get('job_title')),
                'phone': self._get_attribute_value(attributes, mapping.get('phone'))
            }
            
            # 构建完整姓名
            if user_info['first_name'] and user_info['last_name']:
                user_info['full_name'] = f"{user_info['first_name']} {user_info['last_name']}"
            elif user_info['name']:
                user_info['full_name'] = user_info['name']
            else:
                user_info['full_name'] = user_info['preferred_username'] or nameid
            
            # 如果没有获取到邮箱，尝试使用NameID
            if not user_info['email'] and '@' in nameid:
                user_info['email'] = nameid
            
            return user_info
            
        except Exception as e:
            raise SSOAuthError(f"从SAML断言获取用户信息失败: {str(e)}")
    
    def _get_azure_ad_issuer(self):
        """获取Azure AD的发行者ID"""
        # 从SAML登录URL中提取租户ID
        if self.config.saml_login_url and 'login.microsoftonline.com' in self.config.saml_login_url:
            # 提取租户ID
            import re
            match = re.search(r'login\.microsoftonline\.com/([^/]+)/', self.config.saml_login_url)
            if match:
                tenant_id = match.group(1)
                return f"https://sts.windows.net/{tenant_id}/"
        
        # 如果无法从URL提取，返回默认值
        return "https://sts.windows.net/2311a55c-d508-4e3a-aeb8-47a08b156aa5/"
    
    def _get_base_url(self):
        """获取应用的基础URL"""
        from flask import has_request_context, request, current_app
        import os
        
        # 如果在请求上下文中，使用当前请求的URL
        if has_request_context():
            # 检查是否为开发环境
            if current_app.debug or request.host.startswith('127.0.0.1') or request.host.startswith('localhost'):
                # 开发环境：使用当前请求的协议和主机
                scheme = 'https' if request.is_secure else 'http'
                return f"{scheme}://{request.host}"
            else:
                # 生产环境：强制使用HTTPS协议，不包含端口号
                # 在nginx代理环境下，Flask可能无法正确识别HTTPS
                return 'https://docs.tsaopc.cn'
        else:
            # 没有请求上下文时，默认使用生产域名
            return 'https://docs.tsaopc.cn'
    
    def _get_attribute_value(self, attributes, attribute_name):
        """获取SAML属性值"""
        if not attribute_name or attribute_name not in attributes:
            return None
        
        values = attributes[attribute_name]
        return values[0] if values and len(values) > 0 else None
    
    def create_or_update_user(self, user_info):
        """创建或更新用户"""
        # 提取用户信息 - 直接从get_user_info_from_saml返回的标准化用户信息中获取
        sso_user_id = user_info.get('id')
        sso_email = user_info.get('email')
        sso_username = user_info.get('preferred_username') or user_info.get('name')
        display_name = user_info.get('name')
        
        # 尝试从SSO获取更详细的用户信息
        full_name = user_info.get('full_name') or display_name
        first_name = user_info.get('first_name', '')
        last_name = user_info.get('last_name', '')
        department = user_info.get('department', '')
        job_title = user_info.get('job_title', '')
        phone = user_info.get('phone', '')
        
        if not sso_user_id:
            raise SSOAuthError("无法从SSO提供商获取用户唯一标识")
        
        if not sso_email:
            raise SSOAuthError("无法从SSO提供商获取用户邮箱信息")
        
        # 查找现有的SSO映射
        sso_mapping = SSOUserMapping.query.filter_by(
            sso_config_id=self.config.id,
            sso_user_id=sso_user_id
        ).first()
        
        if sso_mapping:
            # 更新现有用户的SSO信息
            user = sso_mapping.user
            sso_mapping.sso_email = sso_email
            sso_mapping.sso_username = sso_username
            sso_mapping.last_login_at = get_beijing_time_naive()
            sso_mapping.login_count += 1
        else:
            # 检查是否已有相同邮箱的用户
            user = User.query.filter_by(email=sso_email).first()
            
            if user:
                # 为现有用户创建SSO映射
                sso_mapping = SSOUserMapping(
                    user_id=user.id,
                    sso_config_id=self.config.id,
                    sso_user_id=sso_user_id,
                    sso_email=sso_email,
                    sso_username=sso_username,
                    last_login_at=get_beijing_time_naive(),
                    login_count=1
                )
                db.session.add(sso_mapping)
            elif self.config.auto_create_user:
                # 创建新用户
                username = sso_username or sso_email.split('@')[0]
                
                # 确保用户名唯一
                base_username = username
                counter = 1
                while User.query.filter_by(username=username).first():
                    username = f"{base_username}_{counter}"
                    counter += 1
                
                user = User(
                    username=username,
                    email=sso_email,
                    display_name=full_name or display_name or username,
                    password_hash=None,  # SSO用户不需要密码
                    user_type='sso',
                    role=self.config.default_role,
                    is_active=True
                )
                db.session.add(user)
                db.session.flush()  # 获取用户ID
                
                # 创建SSO映射，保存详细的用户信息
                sso_mapping = SSOUserMapping(
                    user_id=user.id,
                    sso_config_id=self.config.id,
                    sso_user_id=sso_user_id,
                    sso_email=sso_email,
                    sso_username=sso_username,
                    last_login_at=get_beijing_time_naive(),
                    login_count=1
                )
                
                # 保存额外的用户信息到 metadata_json 字段
                metadata = {
                    'full_name': full_name,
                    'first_name': first_name,
                    'last_name': last_name,
                    'department': department,
                    'job_title': job_title,
                    'phone': phone,
                    'created_from_sso': True,
                    'sso_provider': self.config.provider
                }
                sso_mapping.metadata_json = json.dumps(metadata, ensure_ascii=False)  # 修复：原 metadata 列不存在（声明基类保留属性），数据从未落库
                db.session.add(sso_mapping)
            else:
                raise SSOAuthError("用户不存在且未启用自动创建用户功能")
        
        # 更新用户最后登录时间
        user.last_login = get_beijing_time_naive()
        
        try:
            db.session.commit()
            return user
        except Exception as e:
            db.session.rollback()
            raise SSOAuthError(f"保存用户信息失败: {str(e)}")

class SSOManager:
    """SSO管理器"""
    
    @staticmethod
    def get_enabled_configs():
        """获取所有启用的SSO配置"""
        return SSOConfig.query.filter_by(is_enabled=True).all()
    
    @staticmethod
    def get_default_config():
        """获取默认SSO配置"""
        return SSOConfig.query.filter_by(is_enabled=True, is_default=True).first()
    
    @staticmethod
    def get_auth_handler(sso_config):
        """根据配置获取认证处理器"""
        if sso_config.provider == 'microsoft365':
            # 根据sso_type选择认证方式
            if sso_config.sso_type == 'saml':
                return Microsoft365SAMLAuth(sso_config)
            else:
                # 保持向后兼容，默认使用SAML
                return Microsoft365SAMLAuth(sso_config)
        else:
            raise SSOAuthError(f"不支持的SSO提供商: {sso_config.provider}")
    
    @staticmethod
    def test_config(sso_config, test_type='config'):
        """测试SSO配置"""
        try:
            if test_type == 'config':
                # 验证配置完整性
                if sso_config.provider == 'microsoft365':
                    if sso_config.sso_type == 'saml':
                        # 详细验证每个字段
                        errors = []
                        
                        if not sso_config.saml_login_url:
                            errors.append("SAML登录URL未配置")
                        elif not sso_config.saml_login_url.startswith('https://'):
                            errors.append("SAML登录URL必须是HTTPS格式")
                        elif 'login.microsoftonline.com' not in sso_config.saml_login_url:
                            errors.append("SAML登录URL格式可能不正确，应包含login.microsoftonline.com")
                        
                        if not sso_config.entity_id:
                            errors.append("SAML实体ID未配置")
                        elif not sso_config.entity_id.startswith('https://'):
                            errors.append("SAML实体ID必须是HTTPS格式")
                        
                        if not sso_config.saml_certificate:
                            errors.append("SAML证书未配置")
                        elif 'BEGIN CERTIFICATE' not in sso_config.saml_certificate:
                            errors.append("SAML证书格式可能不正确，应包含BEGIN CERTIFICATE")
                        
                        if errors:
                            return False, f"配置验证失败: {'; '.join(errors)}"
                        
                        return True, "SAML配置验证通过"
                    else:
                        # 默认验证SAML配置
                        if not all([sso_config.saml_login_url, 
                                   sso_config.entity_id,
                                   sso_config.saml_certificate]):
                            return False, "Microsoft 365 SAML配置不完整，请检查SAML登录URL、实体ID和证书"
                        return True, "SAML配置验证通过"
                else:
                    return False, f"不支持的SSO提供商: {sso_config.provider}"
            
            elif test_type == 'auth_flow':
                # 测试认证流程
                try:
                    auth_handler = SSOManager.get_auth_handler(sso_config)
                    auth_url = auth_handler.get_authorization_url()
                    if auth_url:
                        return True, f"认证流程测试通过，授权URL已生成: {auth_url[:100]}..."
                    else:
                        return False, "无法生成授权URL"
                except SSOAuthError as e:
                    return False, f"SAML配置错误: {str(e)}"
                except Exception as e:
                    return False, f"认证流程测试失败: {str(e)}"
            
            elif test_type == 'user_info':
                # 这个测试需要实际的访问令牌，通常在回调中进行
                return True, "用户信息测试需要完整的认证流程"
            
            else:
                return False, "不支持的测试类型"
                
        except Exception as e:
            return False, f"测试失败: {str(e)}"
    
    @staticmethod
    def validate_callback_state(relay_state):
        """验证 SAML 回调 state 参数（强制校验：缺失或不匹配一律拒绝）

        返回 (config_id, return_to)：
        - config_id: 发起登录时使用的 SSO 配置 ID（避免同 provider 多配置时
          登录与回调查询到不同配置）
        - return_to: 发起时存入 session 的跳转目标（调用方需再做同站校验）
        """
        if not relay_state:
            raise SSOAuthError("回调缺少 state 参数（RelayState），拒绝处理")
        session_state = session.get('sso_state')
        if not session_state or session_state != relay_state:
            raise SSOAuthError("无效的状态参数，可能存在CSRF攻击")
        
        # 清除session中的状态
        session.pop('sso_state', None)
        config_id = session.pop('sso_config_id', None)
        return_to = session.pop('sso_return_to', None)
        
        if not config_id:
            raise SSOAuthError("无法找到SSO配置信息")
        
        return config_id, return_to

