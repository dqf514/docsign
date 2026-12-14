from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired, FileAllowed
from wtforms import StringField, PasswordField, EmailField, TextAreaField, SelectField, BooleanField, IntegerField, SubmitField, HiddenField
from wtforms.validators import DataRequired, Email, Length, EqualTo, Optional, NumberRange, ValidationError
from wtforms.widgets import TextArea

class LoginForm(FlaskForm):
    """Login form"""
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    password = PasswordField('Password', validators=[DataRequired()])
    captcha = StringField('Verification Code', validators=[DataRequired(), Length(min=4, max=4)])
    remember_me = BooleanField('Remember Me')
    submit = SubmitField('Login')

class RegisterForm(FlaskForm):
    """Registration form"""
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    email = EmailField('Email Address', validators=[DataRequired(), Email()])
    display_name = StringField('Display Name', validators=[Optional(), Length(max=100)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6, max=72)])  # bcrypt 上限 72 字节，超长会抛 ValueError 导致 500
    password2 = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password', message='Passwords do not match')])
    captcha = StringField('Verification Code', validators=[DataRequired(), Length(min=4, max=4)])
    language = SelectField('Language', choices=[('zh', 'Chinese'), ('en', 'English')], default='en')
    submit = SubmitField('Register')

class EmailConfigForm(FlaskForm):
    """Email configuration form"""
    # SMTP configuration
    smtp_server = StringField('SMTP Server', validators=[Optional(), Length(max=255)])
    smtp_port = IntegerField('SMTP Port', validators=[Optional(), NumberRange(min=1, max=65535)], default=587)
    smtp_username = StringField('SMTP Username', validators=[Optional(), Length(max=255)])
    smtp_password = PasswordField('SMTP Password', validators=[Optional()])
    use_tls = BooleanField('Use TLS Encryption', default=True)
    
    # Sender information
    sender_name = StringField('Sender Name', validators=[Optional(), Length(max=100)])
    sender_email = EmailField('Sender Email', validators=[Optional(), Email()])
    
    # Email template configuration
    email_signature = TextAreaField('Email Signature', validators=[Optional()], widget=TextArea())
    email_template = TextAreaField('Email Template', validators=[Optional()], widget=TextArea())
    theme_color = StringField('Theme Color', validators=[Optional(), Length(min=7, max=7)], default='#007bff')
    
    submit = SubmitField('Save Configuration')

class SignatureSessionForm(FlaskForm):
    """签名会话表单"""
    session_name = StringField('会话名称', validators=[DataRequired(), Length(max=200)])
    signature_type = SelectField('签名类型', 
                                choices=[
                                    ('single', '单人签名'),
                                    ('distribute', '分发签名'),
                                    ('collaborative', '多人合签'),
                                    ('sequential', '顺序签名')
                                ],
                                validators=[DataRequired()])
    submit = SubmitField('下一步')

class SingleSignatureForm(FlaskForm):
    """单人签名表单"""
    subject = StringField('签名主题', validators=[Optional(), Length(max=200)])
    signer_name = StringField('签名人姓名', validators=[Optional(), Length(max=100)])
    signer_email = EmailField('签名人邮箱', validators=[Optional(), Email()])
    signer_phone = StringField('签名人电话', validators=[Optional(), Length(max=20)])
    send_email = HiddenField('发送邮件通知', default='true')
    submit = SubmitField('创建签名链接')

class DistributeSignatureForm(FlaskForm):
    """分发签名表单"""
    subject = StringField('签名主题', validators=[Optional(), Length(max=200)])
    signers_list = TextAreaField('签名人列表', validators=[Optional()], widget=TextArea())
    send_email = HiddenField('发送邮件通知', default='true')
    email_subject = StringField('邮件主题', validators=[Optional(), Length(max=200)])
    email_content = TextAreaField('邮件内容', validators=[Optional()], widget=TextArea())
    generate_excel = BooleanField('生成Excel列表', default=True)
    submit = SubmitField('开始分发')

class CollaborativeSignatureForm(FlaskForm):
    """多人合签表单"""
    subject = StringField('签名主题', validators=[Optional(), Length(max=200)])
    send_email = HiddenField('发送邮件通知', default='true')
    email_subject = StringField('邮件主题', validators=[Optional(), Length(max=200)])
    email_content = TextAreaField('邮件内容', validators=[Optional()], widget=TextArea())
    submit = SubmitField('创建合签会话')

class SequentialSignatureForm(FlaskForm):
    """顺序签名表单"""
    send_email = HiddenField('发送邮件通知', default='true')
    submit = SubmitField('创建顺序签名会话')

class PasswordChangeForm(FlaskForm):
    """修改密码表单"""
    current_password = PasswordField('当前密码', validators=[DataRequired()])
    new_password = PasswordField('新密码', validators=[DataRequired(), Length(min=6, max=72)])  # bcrypt 上限 72 字节
    new_password2 = PasswordField('确认新密码', validators=[DataRequired(), EqualTo('new_password', message='密码不匹配')])
    submit = SubmitField('修改密码')
    
    def __init__(self, *args, **kwargs):
        super(PasswordChangeForm, self).__init__(*args, **kwargs)
        # 动态设置标签
        from translations import get_text, get_current_language
        lang = get_current_language()
        self.current_password.label.text = get_text('current_password', lang)
        self.new_password.label.text = get_text('new_password', lang)
        self.new_password2.label.text = get_text('confirm_new_password', lang)
        self.submit.label.text = get_text('change_password', lang)

class ProfileForm(FlaskForm):
    """个人资料表单"""
    display_name = StringField('显示名称', validators=[Optional(), Length(max=100)])
    email = EmailField('邮箱地址', validators=[DataRequired(), Email()])
    language = SelectField('语言', choices=[('zh', '中文'), ('en', 'English')])
    submit = SubmitField('保存')
    
    def __init__(self, *args, **kwargs):
        super(ProfileForm, self).__init__(*args, **kwargs)
        # 动态设置标签
        from translations import get_text, get_current_language
        lang = get_current_language()
        self.display_name.label.text = get_text('display_name', lang)
        self.email.label.text = get_text('email', lang)
        self.language.label.text = get_text('language', lang)
        self.submit.label.text = get_text('save', lang)

class UploadForm(FlaskForm):
    """文件上传表单"""
    file = FileField('选择文件', validators=[
        FileRequired(message='请选择文件'),
        FileAllowed(['pdf'], message='只支持PDF文件')
    ])
    submit = SubmitField('上传')

class EmailPreferenceForm(FlaskForm):
    """邮件偏好设置表单"""
    email_preference = SelectField('邮件发送方式', 
                                 choices=[('system', '使用系统默认设置'), ('custom', '使用自定义邮件配置')],
                                 default='system',
                                 validators=[DataRequired()])
    default_email_config_id = SelectField('默认邮件配置', 
                                        coerce=int,
                                        validators=[Optional()])
    submit = SubmitField('保存偏好')

class UserEmailConfigForm(FlaskForm):
    """用户邮件配置表单"""
    name = StringField('配置名称', validators=[DataRequired(), Length(max=100)])
    
    # SMTP配置
    smtp_server = StringField('SMTP服务器', validators=[DataRequired(), Length(max=255)])
    smtp_port = IntegerField('SMTP端口', validators=[DataRequired(), NumberRange(min=1, max=65535)], default=587)
    smtp_username = StringField('SMTP用户名', validators=[DataRequired(), Length(max=255)])
    smtp_password = PasswordField('SMTP密码', validators=[Optional()])
    use_tls = BooleanField('使用TLS加密', default=True)
    
    # 发件人信息
    sender_name = StringField('发件人姓名', validators=[DataRequired(), Length(max=100)])
    sender_email = EmailField('发件人邮箱', validators=[DataRequired(), Email()])
    
    # Email template configuration
    email_signature = TextAreaField('Email Signature', validators=[Optional()], widget=TextArea())
    email_template = TextAreaField('Email Template', validators=[Optional()], widget=TextArea())
    theme_color = StringField('Theme Color', validators=[Optional(), Length(min=7, max=7)], default='#007bff')
    
    # 隐藏字段用于编辑
    config_id = HiddenField()
    
    submit = SubmitField('Save Configuration')

class SystemEmailConfigForm(FlaskForm):
    """系统邮件配置表单"""
    name = StringField('配置名称', validators=[DataRequired(), Length(max=100)])
    smtp_server = StringField('SMTP服务器', validators=[DataRequired(), Length(max=255)])
    smtp_port = IntegerField('端口', validators=[DataRequired(), NumberRange(min=1, max=65535)])
    smtp_username = StringField('用户名', validators=[DataRequired(), Length(max=255)])
    smtp_password = PasswordField('密码')  # 编辑时可选
    use_tls = BooleanField('使用TLS')
    sender_name = StringField('发件人姓名', validators=[DataRequired(), Length(max=100)])
    sender_email = EmailField('发件人邮箱', validators=[DataRequired(), Email()])
    email_signature = TextAreaField('邮件签名', validators=[Optional()], widget=TextArea())
    submit = SubmitField('Save Configuration')

class UserManagementForm(FlaskForm):
    """用户管理表单"""
    username = StringField('用户名', validators=[DataRequired(), Length(min=3, max=80)])
    email = StringField('邮箱', validators=[DataRequired(), Email()])
    display_name = StringField('显示名称', validators=[DataRequired(), Length(min=1, max=100)])
    password = PasswordField('密码', validators=[Length(min=6, max=72)])  # bcrypt 上限 72 字节
    language = SelectField('语言', choices=[('zh', '中文'), ('en', 'English')], default='en')
    user_type = SelectField('用户类型', choices=[('local', '本地用户'), ('sso', 'SSO用户')], default='local')
    role = SelectField('角色', choices=[('user', '普通用户'), ('admin', '管理员')], default='user')
    is_active = BooleanField('激活状态', default=True)
    submit = SubmitField('保存用户')

class GraphAPIConfigForm(FlaskForm):
    """Graph API配置表单"""
    name = StringField('Configuration Name', validators=[DataRequired(), Length(max=100)])
    description = TextAreaField('Configuration Description', validators=[Optional(), Length(max=255)])
    
    # Azure AD 配置
    tenant_id = StringField('Azure Tenant ID', validators=[DataRequired(), Length(max=255)])
    client_id = StringField('Azure Client ID', validators=[DataRequired(), Length(max=255)])
    client_secret = PasswordField('Azure Client Secret', validators=[Optional(), Length(max=255)])
    
    # 功能配置
    enable_user_search = BooleanField('Enable User Search', default=True)
    max_search_results = IntegerField('Max Search Results', validators=[DataRequired(), NumberRange(min=1, max=50)], default=10)
    search_timeout = IntegerField('Search Timeout (seconds)', validators=[DataRequired(), NumberRange(min=5, max=300)], default=30)
    
    # 状态配置
    is_enabled = BooleanField('Enable Configuration', default=True)
    is_default = BooleanField('Set as Default Configuration', default=False)
    
    submit = SubmitField('Save Configuration')
    
    def __init__(self, is_edit=False, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.is_edit = is_edit
        
        # 如果是编辑模式，客户端密钥不是必填的
        if is_edit:
            self.client_secret.validators = [Optional(), Length(max=255)]
        else:
            # 如果是创建模式，客户端密钥是必填的
            self.client_secret.validators = [DataRequired(), Length(max=255)]
    
    def validate_tenant_id(self, field):
        """验证租户ID格式"""
        import re
        guid_pattern = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        if not re.match(guid_pattern, field.data):
            raise ValidationError('Azure Tenant ID format is incorrect, should be GUID format')
    
    def validate_client_id(self, field):
        """验证客户端ID格式"""
        import re
        guid_pattern = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        if not re.match(guid_pattern, field.data):
            raise ValidationError('Azure Client ID format is incorrect, should be GUID format')
    
    def validate_client_secret(self, field):
        """验证客户端密钥"""
        # 如果是创建模式，客户端密钥是必填的
        if not self.is_edit and not field.data:
            raise ValidationError('Azure Client Secret is required')
        
        # 如果是编辑模式且提供了密钥，验证长度
        if field.data and len(field.data) < 8:
            raise ValidationError('Azure Client Secret must be at least 8 characters long') 