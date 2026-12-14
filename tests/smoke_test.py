# -*- coding: utf-8 -*-
"""DocSign 冒烟测试 — 零第三方依赖。

从仓库根目录（或任意位置）运行：
    Windows:  venv\\Scripts\\python tests\\smoke_test.py
    Linux:    venv/bin/python tests/smoke_test.py

覆盖 2026-12 安全与修复批次的回归点：编译、模板语法、应用导入、
schema 迁移、安全助手、验证码一次性消费、SSO state 校验、密码服务限流。
改动代码后请在部署前运行；新增修复时在此补充用例。
"""
import sys
import os
import io

# 允许从任意工作目录运行
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(_ROOT)
sys.path.insert(0, _ROOT)
if hasattr(sys.stdout, 'buffer'):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')


def check(name, fn):
    fn()
    print(f'  OK  {name}')


def main():
    print('== DocSign smoke test ==')

    # 1. 编译检查
    import py_compile
    files = ['app.py', 'utils.py', 'models.py', 'forms.py', 'sso_auth.py',
             'ms_graph_api.py', 'authservice/routes.py', 'authservice/manager.py']

    def _compile():
        for f in files:
            py_compile.compile(f, doraise=True)
    check(f'py_compile ({len(files)} files)', _compile)

    # 2. Jinja 模板语法
    def _templates():
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(['templates', 'authservice/templates']))
        for t in ['single_signature.html', 'distribute_signature.html',
                  'collaborative_signature.html', 'sequential_signature.html',
                  'password_manager.html', 'base.html']:
            env.get_template(t)
    check('jinja template syntax', _templates)

    # 3. 应用导入（触发 SECRET_KEY 守卫 / create_all / schema 迁移 / 蓝图注册）
    import app as app_module

    def _routes():
        rules = list(app_module.app.url_map.iter_rules())
        assert len(rules) > 50, f'route count unexpected: {len(rules)}'
        rule_paths = {r.rule for r in rules}
        for required in ['/submit_signature/<session_id>', '/api/view_pdf/<filename>',
                         '/api/search_users', '/password-service/api/verify',
                         '/api/signature_status/<session_id>']:
            assert required in rule_paths, f'missing route: {required}'
    check('app import + route table', _routes)

    # 4. sso_user_mappings.metadata_json 列（启动时自动迁移）
    def _migration():
        from models import db
        from sqlalchemy import inspect
        with app_module.app.app_context():
            cols = {c['name'] for c in inspect(db.engine).get_columns('sso_user_mappings')}
        assert 'metadata_json' in cols, f'metadata_json missing: {cols}'
    check('schema migration (metadata_json)', _migration)

    # 5. 安全助手：同站重定向白名单 + 客户端 IP 提取
    def _helpers():
        with app_module.app.test_request_context(
                '/x', headers={'X-Forwarded-For': '1.2.3.4, 5.6.7.8'}):
            assert app_module._client_ip() == '1.2.3.4'
        assert app_module._is_safe_redirect_url('/dashboard') is True
        for bad in ['https://evil.com', '//evil.com', 'http://evil.com/x', '', None]:
            assert app_module._is_safe_redirect_url(bad) is False, bad
    check('redirect whitelist / client IP', _helpers)

    # 6. 验证码一次性消费（成功与失败都必须失效）
    def _captcha():
        with app_module.app.test_request_context('/'):
            from flask import session as sess
            from utils import validate_captcha, generate_captcha
            code = generate_captcha()
            assert len(code) == 4 and code.isdigit()
            sess['captcha'] = code
            assert validate_captcha(code) is True
            assert 'captcha' not in sess, 'captcha should be consumed on success'
            sess['captcha'] = code
            wrong = '0000' if code != '0000' else '1111'
            assert validate_captcha(wrong) is False
            assert 'captcha' not in sess, 'captcha should be consumed on failure'
    check('captcha one-time consumption', _captcha)

    # 7. SSO state 强制校验（缺失/不匹配一律拒绝；匹配返回 (config_id, return_to)）
    def _sso_state():
        with app_module.app.test_request_context('/auth/sso/callback/microsoft365'):
            from flask import session as sess
            from sso_auth import SSOManager, SSOAuthError
            for bad_state in [None, '', 'wrong-token']:
                sess['sso_state'] = 'token-abc'
                try:
                    SSOManager.validate_callback_state(bad_state)
                    raise AssertionError(f'should reject state: {bad_state!r}')
                except SSOAuthError:
                    pass
            sess['sso_state'] = 'token-abc'
            sess['sso_config_id'] = 999999
            sess['sso_return_to'] = '/dashboard'
            assert SSOManager.validate_callback_state('token-abc') == (999999, '/dashboard')
            assert 'sso_state' not in sess and 'sso_return_to' not in sess
    check('SSO state mandatory validation', _sso_state)

    # 8. 密码服务限流器（每 IP 窗口内最多 _RATE_LIMIT_MAX 次）
    def _rate_limit():
        from authservice import routes as pw_routes
        with app_module.app.test_request_context('/v', headers={'X-Forwarded-For': '9.9.9.9'}):
            assert pw_routes._client_ip() == '9.9.9.9'
        ip = f'10.0.0.{os.getpid() % 250}'  # 按进程取独立 IP，避免跨次运行累积
        for i in range(pw_routes._RATE_LIMIT_MAX):
            assert not pw_routes._is_rate_limited(ip), f'limited too early at attempt {i}'
        assert pw_routes._is_rate_limited(ip), 'should limit after max attempts'
    check('password service rate limiter', _rate_limit)

    print('ALL CHECKS PASSED')


if __name__ == '__main__':
    main()
