# 部署指南（DocSign）

> 本文档只包含通用部署模板与检查清单，不含内网拓扑/真实 IP。

## 运行要求

- Python 3.10+
- 依赖：`pip install -r requirements.txt`（仓库内 `venv/` 为 Windows 开发用；Linux 服务器需重建：`python3 -m venv venv && venv/bin/pip install -r requirements.txt`）
- SQLite（默认），数据库文件位于 `instance/docsign.db`
- SSO / Microsoft Graph 功能需要服务器可出站访问 Microsoft 端点

## 首次部署

1. 克隆仓库，创建 venv，安装依赖。
2. 创建 `.env`（**切勿提交到仓库**，`.gitignore` 已排除）：
   ```
   SECRET_KEY=<用 python -c "import secrets; print(secrets.token_hex(32))" 生成>
   ```
   - ⚠️ `SECRET_KEY` 缺失或为默认值时应用**拒绝启动**（防 session cookie 伪造），报错信息见启动日志。
   - ⚠️ Windows 下保存 `.env` 不要带 BOM（PowerShell `Set-Content -Encoding UTF8` 会带 BOM，导致 python-dotenv 静默解析失败）。用 Python 写文件或编辑器选 "UTF-8 without BOM"。
   - 更换 `SECRET_KEY` 会使所有已登录用户的 session 失效（需重新登录）。
3. 启动时自动执行（import 阶段，gunicorn 同样生效）：
   - `db.create_all()` + `ensure_schema_migrations()`：补缺失的表/列/唯一索引；
   - `run_startup_maintenance()`：清理 `output/` 下超过 30 天未写入的可再生成产物（不动 `uploads/` 原件）。

## 生产启动示例（Linux + gunicorn + nginx）

```bash
# 必须从仓库根目录启动：uploads/、instance/、output/ 等均为相对路径
venv/bin/gunicorn --workers 2 --bind 127.0.0.1:5016 --timeout 120 app:app
```

```nginx
location / {
    proxy_pass http://127.0.0.1:5016;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 16m;   # 与应用 MAX_CONTENT_LENGTH 保持一致
}
```

注意事项：

- 应用启用 `ProxyFix(x_for/x_proto/x_host/x_prefix)`，nginx 必须正确传上述头。
- 登录限流与密码服务限流为**进程内计数**（每个 gunicorn worker 各自统计）；调大 workers 会近似等比例放宽限流阈值，如需精确全局限流应引入 Redis。
- SSO 验签默认**强制 Assertion 签名**（Azure AD 只签断言、不签 Response 外层）；若 Azure AD 应用开启了 SAML 签名，可设 `SAML_WANT_SIGNED_RESPONSE=1` 连 Response 一起强制。租户完全无法签名时才可用 `SAML_ALLOW_UNSIGNED_SAML=1` 放行（有伪造登录风险，启动日志会打印 WARNING）。部署后请实际走一次 SSO 登录确认。
- SAML 的 HTTP-POST 回调是跨站 POST，浏览器默认 `SameSite=Lax` 不会带 session cookie。应用在 **HTTPS 请求下自动使用 `SameSite=None; Secure`**，HTTP 下退回 `Lax`。因此 SSO 必须经 HTTPS 访问，且 nginx 必须正确传 `X-Forwarded-Proto: https`，否则 state 校验会失败。

## 冒烟测试

```bash
venv/bin/python tests/smoke_test.py     # 或 Windows: venv\Scripts\python tests\smoke_test.py
```

零第三方依赖，覆盖编译、模板语法、应用导入、schema 迁移、安全助手、验证码一次性消费、SSO state 校验、限流器。**任何改动后、部署前运行一次。**

## 备份清单（均不在 git 内，必须单独备份）

| 路径 | 内容 | 可再生 |
|---|---|---|
| `instance/docsign.db` | 全部业务数据（含明文凭据，备份文件注意保管） | ❌ |
| `uploads/` | 用户上传的原始文档 | ❌ **不可替代** |
| `authservice/data/` | 密码服务数据与访问日志 | ❌ |
| `.env` | SECRET_KEY 等 | 可重新生成（会使 session 失效） |
| `output/` | 合并/生成的 PDF | ✅ 可随时重建 |
| `static/*_page_*.png`、`qr_*.png` | 预览图/二维码 | ✅ 重新上传/打开页面即重建 |

## 运维排查

- 启动报 `SECRET_KEY 未设置` → 检查 `.env`（注意 BOM 问题）。
- 运行时 `no such column` → 查看启动日志中 `ensure_schema_migrations` 的输出；该函数的异常会被捕获并只打印，新列必须同时加进 `models.py` 和该函数。
- SSO 登录报 `State verification failed` → 通常是跨站 POST 未携带 session cookie：确认经 **HTTPS** 访问且 nginx 传了 `X-Forwarded-Proto: https`（应用据此下发 `SameSite=None; Secure`）；内网 HTTP 直连时 cookie 为 `Lax`，SSO 不可用属预期，请走正式域名。
