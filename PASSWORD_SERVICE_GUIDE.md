# 密码验证服务使用说明（域名 `https://docs.tsaopc.cn`）

## 1. 创建密码

1. 管理员登录系统后访问 `https://docs.tsaopc.cn/password-service/manage`。
2. 在“Create / Update Password”内填写：
   - **资源 ID (可选)**：为空则启用“仅密码”模式；建议为每个静态页设置独立 ID。
   - **标签**、**密码**、备注信息等。
3. 保存即可；列表中可随时编辑或删除。

## 2. 前端调用示例

```html
<script>
const API = 'https://docs.tsaopc.cn/password-service/api/verify';

async function verify(resourceId, password) {
  const payload = { password };
  if (resourceId) payload.resource_id = resourceId;

  const res = await fetch(API, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (data.success) {
    // TODO: 显示受保护内容
  } else {
    alert(data.message || '密码错误');
  }
}
</script>
```

- **仅密码模式**：调用 `verify(null, password)`；服务端会匹配任意密码记录。
- **资源 ID + 密码（推荐）**：调用 `verify('your-resource-id', password)`，避免不同页面共用同一密码。

## 3. 日志与管理

- 管理页面内 “Access Logs” 会实时展示最近访问记录（时间、IP、UA、成功/失败等）。
- 所有密码和日志数据保存在 `authservice/data/` 下的 JSON 文件，无需改动数据库。

## 4. 部署提示

1. 上传 `app.py` 与整个 `authservice/` 目录到服务器。
2. 重启服务后访问 `/password-service/manage` 配置密码。
3. 静态页面调用上述 API 即可实现密码保护（接口已开放 CORS，可本地或跨域调用）。
