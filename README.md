# 企业智能考勤系统（Cloudflare Pages）

## 环境变量与 Secrets 配置

项目运行依赖以下 3 个环境变量（**请勿硬编码在源码中**）：

- `ADMIN_CODE`：管理员访问口令（具备排班编辑、保存权限）
- `USER_CODE`：普通成员口令（仅只读查看与导出权限）
- `AUTH_SECRET`：用于对会话 Cookie 进行 HMAC-SHA256 签名的随机密钥（建议至少 32 位随机字符）

### 本地开发

1. 复制 `.dev.vars.example` 为 `.dev.vars` 并填入自定义口令与随机 `AUTH_SECRET`。
2. 在 [wrangler.jsonc](wrangler.jsonc) 中将 `<YOUR_KV_NAMESPACE_ID>` 替换为你的 KV Namespace ID。
3. 运行本地预览：`npx wrangler pages dev .`

### 生产部署（Cloudflare Pages）

1. 在 Cloudflare Dashboard -> Pages -> Settings -> Bindings 中绑定 KV 命名空间 `ATTENDANCE_KV`（或通过 Wrangler 部署）。
2. 在 Settings -> Environment variables 中以 **Encrypt（Secret）** 方式配置 `ADMIN_CODE`、`USER_CODE` 与 `AUTH_SECRET`。
3. 需注意 Cloudflare KV 为最终一致性存储；若后续多人高频同时排班需要强一致性原子锁，建议将存储迁移至 **Cloudflare D1** 或 **Durable Objects**。
