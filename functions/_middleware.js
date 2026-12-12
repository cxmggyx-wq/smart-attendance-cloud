import {
  appendRoleHintCookie,
  appendSessionCookies,
  clearSessionCookies,
  createSessionToken,
  getAuthConfig,
  isSameOrigin,
  jsonResponse,
  timingSafeCompare,
  verifySession,
} from "../lib/auth.js";

const BLOCKED_PREFIXES = ["/lib/", "/functions/", "/.git", "/tests/"];
const BLOCKED_EXACT = new Set([
  "/wrangler.jsonc",
  "/wrangler.json",
  "/wrangler.toml",
  "/.dev.vars",
  "/.dev.vars.example",
  "/.gitignore",
  "/README.md",
  "/package.json",
  "/package-lock.json",
]);

function isProtectedInternalPath(pathname) {
  if (BLOCKED_EXACT.has(pathname)) return true;
  return BLOCKED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

function buildLoginHTML(hasError) {
  const errorMsg = hasError
    ? "<p style='color: #DC2626; font-size: 14px; font-weight: bold;'>❌ 口令错误，请重试</p>"
    : "";

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>企业内部系统 - 安全验证</title>
  <style>
    body { font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; background: #F4F5F7; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
    .login-box { background: white; padding: 40px; border-radius: 16px; box-shadow: 0 10px 25px rgba(0,0,0,0.05); text-align: center; width: 320px; border: 1px solid #E2E8F0; }
    .title { font-size: 20px; font-weight: 800; color: #0F172A; margin-bottom: 12px; }
    .subtitle { font-size: 12px; color: #64748B; margin-bottom: 24px; }
    input { padding: 12px; border: 2px solid #E2E8F0; border-radius: 8px; width: 100%; box-sizing: border-box; margin-bottom: 16px; text-align: center; font-size: 16px; outline: none; transition: 0.2s; }
    input:focus { border-color: #4F46E5; }
    button { background: #0F172A; color: white; border: none; padding: 12px; border-radius: 8px; cursor: pointer; font-size: 16px; font-weight: 600; width: 100%; transition: 0.2s; }
    button:hover { background: #4F46E5; }
  </style>
</head>
<body>
  <div class="login-box">
    <div class="title">🏢 内部考勤系统</div>
    <div class="subtitle">管理员与只读人员统一登录入口</div>
    ${errorMsg}
    <form method="POST" action="/login">
      <input type="password" name="code" placeholder="请输入访问口令" required autofocus autocomplete="off">
      <button type="submit">进入系统</button>
    </form>
  </div>
</body>
</html>`;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);

  // 1. 禁止直接通过静态资源路径访问服务端源码或配置文件
  if (isProtectedInternalPath(url.pathname)) {
    return new Response("Not Found", { status: 404 });
  }

  // 2. 校验服务端密钥环境变量是否已正确配置
  const authConfig = getAuthConfig(env);
  if (!authConfig) {
    console.error(
      JSON.stringify({
        message: "auth secrets missing",
        path: url.pathname,
      })
    );
    if (url.pathname.startsWith("/api")) {
      return jsonResponse(
        { error: "SERVER_MISCONFIGURED", message: "服务端未配置访问口令环境变量（ADMIN_CODE / USER_CODE / AUTH_SECRET）" },
        503
      );
    }
    return new Response("服务端尚未配置认证密钥（ADMIN_CODE / USER_CODE / AUTH_SECRET），请联系管理员。", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=UTF-8", "Cache-Control": "no-store" },
    });
  }

  // 3. 退出登录（POST，防止跨站图片/链接触发登出）
  if (request.method === "POST" && url.pathname === "/logout") {
    if (!isSameOrigin(request)) {
      return jsonResponse({ error: "FORBIDDEN_ORIGIN" }, 403);
    }
    const headers = new Headers({
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store",
    });
    clearSessionCookies(headers, request.url);
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
  }

  // 4. 登录提交（允许已登录用户重新登录/切换账号）
  if (request.method === "POST" && url.pathname === "/login") {
    if (!isSameOrigin(request)) {
      return new Response("Forbidden", { status: 403 });
    }
    try {
      const formData = await request.formData();
      const code = String(formData.get("code") || "");
      const [isAdminMatch, isUserMatch] = await Promise.all([
        timingSafeCompare(code, authConfig.adminCode),
        timingSafeCompare(code, authConfig.userCode),
      ]);

      if (isAdminMatch || isUserMatch) {
        const role = isAdminMatch ? "admin" : "user";
        const token = await createSessionToken(role, authConfig.authSecret);
        const headers = new Headers({
          Location: "/",
          "Cache-Control": "no-store",
        });
        appendSessionCookies(headers, token, role, request.url);
        return new Response("Login Success", { status: 302, headers });
      }

      return new Response("Login Failed", {
        status: 302,
        headers: { Location: "/?error=1", "Cache-Control": "no-store" },
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "login parse error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return new Response("Bad Request", { status: 400 });
    }
  }

  // 5. 校验当前会话
  const session = await verifySession(request, env);

  // 6. 站内角色切换接口（服务端验证后重签发 HttpOnly Cookie）
  if (request.method === "POST" && url.pathname === "/api/auth/switch") {
    if (!isSameOrigin(request)) {
      return jsonResponse({ error: "FORBIDDEN_ORIGIN", message: "非法请求来源" }, 403);
    }
    if (!session) {
      return jsonResponse({ error: "UNAUTHORIZED", message: "会话已过期，请重新登录" }, 401);
    }

    try {
      const body = await request.json();
      const targetRole = body?.targetRole;
      if (targetRole !== "user" && targetRole !== "admin") {
        return jsonResponse({ error: "BAD_REQUEST", message: "无效的目标角色" }, 400);
      }
      if (targetRole === "admin" && !(await timingSafeCompare(String(body?.code || ""), authConfig.adminCode))) {
        return jsonResponse({ error: "INVALID_CODE", message: "管理员口令错误" }, 403);
      }
      const token = await createSessionToken(targetRole, authConfig.authSecret);
      const headers = new Headers({
        "Content-Type": "application/json; charset=UTF-8",
        "Cache-Control": "no-store",
      });
      appendSessionCookies(headers, token, targetRole, request.url);
      return new Response(JSON.stringify({ ok: true, role: targetRole }), { status: 200, headers });
    } catch {
      return jsonResponse({ error: "BAD_REQUEST", message: "请求格式错误" }, 400);
    }
  }

  // 7. 已认证放行；若未认证，对 /api 返回 401 JSON，对页面返回登录界面
  if (session) {
    const response = await next();
    if (url.pathname === "/" || url.pathname === "/index.html") {
      // 防止前端 user_role Cookie 被篡改或浏览器缓存认证页面导致视图与真实权限不一致
      const resHeaders = new Headers(response.headers);
      resHeaders.set("Cache-Control", "no-store");
      appendRoleHintCookie(resHeaders, session.role, request.url);
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: resHeaders,
      });
    }
    return response;
  }

  if (url.pathname.startsWith("/api")) {
    return jsonResponse({ error: "UNAUTHORIZED", message: "未登录或会话已过期" }, 401);
  }

  const hasError = url.searchParams.get("error") === "1";
  return new Response(buildLoginHTML(hasError), {
    status: hasError ? 401 : 200,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
    },
  });
}
