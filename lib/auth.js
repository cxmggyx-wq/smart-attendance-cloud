// 共享鉴权、Cookie 解析、HMAC 会话签名与参数校验工具

const SESSION_MAX_AGE_SECONDS = 2592000; // 30 天
const VALID_MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * 解析 Cookie 请求头为键值对 Map（避免动态构造正则匹配敏感值）
 */
export function parseCookies(cookieHeader) {
  const map = new Map();
  if (!cookieHeader) return map;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) map.set(key, val);
  }
  return map;
}

/**
 * 常量时间字符串比对：先对双方做 SHA-256 定长摘要，再调用 timingSafeEqual
 */
export async function timingSafeCompare(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string") {
    return false;
  }
  const [providedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", textEncoder.encode(provided)),
    crypto.subtle.digest("SHA-256", textEncoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(providedDigest, expectedDigest);
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

/**
 * 检查必要的环境变量（Secrets）是否已配置
 */
export function getAuthConfig(env) {
  const adminCode = typeof env?.ADMIN_CODE === "string" ? env.ADMIN_CODE : "";
  const userCode = typeof env?.USER_CODE === "string" ? env.USER_CODE : "";
  const authSecret = typeof env?.AUTH_SECRET === "string" ? env.AUTH_SECRET : "";
  if (!adminCode || !userCode || !authSecret) {
    return null;
  }
  return { adminCode, userCode, authSecret };
}

/**
 * 签发包含角色与过期时间的 HMAC 会话令牌
 */
export async function createSessionToken(role, authSecret) {
  const payload = {
    role,
    exp: Date.now() + SESSION_MAX_AGE_SECONDS * 1000,
    jti: crypto.randomUUID(),
  };
  const payloadB64 = toBase64Url(textEncoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(authSecret);
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, textEncoder.encode(payloadB64))
  );
  return `${payloadB64}.${toBase64Url(signature)}`;
}

/**
 * 校验客户端携带的 auth_token 会话令牌
 */
export async function verifySession(request, env) {
  const cfg = getAuthConfig(env);
  if (!cfg) return null;

  const cookies = parseCookies(request.headers.get("Cookie"));
  const token = cookies.get("auth_token");
  if (!token || !token.includes(".")) return null;

  const dotIdx = token.indexOf(".");
  const payloadB64 = token.slice(0, dotIdx);
  const sigB64 = token.slice(dotIdx + 1);
  if (!payloadB64 || !sigB64) return null;

  try {
    const key = await importHmacKey(cfg.authSecret);
    const sigBytes = fromBase64Url(sigB64);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      textEncoder.encode(payloadB64)
    );
    if (!valid) return null;

    const payload = JSON.parse(textDecoder.decode(fromBase64Url(payloadB64)));
    if (
      !payload ||
      (payload.role !== "admin" && payload.role !== "user") ||
      typeof payload.exp !== "number" ||
      payload.exp <= Date.now()
    ) {
      return null;
    }
    return { role: payload.role, exp: payload.exp };
  } catch {
    return null;
  }
}

function buildCookieLine(name, value, requestUrl, { httpOnly = false, maxAge = SESSION_MAX_AGE_SECONDS } = {}) {
  const secure = new URL(requestUrl).protocol === "https:" ? "; Secure" : "";
  return `${name}=${value}; Path=/;${httpOnly ? " HttpOnly;" : ""} SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

export function appendRoleHintCookie(headers, role, requestUrl) {
  headers.append("Set-Cookie", buildCookieLine("user_role", role, requestUrl));
}

/**
 * 构造会话 Cookie Header（HTTPS 下自动附加 Secure）
 */
export function appendSessionCookies(headers, token, role, requestUrl) {
  headers.append("Set-Cookie", buildCookieLine("auth_token", token, requestUrl, { httpOnly: true }));
  // user_role 仅作为前端 UI 渲染提示，所有服务端鉴权均以 HttpOnly 的 auth_token 为准
  appendRoleHintCookie(headers, role, requestUrl);
}

/**
 * 清除会话 Cookie
 */
export function clearSessionCookies(headers, requestUrl) {
  headers.append("Set-Cookie", buildCookieLine("auth_token", "", requestUrl, { httpOnly: true, maxAge: 0 }));
  headers.append("Set-Cookie", buildCookieLine("user_role", "", requestUrl, { maxAge: 0 }));
}

/**
 * 同源校验（针对状态变更请求的基础 CSRF 防护）
 */
export function isSameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try {
    return origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

export function isValidMonth(month) {
  return typeof month === "string" && VALID_MONTH_RE.test(month);
}

export function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}
