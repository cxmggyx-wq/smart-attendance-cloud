import {
  isSameOrigin,
  isValidMonth,
  jsonResponse,
  verifySession,
} from "../lib/auth.js";

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

function validateStatePayload(state, expectedMonth) {
  if (!isPlainObject(state)) {
    return "state 必须为对象";
  }
  if (state.yearMonth !== expectedMonth) {
    return "state.yearMonth 与请求月份不一致";
  }
  if (!Array.isArray(state.departments) || state.departments.length === 0) {
    return "state.departments 必须为非空数组";
  }
  if (!state.departments.every((d) => typeof d === "string" && d.trim().length > 0)) {
    return "state.departments 包含无效部门名称";
  }
  if (!Array.isArray(state.employees)) {
    return "state.employees 必须为数组";
  }
  for (const emp of state.employees) {
    if (!isPlainObject(emp) || typeof emp.id !== "string" || !emp.id || typeof emp.name !== "string") {
      return "state.employees 包含无效员工记录";
    }
  }
  if (!isPlainObject(state.records)) {
    return "state.records 必须为对象";
  }
  return null;
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  if (!env?.ATTENDANCE_KV) {
    console.error(JSON.stringify({ message: "ATTENDANCE_KV binding missing", path: url.pathname }));
    return jsonResponse({ error: "KV_NOT_BOUND", message: "服务端未绑定 ATTENDANCE_KV 命名空间" }, 500);
  }

  // 纵深防御：即使中间件已拦截，API 处理器自身仍独立验证签名会话
  const session = await verifySession(request, env);
  if (!session) {
    return jsonResponse({ error: "UNAUTHORIZED", message: "登录状态已失效，请重新登录" }, 401);
  }

  const month = url.searchParams.get("month");
  if (!isValidMonth(month)) {
    return jsonResponse({ error: "INVALID_MONTH", message: "month 参数格式必须为 YYYY-MM" }, 400);
  }

  const key = `attendance_${month}`;

  // 处理 GET 请求：拉取数据（已登录成员均可读取）
  if (request.method === "GET") {
    try {
      const dataStr = await env.ATTENDANCE_KV.get(key);
      if (!dataStr) {
        return jsonResponse({ isEmpty: true });
      }
      return new Response(dataStr, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=UTF-8",
          "Cache-Control": "no-store",
        },
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "kv read error",
          month,
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ error: "KV_READ_ERROR", message: "读取云端数据失败" }, 500);
    }
  }

  // 处理 POST 请求：保存数据（仅管理员且同源请求可修改）
  if (request.method === "POST") {
    if (!isSameOrigin(request)) {
      return jsonResponse({ error: "FORBIDDEN_ORIGIN", message: "非法请求来源" }, 403);
    }

    if (session.role !== "admin") {
      return jsonResponse({ error: "FORBIDDEN", message: "您是普通只读用户，无权修改排班数据" }, 403);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ error: "INVALID_JSON", message: "请求体不是有效的 JSON" }, 400);
    }

    if (!isPlainObject(body)) {
      return jsonResponse({ error: "INVALID_BODY", message: "请求体格式错误" }, 400);
    }

    const { state, _version } = body;
    const validationError = validateStatePayload(state, month);
    if (validationError) {
      return jsonResponse({ error: "INVALID_STATE", message: validationError }, 400);
    }

    try {
      // 乐观锁校验（注：KV 为最终一致性存储，极高并发下强一致建议迁移至 Durable Objects / D1）
      const currentDataStr = await env.ATTENDANCE_KV.get(key);
      if (currentDataStr) {
        let currentData = null;
        try {
          currentData = JSON.parse(currentDataStr);
        } catch {
          currentData = null;
        }
        if (currentData?._version && currentData._version !== _version) {
          return jsonResponse(
            { error: "CONFLICT", message: "云端数据已被其他管理员更新" },
            409
          );
        }
      }

      // 仅持久化核心业务字段，避免写入 cachedDays 等派生缓存
      const stateToSave = {
        yearMonth: state.yearMonth,
        currentFilterDept: typeof state.currentFilterDept === "string" ? state.currentFilterDept : "全部",
        departments: state.departments,
        employees: state.employees,
        records: state.records,
      };

      const newVersion = crypto.randomUUID();
      const payloadToSave = JSON.stringify({ state: stateToSave, _version: newVersion });

      await env.ATTENDANCE_KV.put(key, payloadToSave);

      return jsonResponse({ _version: newVersion });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "kv write error",
          month,
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ error: "KV_WRITE_ERROR", message: "写入云端数据失败" }, 500);
    }
  }

  return jsonResponse({ error: "METHOD_NOT_ALLOWED", message: "不支持的请求方法" }, 405);
}
