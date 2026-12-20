# -*- coding: utf-8 -*-
"""1.12 对外 API 管理：总开关、来源限制、限速、令牌、接口目录与 OpenAPI。

平台原有的对外接口
  /mcp                    Model Context Protocol（Streamable HTTP，Bearer opk_… 令牌）
  /api/agent/v1/tools     工具列表
  /api/agent/v1/call      调用一个工具
  /api/ext/v1/tickets…    第三方工单系统同步（Bearer tkt_… 令牌）
  /api/ext/v1/oncall      值班表同步

本模块只做“管理面”：把上面这些接口整理成可阅读的目录（含说明与 curl 示例），
生成 OpenAPI 3.1 文档，并提供总开关、来源 IP、限速设置。真正的鉴权仍在 agentapi / tickets 里，
它们在鉴权时读取这里的设置，所以关闭总开关后旧令牌也会立即失效。

Compatibility: Python 3.6+ standard library only.
"""
import ipaddress
import json
import re

import agentapi
import monitor_db as mdb
import tickets

META_KEY = "external_api"
DEFAULTS = {"enabled": True, "allow_ips": "", "rate_limit": 120, "docs_enabled": True}
MAX_RATE = 6000


def load(conn):
    out = dict(DEFAULTS)
    raw = mdb.get_meta(conn, META_KEY)
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                out.update({k: data[k] for k in DEFAULTS if k in data})
        except ValueError:
            pass
    return out


def save(conn, data):
    cur = load(conn)
    if "enabled" in data:
        cur["enabled"] = bool(data["enabled"])
    if "docs_enabled" in data:
        cur["docs_enabled"] = bool(data["docs_enabled"])
    if "allow_ips" in data:
        try:
            cur["allow_ips"] = ",".join(agentapi.clean_ips(data["allow_ips"]))
        except mdb.ValidationError as e:
            raise mdb.ValidationError(str(e))
    if "rate_limit" in data:
        try:
            n = int(data["rate_limit"])
        except (TypeError, ValueError):
            raise mdb.ValidationError("每分钟调用次数无效")
        if not 10 <= n <= MAX_RATE:
            raise mdb.ValidationError("每分钟调用次数需在 10~%d 之间" % MAX_RATE)
        cur["rate_limit"] = n
    mdb.set_meta(conn, META_KEY, json.dumps(cur, ensure_ascii=False))
    conn.commit()
    return cur


def allowed(conn, ip):
    """返回 (ok, 原因)。供 agentapi / tickets 鉴权时调用。"""
    cfg = load(conn)
    if not cfg.get("enabled", True):
        return False, "对外 API 已停用（系统设置 → 对外 API）"
    nets = [x for x in str(cfg.get("allow_ips") or "").split(",") if x]
    if nets:
        try:
            addr = ipaddress.ip_address(str(ip or ""))
        except ValueError:
            return False, "来源 IP 无法识别"
        for n in nets:
            try:
                if addr in ipaddress.ip_network(n, strict=False):
                    return True, ""
            except ValueError:
                continue
        return False, "来源 IP 不在允许范围（系统设置 → 对外 API）"
    return True, ""


# ------------------------------------------------------------------ 接口目录
def _opk_items():
    return [
        {"kind": "MCP", "method": "POST", "path": "/mcp", "scope": "read/manage/fix/ops",
         "summary": "Model Context Protocol 入口，AI 助手 / MCP 客户端直接连接",
         "params": "JSON-RPC 风格请求（initialize、tools/list、tools/call）",
         "curl": "curl -s https://<平台地址>/mcp -H 'Authorization: Bearer opk_…' "
                 "-H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'",
         "response": "JSON-RPC 结果；tools/call 返回工具输出"},
        {"kind": "REST", "method": "GET", "path": "/api/agent/v1/tools", "scope": "read",
         "summary": "列出令牌可用的工具（按令牌权限过滤）",
         "params": "无", "curl": "curl -s https://<平台地址>/api/agent/v1/tools -H 'Authorization: Bearer opk_…'",
         "response": "{\"tools\":[{\"name\":\"get_overview\",…}],\"account\":\"\",\"scopes\":[…]}"},
        {"kind": "REST", "method": "GET", "path": "/api/agent/v1/metrics", "scope": "read",
         "summary": "读取平台自身 Prometheus 指标（仅聚合值，不含监控对象标签）",
         "params": "无；令牌只通过 Authorization 请求头传递",
         "curl": "curl -s https://<平台地址>/api/agent/v1/metrics -H 'Authorization: Bearer smk_…'",
         "response": "Prometheus 0.0.4 纯文本指标"},
        {"kind": "REST", "method": "POST", "path": "/api/agent/v1/call", "scope": "read/manage/fix/ops",
         "summary": "调用一个工具，与 MCP 的工具参数一致",
         "params": "{\"tool\":\"get_overview\",\"arguments\":{}}",
         "curl": "curl -s https://<平台地址>/api/agent/v1/call -H 'Authorization: Bearer opk_…' "
                 "-H 'Content-Type: application/json' -d '{\"tool\":\"get_overview\",\"arguments\":{}}'",
         "response": "{\"ok\":true,\"result\":…}"},
        {"kind": "REST", "method": "POST", "path": "/api/agent/v1/logs", "scope": "ingest",
         "summary": "结构化日志上报（2.34），每批条数与单条长度受系统设置限制，请求体可用 gzip",
         "params": "{\"events\":[{\"ts\":1700000000,\"source\":\"web1/nginx\",\"level\":\"error\","
                   "\"message\":\"upstream timed out\",\"attrs\":{\"status\":503}}]}",
         "curl": "curl -s https://<平台地址>/api/agent/v1/logs -H 'Authorization: Bearer smk_…' "
                 "-H 'Content-Type: application/json' --data-binary @logs.json",
         "response": "{\"ok\":true,\"accepted\":1,\"skipped\":0,\"retention_days\":7}"},
        {"kind": "文档", "method": "GET", "path": "/api/openapi.json", "scope": "read",
         "summary": "本平台对外接口的 OpenAPI 3.1 文档（令牌或管理员会话都可访问）",
         "params": "无", "curl": "curl -s https://<平台地址>/api/openapi.json -H 'Authorization: Bearer opk_…'",
         "response": "OpenAPI 3.1 JSON"},
    ]


def _ticket_items():
    return [
        {"kind": "工单同步", "method": "GET", "path": "/api/ext/v1/tickets", "scope": "tkt_ 令牌",
         "summary": "增量拉取工单（since 时间戳、status 过滤、limit 条数）",
         "params": "since（Unix 秒）、limit、status、q、priority",
         "curl": "curl -s 'https://<平台地址>/api/ext/v1/tickets?since=0&limit=100' -H 'Authorization: Bearer tkt_…'",
         "response": "{\"items\":[…],\"ts\":…}"},
        {"kind": "工单同步", "method": "POST", "path": "/api/ext/v1/tickets", "scope": "tkt_ 令牌",
         "summary": "新建工单或按 external_id 更新（带 external_id 时自动去重更新）",
         "params": "title、descr、priority、category、external_id、assignee、target",
         "curl": "curl -s https://<平台地址>/api/ext/v1/tickets -H 'Authorization: Bearer tkt_…' "
                 "-H 'Content-Type: application/json' -d '{\"title\":\"磁盘告警\",\"priority\":\"P2\",\"external_id\":\"JIRA-1024\"}'",
         "response": "{\"ok\":true,\"created\":true,\"ticket\":{…}}"},
        {"kind": "工单同步", "method": "GET", "path": "/api/ext/v1/tickets/{编号或 external_id}", "scope": "tkt_ 令牌",
         "summary": "读取一张工单及其时间线", "params": "路径参数：工单编号（如 T20261218001）或 external_id",
         "curl": "curl -s https://<平台地址>/api/ext/v1/tickets/T20261218001 -H 'Authorization: Bearer tkt_…'",
         "response": "{\"ticket\":{…},\"events\":[…]}"},
        {"kind": "工单同步", "method": "POST", "path": "/api/ext/v1/tickets/{编号或 external_id}", "scope": "tkt_ 令牌",
         "summary": "更新状态、优先级、处理人、处理结果或追加备注",
         "params": "status、priority、assignee、resolution、comment",
         "curl": "curl -s https://<平台地址>/api/ext/v1/tickets/T20261218001 -H 'Authorization: Bearer tkt_…' "
                 "-H 'Content-Type: application/json' -d '{\"status\":\"processing\"}'",
         "response": "{\"ok\":true,\"ticket\":{…}}"},
        {"kind": "工单同步", "method": "GET", "path": "/api/ext/v1/oncall", "scope": "tkt_ 令牌",
         "summary": "读取当前与历史值班表", "params": "无",
         "curl": "curl -s https://<平台地址>/api/ext/v1/oncall -H 'Authorization: Bearer tkt_…'",
         "response": "{\"items\":[…]}"},
        {"kind": "工单同步", "method": "POST", "path": "/api/ext/v1/oncall", "scope": "tkt_ 令牌",
         "summary": "整体替换值班表（items 列表）", "params": "{\"items\":[{…}]}",
         "curl": "curl -s https://<平台地址>/api/ext/v1/oncall -H 'Authorization: Bearer tkt_…' "
                 "-H 'Content-Type: application/json' -d '{\"items\":[]}'",
         "response": "{\"ok\":true,\"count\":0}"},
    ]


def catalog():
    """接口目录：分组、说明、参数、curl 示例，全部来自代码里的真实定义。"""
    tools = []
    for name, scope, _fn, desc, props, req in agentapi.TOOLS:
        scopes = scope if isinstance(scope, tuple) else (scope,)
        tools.append({"kind": "MCP 工具", "method": "TOOL", "path": name,
                      "scope": "/".join(agentapi.SCOPE_LABEL.get(s, s) for s in scopes),
                      "summary": desc,
                      "params": "、".join(sorted(props)) or "无",
                      "required": req,
                      "curl": "{\"tool\":\"%s\",\"arguments\":{}}" % name,
                      "response": "工具输出（JSON 或 Markdown）"})
    return [
        {"group": "AI 接入（令牌 opk_…）", "desc": "给 AI 助手、MCP 客户端、自动化脚本使用。令牌按账号权限与范围（读取 / 管理 / 修复 / 运维）授权。",
         "items": _opk_items()},
        {"group": "工单系统对接（令牌 tkt_…）", "desc": "给企业已有工单系统（JIRA、禅道、自建平台）同步工单与值班表，只有一个令牌，可在“工单与值班”里生成。",
         "items": _ticket_items()},
        {"group": "MCP 工具目录", "desc": "通过 /mcp 或 /api/agent/v1/call 可调用的全部工具；实际可用范围取决于令牌权限。",
         "items": tools},
    ]


# ------------------------------------------------------------------ OpenAPI
SCOPE_DESC = {"read": "读取监控数据", "manage": "修改配置 / 维护窗口 / 工单",
              "fix": "提交漏洞修复申请", "ops": "提交服务器运维申请"}


def _tool_schema(props):
    out = {}
    for k, v in (props or {}).items():
        if not isinstance(v, dict):
            continue
        t = v.get("type")
        item = {}
        if t == "array":
            item = {"type": "array", "items": v.get("items") or {"type": "string"}}
            if (v.get("items") or {}).get("enum"):
                item["items"] = {"type": "string", "enum": v["items"]["enum"]}
        elif t == "integer":
            item = {"type": "integer"}
            if "minimum" in v:
                item["minimum"] = v["minimum"]
            if "maximum" in v:
                item["maximum"] = v["maximum"]
        elif t == "boolean":
            item = {"type": "boolean"}
        elif t == "object":
            item = {"type": "object"}
        else:
            item = {"type": "string"}
            if v.get("enum"):
                item["enum"] = v["enum"]
        if v.get("description"):
            item["description"] = v["description"]
        out[k] = item
    return out


def openapi(base_url=""):
    tools = {}
    for name, scope, _fn, desc, props, req in agentapi.TOOLS:
        scopes = scope if isinstance(scope, tuple) else (scope,)
        tools[name] = {"summary": desc, "scopes": list(scopes),
                       "schema": _tool_schema(props), "required": list(req or [])}
    doc = {
        "openapi": "3.1.0",
        "info": {"title": "服务器监控平台 · 对外 API", "version": mdb.VERSION,
                 "description": "令牌在控制台“系统设置 → 对外 API”创建。AI 接入使用 opk_ 令牌（范围：%s）；"
                                "工单系统对接使用 tkt_ 令牌。" % "、".join("%s=%s" % (k, v) for k, v in SCOPE_DESC.items())},
        "servers": [{"url": (base_url or "").rstrip("/") or "/"}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer",
                                                      "description": "Authorization: Bearer opk_… 或 tkt_…"}}},
        "security": [{"bearer": []}],
        "paths": {
            "/mcp": {"post": {"summary": "Model Context Protocol（Streamable HTTP）",
                              "tags": ["AI 接入"], "responses": {"200": {"description": "JSON-RPC 结果"}}}},
            "/api/agent/v1/tools": {"get": {"summary": "列出当前令牌可用的工具", "tags": ["AI 接入"],
                                            "responses": {"200": {"description": "工具列表"}}}},
            "/api/agent/v1/metrics": {"get": {
                "summary": "读取平台自身 Prometheus 指标（需要 read 范围）", "tags": ["AI 接入"],
                "responses": {"200": {"description": "Prometheus 0.0.4 聚合指标，不含对象标签",
                                      "content": {"text/plain; version=0.0.4": {"schema": {"type": "string"}}}},
                              "401": {"description": "缺少或无效令牌"}, "403": {"description": "令牌没有读取权限"}}}},
            "/api/agent/v1/call": {"post": {
                "summary": "调用工具", "tags": ["AI 接入"],
                "requestBody": {"required": True, "content": {"application/json": {"schema": {
                    "type": "object", "required": ["tool"],
                    "properties": {"tool": {"type": "string", "enum": list(tools)},
                                   "arguments": {"type": "object"}}}}}},
                "responses": {"200": {"description": "工具输出"}}}},
            "/api/ext/v1/tickets": {
                "get": {"summary": "拉取工单", "tags": ["工单系统对接"],
                        "parameters": [{"name": "since", "in": "query", "schema": {"type": "integer"}},
                                       {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                                       {"name": "status", "in": "query", "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "工单列表"}}},
                "post": {"summary": "新建或按 external_id 更新工单", "tags": ["工单系统对接"],
                         "responses": {"200": {"description": "工单"}}}},
            "/api/ext/v1/tickets/{ref}": {
                "get": {"summary": "读取工单与时间线", "tags": ["工单系统对接"],
                        "parameters": [{"name": "ref", "in": "path", "required": True, "schema": {"type": "string"}}],
                        "responses": {"200": {"description": "工单详情"}}},
                "post": {"summary": "更新工单", "tags": ["工单系统对接"],
                         "parameters": [{"name": "ref", "in": "path", "required": True, "schema": {"type": "string"}}],
                         "responses": {"200": {"description": "工单"}}}},
            "/api/ext/v1/oncall": {
                "get": {"summary": "读取值班表", "tags": ["工单系统对接"], "responses": {"200": {"description": "值班表"}}},
                "post": {"summary": "整体替换值班表", "tags": ["工单系统对接"], "responses": {"200": {"description": "结果"}}}},
        },
        "x-mcp-tools": tools,
    }
    return doc


# ------------------------------------------------------------------ 概览
def overview(conn):
    cfg = load(conn)
    tokens = agentapi.list_tokens(conn)
    now = __import__("time").time()
    out = []
    for t in tokens:
        out.append(dict(t, expired=bool(t["expires_at"] and t["expires_at"] < now)))
    tcfg = tickets.load_settings(conn)["inbound"]
    ticket_token = {"enabled": bool(tcfg.get("enabled")), "hint": tcfg.get("token_hint") or "",
                    "created_at": tcfg.get("created_at") or 0, "last_used": tcfg.get("last_used") or 0}
    return {"settings": cfg, "tokens": out, "ticket_token": ticket_token,
            "scopes": [{"key": k, "label": v} for k, v in agentapi.SCOPE_LABEL.items()],
            "max_tokens": 50, "rate_max": MAX_RATE}
