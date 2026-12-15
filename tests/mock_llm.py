#!/usr/bin/env python3
"""Mock OpenAI-compatible chat completions endpoint for the v2.6 tests (sandbox only).

  python3 mock_llm.py <port> <workdir>
Each POST /v1/chat/completions pops the first entry of <workdir>/queue.json and logs the request body to
<workdir>/requests.jsonl. Queue entries:
  {"content": "text"}                                   plain answer
  {"tool": "run_command", "args": {...}}                one tool call
  {"http": 500, "error": "boom"}                        provider error
Requests without "Authorization: Bearer test-key-123" get 401 (like a real provider with a wrong key).
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

PORT, WORK = int(sys.argv[1]), sys.argv[2]
LOCK = threading.Lock()
N = [0]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):                                  # 1.6.8: GET /v1/models for "查询模型"
        if not self.path.startswith("/v1/models"):
            return self.reply(404, {"error": {"message": "not found"}})
        if self.headers.get("Authorization") != "Bearer test-key-123":
            return self.reply(401, {"error": {"message": "Authentication Fails (invalid api key)"}})
        self.reply(200, {"object": "list", "data": [{"id": "mock"}, {"id": "mock-large"}, {"id": "mock-vision"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        with LOCK:
            with open(os.path.join(WORK, "requests.jsonl"), "a") as f:
                f.write(json.dumps({"path": self.path, "auth": self.headers.get("Authorization"), "body": body},
                                   ensure_ascii=False) + "\n")
            if self.headers.get("Authorization") != "Bearer test-key-123":
                return self.reply(401, {"error": {"message": "Authentication Fails (invalid api key)"}})
            q = os.path.join(WORK, "queue.json")
            items = json.load(open(q)) if os.path.exists(q) else []
            item = items.pop(0) if items else {"content": "OK"}
            json.dump(items, open(q, "w"))
            N[0] += 1
        if "http" in item:
            return self.reply(item["http"], {"error": {"message": item.get("error", "error")}})
        msg = {"role": "assistant", "content": item.get("content", "")}
        if item.get("tool"):
            msg["content"] = item.get("content", "")
            msg["tool_calls"] = [{"id": "call_%d" % N[0], "type": "function",
                                  "function": {"name": item["tool"], "arguments": json.dumps(item.get("args", {}))}}]
        if item.get("reasoning"):
            msg["reasoning_content"] = item["reasoning"]
        self.reply(200, {"id": "x", "object": "chat.completion", "model": body.get("model"),
                         "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if item.get("tool") else "stop"}],
                         "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}})


class S(ThreadingMixIn, HTTPServer):
    daemon_threads = True


S(("127.0.0.1", PORT), H).serve_forever()
