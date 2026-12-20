#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""可选的独立 OTLP gRPC 接收服务（TraceService / MetricsService）。

运行前安装 deploy/requirements-otlp.txt；本模块缺少依赖时不会降级为其他协议。
鉴权沿用控制台创建的 Trace 令牌：gRPC metadata ``authorization: Bearer <token>``。
默认只监听 127.0.0.1:4317。远程接入应配置 TLS，并用 Nginx 或防火墙限制来源。
"""
import base64
import binascii
import importlib
import json
import os
import signal
import sys
import threading
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

import monitor_db as mdb
import traces

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4317
DEFAULT_WORKERS = 8
SHUTDOWN_GRACE = 10

Config = namedtuple("Config", "host port workers cert key")

_DEPENDENCY_MODULES = (
    ("grpc", "grpc"),
    ("json_format", "google.protobuf.json_format"),
    ("trace_pb2", "opentelemetry.proto.collector.trace.v1.trace_service_pb2"),
    ("trace_grpc", "opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc"),
    ("metrics_pb2", "opentelemetry.proto.collector.metrics.v1.metrics_service_pb2"),
    ("metrics_grpc", "opentelemetry.proto.collector.metrics.v1.metrics_service_pb2_grpc"),
)
_DEPENDENCY_ERROR = (
    "OTLP gRPC 依赖不可用，请运行 python3 -m pip install -r "
    "deploy/requirements-otlp.txt（需要 grpcio、opentelemetry-proto 及其 protobuf 依赖）"
)
_DEPS = None


class DependencyError(RuntimeError):
    """gRPC 或 OpenTelemetry protobuf 依赖缺失或版本不兼容。"""


def _load_dependencies():
    global _DEPS
    if _DEPS is not None:
        return _DEPS
    loaded = {}
    try:
        for key, module_name in _DEPENDENCY_MODULES:
            loaded[key] = importlib.import_module(module_name)
    except Exception as exc:
        # 旧版生成的 pb2 与不兼容 protobuf 组合也可能在 import 时抛 TypeError。
        raise DependencyError("%s；加载错误：%s: %s" % (_DEPENDENCY_ERROR, type(exc).__name__, exc))
    _DEPS = loaded
    return _DEPS


def availability():
    """返回 ``(是否可用, 错误说明)``；不会启动服务或连接数据库。"""
    try:
        _load_dependencies()
        return True, ""
    except DependencyError as exc:
        return False, str(exc)


def _env_int(env, name, default, minimum, maximum):
    raw = env.get(name, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError("%s 必须为整数" % name)
    if not minimum <= value <= maximum:
        raise ValueError("%s 必须在 %d–%d 之间" % (name, minimum, maximum))
    return value


def load_config(environ=None):
    """从环境读取监听、并发和 TLS 配置；port=0 供操作系统分配测试端口。"""
    env = os.environ if environ is None else environ
    host = str(env.get("MONITOR_OTLP_GRPC_HOST", DEFAULT_HOST)).strip()
    if not host:
        raise ValueError("MONITOR_OTLP_GRPC_HOST 不能为空")
    port = _env_int(env, "MONITOR_OTLP_GRPC_PORT", DEFAULT_PORT, 0, 65535)
    workers = _env_int(env, "MONITOR_OTLP_GRPC_WORKERS", DEFAULT_WORKERS, 1, 256)
    cert = str(env.get("MONITOR_OTLP_GRPC_TLS_CERT", "")).strip()
    key = str(env.get("MONITOR_OTLP_GRPC_TLS_KEY", "")).strip()
    if bool(cert) != bool(key):
        raise ValueError("MONITOR_OTLP_GRPC_TLS_CERT 与 MONITOR_OTLP_GRPC_TLS_KEY 必须同时设置")
    return Config(host, port, workers, cert, key)


def _authorization(context):
    for item in context.invocation_metadata() or ():
        if len(item) >= 2 and str(item[0]).lower() == "authorization":
            return item[1]
    return ""


def _abort(context, code, message):
    # gRPC 的 abort 会抛异常；return 让简单 fake context 也能在测试中终止处理。
    context.abort(code, message)


def _trace_error_code(grpc, status):
    codes = grpc.StatusCode
    return {
        400: codes.INVALID_ARGUMENT,
        401: codes.UNAUTHENTICATED,
        403: codes.PERMISSION_DENIED,
        404: codes.NOT_FOUND,
        409: codes.ALREADY_EXISTS,
        413: codes.RESOURCE_EXHAUSTED,
        429: codes.RESOURCE_EXHAUSTED,
        501: codes.UNIMPLEMENTED,
        503: codes.UNAVAILABLE,
    }.get(status, codes.INTERNAL)


def _decode_trace_id(value, size):
    """MessageToDict 将 bytes 编成 base64，而 traces.py 的 OTLP/JSON 入口使用 hex。"""
    if not isinstance(value, str):
        return value
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return value
    return raw.hex() if len(raw) == size else value


def _normalise_trace_ids(document):
    if not isinstance(document, dict):
        return
    for resource in document.get("resourceSpans") or ():
        scopes = list(resource.get("scopeSpans") or ()) + list(resource.get("instrumentationLibrarySpans") or ())
        for scope in scopes:
            for span in scope.get("spans") or ():
                if "traceId" in span:
                    span["traceId"] = _decode_trace_id(span["traceId"], 16)
                if "spanId" in span:
                    span["spanId"] = _decode_trace_id(span["spanId"], 8)
                if "parentSpanId" in span:
                    span["parentSpanId"] = _decode_trace_id(span["parentSpanId"], 8)


def _export(deps, request, context, ingest, response_factory, transform=None):
    grpc = deps["grpc"]
    authorization = _authorization(context)
    if ingest is None:
        return _abort(context, grpc.StatusCode.UNIMPLEMENTED,
                      "当前监控后端未提供 traces.ingest_metrics，Metrics 导出未实现")
    try:
        document = deps["json_format"].MessageToDict(
            request, preserving_proto_field_name=False, use_integers_for_enums=True)
        if transform is not None:
            transform(document)
        raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except Exception as exc:
        return _abort(context, grpc.StatusCode.INVALID_ARGUMENT,
                      "OTLP protobuf 转 JSON 失败：%s" % exc)
    try:
        ingest(raw, authorization)
    except traces.TraceError as exc:
        return _abort(context, _trace_error_code(grpc, exc.status), exc.message)
    except (ValueError, UnicodeError) as exc:
        return _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "OTLP 数据格式不正确：%s" % exc)
    except Exception:
        return _abort(context, grpc.StatusCode.INTERNAL, "OTLP 后端处理失败")
    return response_factory()


class TraceService(object):
    def __init__(self, deps=None):
        self.deps = deps or _load_dependencies()

    def Export(self, request, context):
        deps = self.deps
        return _export(deps, request, context, traces.ingest,
                       deps["trace_pb2"].ExportTraceServiceResponse, _normalise_trace_ids)


class MetricsService(object):
    def __init__(self, deps=None):
        self.deps = deps or _load_dependencies()

    def Export(self, request, context):
        deps = self.deps
        return _export(deps, request, context, getattr(traces, "ingest_metrics", None),
                       deps["metrics_pb2"].ExportMetricsServiceResponse)


def _endpoint(host, port):
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    return "%s:%d" % (host, port)


def create_server(config=None):
    """创建未启动的 gRPC 服务，返回 ``(server, 实际绑定端口)``。"""
    cfg = config or load_config()
    deps = _load_dependencies()
    executor = ThreadPoolExecutor(max_workers=cfg.workers)
    server = deps["grpc"].server(executor, maximum_concurrent_rpcs=cfg.workers)
    deps["trace_grpc"].add_TraceServiceServicer_to_server(TraceService(deps), server)
    deps["metrics_grpc"].add_MetricsServiceServicer_to_server(MetricsService(deps), server)
    address = _endpoint(cfg.host, cfg.port)
    if cfg.cert:
        with open(cfg.cert, "rb") as cert_file:
            cert = cert_file.read()
        with open(cfg.key, "rb") as key_file:
            key = key_file.read()
        credentials = deps["grpc"].ssl_server_credentials(((key, cert),))
        bound_port = server.add_secure_port(address, credentials)
    else:
        bound_port = server.add_insecure_port(address)
    if not bound_port:
        server.stop(0)
        raise RuntimeError("无法监听 %s（端口可能已被占用）" % address)
    return server, bound_port


def main():
    try:
        _load_dependencies()
    except DependencyError as exc:
        raise SystemExit(str(exc))
    try:
        config = load_config()
        mdb.init_db()
        server, bound_port = create_server(config)
        server.start()
    except (DependencyError, OSError, RuntimeError, ValueError) as exc:
        raise SystemExit("OTLP gRPC 启动失败：%s" % exc)

    stopping = threading.Event()

    def request_stop(signum, frame):
        stopping.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    print("OTLP gRPC listening on %s (TLS=%s, workers=%d)" %
          (_endpoint(config.host, bound_port), "on" if config.cert else "off", config.workers), flush=True)
    try:
        stopping.wait()
    finally:
        stopped = server.stop(SHUTDOWN_GRACE)
        if stopped is not None:
            stopped.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
