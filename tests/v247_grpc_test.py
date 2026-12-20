#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OTLP gRPC：fake proto/grpc 模块下的映射、鉴权、状态、配置与部署检查。

Run: python3 -W ignore tests/v247_grpc_test.py
不要求安装 grpcio 或 opentelemetry-proto。
"""
import copy
import enum
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import otlpgrpc  # noqa: E402


class StatusCode(enum.Enum):
    INVALID_ARGUMENT = 1
    UNAUTHENTICATED = 2
    PERMISSION_DENIED = 3
    NOT_FOUND = 4
    ALREADY_EXISTS = 5
    RESOURCE_EXHAUSTED = 6
    UNIMPLEMENTED = 7
    UNAVAILABLE = 8
    INTERNAL = 9


class FakeAbort(Exception):
    pass


class FakeContext(object):
    def __init__(self, metadata=()):
        self.metadata = metadata
        self.code = None
        self.details = ""

    def invocation_metadata(self):
        return self.metadata

    def abort(self, code, details):
        self.code, self.details = code, details
        raise FakeAbort(details)


class FakeServer(object):
    def __init__(self):
        self.registrations = []
        self.insecure_addresses = []
        self.secure_addresses = []
        self.stopped = []

    def add_insecure_port(self, address):
        self.insecure_addresses.append(address)
        return self._port(address)

    def add_secure_port(self, address, credentials):
        self.secure_addresses.append((address, credentials))
        return self._port(address)

    @staticmethod
    def _port(address):
        port = int(address.rsplit(":", 1)[1])
        return port or 54317

    def stop(self, grace):
        self.stopped.append(grace)


class FakeGrpc(types.ModuleType):
    def __init__(self):
        types.ModuleType.__init__(self, "grpc")
        self.StatusCode = StatusCode
        self.servers = []
        self.credentials = []

    def server(self, executor, maximum_concurrent_rpcs):
        server = FakeServer()
        server.executor = executor
        server.maximum_concurrent_rpcs = maximum_concurrent_rpcs
        self.servers.append(server)
        return server

    def ssl_server_credentials(self, pairs):
        credentials = ("TLS", pairs)
        self.credentials.append(credentials)
        return credentials


class FakeJsonFormat(types.ModuleType):
    def __init__(self, document=None, error=None):
        types.ModuleType.__init__(self, "google.protobuf.json_format")
        self.document = document if document is not None else {}
        self.error = error
        self.calls = []

    def MessageToDict(self, request, **kwargs):
        self.calls.append((request, kwargs))
        if self.error is not None:
            raise self.error
        return copy.deepcopy(self.document)


def module(name, **attrs):
    result = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(result, key, value)
    return result


def register_trace(servicer, server):
    server.registrations.append(("trace", servicer))


def register_metrics(servicer, server):
    server.registrations.append(("metrics", servicer))


def make_deps(document=None, conversion_error=None):
    grpc = FakeGrpc()
    json_format = FakeJsonFormat(document, conversion_error)
    trace_pb2 = module("trace_pb2", ExportTraceServiceResponse=type("ExportTraceServiceResponse", (object,), {}))
    metrics_pb2 = module("metrics_pb2", ExportMetricsServiceResponse=type("ExportMetricsServiceResponse", (object,), {}))
    return {
        "grpc": grpc,
        "json_format": json_format,
        "trace_pb2": trace_pb2,
        "trace_grpc": module("trace_grpc", add_TraceServiceServicer_to_server=register_trace),
        "metrics_pb2": metrics_pb2,
        "metrics_grpc": module("metrics_grpc", add_MetricsServiceServicer_to_server=register_metrics),
    }


def trace_document():
    return {
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "orders"}}]},
            "scopeSpans": [{"spans": [{
                "traceId": "AAECAwQFBgcICQoLDA0ODw==",
                "spanId": "AAECAwQFBgc=",
                "parentSpanId": "CAcGBQQDAgE=",
                "name": "GET /orders",
                "kind": 2,
                "startTimeUnixNano": "1000000",
                "endTimeUnixNano": "2000000",
                "status": {"code": 2},
            }]}],
        }],
    }


class OtlpGrpcTest(unittest.TestCase):
    def setUp(self):
        self.old_deps = otlpgrpc._DEPS
        otlpgrpc._DEPS = None

    def tearDown(self):
        otlpgrpc._DEPS = self.old_deps

    def assert_aborted(self, service, context, code):
        with self.assertRaises(FakeAbort):
            service.Export(object(), context)
        self.assertIs(context.code, code)

    def test_missing_dependency_has_install_command(self):
        with mock.patch.object(otlpgrpc.importlib, "import_module", side_effect=ImportError("No module named grpc")):
            available, error = otlpgrpc.availability()
        self.assertFalse(available)
        self.assertIn("deploy/requirements-otlp.txt", error)
        self.assertIn("grpcio", error)
        self.assertIn("ImportError", error)

    def test_availability_with_fake_modules(self):
        fake_modules = {name: module(name) for _, name in otlpgrpc._DEPENDENCY_MODULES}
        with mock.patch.object(otlpgrpc.importlib, "import_module", side_effect=lambda name: fake_modules[name]):
            available, error = otlpgrpc.availability()
        self.assertTrue(available)
        self.assertEqual(error, "")

    def test_default_config(self):
        config = otlpgrpc.load_config({})
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 4317)
        self.assertEqual(config.workers, 8)
        self.assertEqual((config.cert, config.key), ("", ""))

    def test_custom_config(self):
        config = otlpgrpc.load_config({
            "MONITOR_OTLP_GRPC_HOST": "::1",
            "MONITOR_OTLP_GRPC_PORT": "5317",
            "MONITOR_OTLP_GRPC_WORKERS": "3",
            "MONITOR_OTLP_GRPC_TLS_CERT": "/tmp/otlp cert.pem",
            "MONITOR_OTLP_GRPC_TLS_KEY": "/tmp/otlp key.pem",
        })
        self.assertEqual(config, ("::1", 5317, 3, "/tmp/otlp cert.pem", "/tmp/otlp key.pem"))

    def test_invalid_config(self):
        cases = (
            {"MONITOR_OTLP_GRPC_HOST": " "},
            {"MONITOR_OTLP_GRPC_PORT": "65536"},
            {"MONITOR_OTLP_GRPC_PORT": "abc"},
            {"MONITOR_OTLP_GRPC_WORKERS": "0"},
            {"MONITOR_OTLP_GRPC_WORKERS": "257"},
            {"MONITOR_OTLP_GRPC_TLS_CERT": "cert.pem"},
            {"MONITOR_OTLP_GRPC_TLS_KEY": "key.pem"},
        )
        for env in cases:
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    otlpgrpc.load_config(env)

    def test_trace_mapping_auth_and_standard_response(self):
        deps = make_deps(trace_document())
        service = otlpgrpc.TraceService(deps)
        context = FakeContext((("authorization", "Bearer trace_secret"),))
        captured = {}

        def ingest(raw, authorization):
            captured.update(json.loads(raw.decode("utf-8")), authorization=authorization)
            return {"accepted": 1}

        with mock.patch.object(otlpgrpc.traces, "ingest", side_effect=ingest):
            response = service.Export(object(), context)
        self.assertIsInstance(response, deps["trace_pb2"].ExportTraceServiceResponse)
        self.assertEqual(captured["authorization"], "Bearer trace_secret")
        span = captured["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(span["traceId"], "000102030405060708090a0b0c0d0e0f")
        self.assertEqual(span["spanId"], "0001020304050607")
        self.assertEqual(span["parentSpanId"], "0807060504030201")
        self.assertEqual(span["kind"], 2)
        _, kwargs = deps["json_format"].calls[0]
        self.assertFalse(kwargs["preserving_proto_field_name"])
        self.assertTrue(kwargs["use_integers_for_enums"])

    def test_trace_authentication_failure(self):
        for metadata in ((), (("authorization", "Basic nope"),)):
            with self.subTest(metadata=metadata):
                deps = make_deps(trace_document())
                context = FakeContext(metadata)
                with mock.patch.object(otlpgrpc.traces, "ingest",
                                       side_effect=otlpgrpc.traces.TraceError(401, "需要 Bearer 令牌")):
                    self.assert_aborted(otlpgrpc.TraceService(deps), context, StatusCode.UNAUTHENTICATED)
                self.assertIn("Bearer", context.details)

    def test_trace_error_status_mapping(self):
        cases = ((400, StatusCode.INVALID_ARGUMENT), (413, StatusCode.RESOURCE_EXHAUSTED),
                 (503, StatusCode.UNAVAILABLE))
        for status, code in cases:
            with self.subTest(status=status):
                deps = make_deps(trace_document())
                context = FakeContext((("authorization", "Bearer trace_secret"),))
                with mock.patch.object(otlpgrpc.traces, "ingest",
                                       side_effect=otlpgrpc.traces.TraceError(status, "ingest rejected")):
                    self.assert_aborted(otlpgrpc.TraceService(deps), context, code)
                self.assertEqual(context.details, "ingest rejected")

    def test_protobuf_conversion_failure_is_invalid_argument(self):
        deps = make_deps(conversion_error=ValueError("bad protobuf value"))
        context = FakeContext()
        with mock.patch.object(otlpgrpc.traces, "ingest") as ingest:
            self.assert_aborted(otlpgrpc.TraceService(deps), context, StatusCode.INVALID_ARGUMENT)
        ingest.assert_not_called()
        self.assertIn("bad protobuf value", context.details)

    def test_backend_failure_is_internal_without_details(self):
        deps = make_deps(trace_document())
        context = FakeContext()
        with mock.patch.object(otlpgrpc.traces, "ingest", side_effect=RuntimeError("private database path")):
            self.assert_aborted(otlpgrpc.TraceService(deps), context, StatusCode.INTERNAL)
        self.assertEqual(context.details, "OTLP 后端处理失败")
        self.assertNotIn("database", context.details)

    def test_metrics_mapping_auth_and_standard_response(self):
        document = {"resourceMetrics": [{"scopeMetrics": [{"metrics": [{"name": "http.requests"}]}]}]}
        deps = make_deps(document)
        context = FakeContext((("AUTHORIZATION", "Bearer trace_metrics"),))
        captured = {}

        def ingest_metrics(raw, authorization):
            captured.update(json.loads(raw.decode("utf-8")), authorization=authorization)

        with mock.patch.object(otlpgrpc.traces, "ingest_metrics", side_effect=ingest_metrics, create=True):
            response = otlpgrpc.MetricsService(deps).Export(object(), context)
        self.assertIsInstance(response, deps["metrics_pb2"].ExportMetricsServiceResponse)
        self.assertEqual(captured["authorization"], "Bearer trace_metrics")
        self.assertEqual(captured["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]["name"], "http.requests")

    def test_metrics_authentication_failure(self):
        deps = make_deps({"resourceMetrics": []})
        context = FakeContext()
        with mock.patch.object(otlpgrpc.traces, "ingest_metrics",
                               side_effect=otlpgrpc.traces.TraceError(401, "token required"), create=True):
            self.assert_aborted(otlpgrpc.MetricsService(deps), context, StatusCode.UNAUTHENTICATED)

    def test_missing_metrics_backend_is_unimplemented(self):
        deps = make_deps({"resourceMetrics": []})
        context = FakeContext()
        with mock.patch.object(otlpgrpc.traces, "ingest_metrics", None, create=True):
            self.assert_aborted(otlpgrpc.MetricsService(deps), context, StatusCode.UNIMPLEMENTED)
        self.assertIn("ingest_metrics", context.details)

    def test_create_insecure_server_limits_concurrency(self):
        deps = make_deps()
        config = otlpgrpc.load_config({"MONITOR_OTLP_GRPC_WORKERS": "4"})
        with mock.patch.object(otlpgrpc, "_load_dependencies", return_value=deps):
            server, port = otlpgrpc.create_server(config)
        self.assertIs(server, deps["grpc"].servers[0])
        self.assertEqual(port, 4317)
        self.assertEqual(server.insecure_addresses, ["127.0.0.1:4317"])
        self.assertEqual(server.secure_addresses, [])
        self.assertEqual(server.executor._max_workers, 4)
        self.assertEqual(server.maximum_concurrent_rpcs, 4)
        self.assertEqual([name for name, _ in server.registrations], ["trace", "metrics"])
        self.assertIsInstance(server.registrations[0][1], otlpgrpc.TraceService)
        self.assertIsInstance(server.registrations[1][1], otlpgrpc.MetricsService)

    def test_create_tls_server_and_ipv6_endpoint(self):
        deps = make_deps()
        with tempfile.TemporaryDirectory(prefix="v247_grpc_") as work:
            cert = os.path.join(work, "server.crt")
            key = os.path.join(work, "server.key")
            with io.open(cert, "wb") as handle:
                handle.write(b"CERTIFICATE")
            with io.open(key, "wb") as handle:
                handle.write(b"PRIVATE-KEY")
            config = otlpgrpc.load_config({
                "MONITOR_OTLP_GRPC_HOST": "::1",
                "MONITOR_OTLP_GRPC_PORT": "0",
                "MONITOR_OTLP_GRPC_TLS_CERT": cert,
                "MONITOR_OTLP_GRPC_TLS_KEY": key,
            })
            with mock.patch.object(otlpgrpc, "_load_dependencies", return_value=deps):
                server, port = otlpgrpc.create_server(config)
        self.assertEqual(port, 54317)
        self.assertEqual(server.insecure_addresses, [])
        self.assertEqual(server.secure_addresses[0][0], "[::1]:0")
        credentials = server.secure_addresses[0][1]
        self.assertEqual(credentials[1], ((b"PRIVATE-KEY", b"CERTIFICATE"),))

    def test_main_missing_dependency_fails_before_database(self):
        error = otlpgrpc.DependencyError(otlpgrpc._DEPENDENCY_ERROR)
        with mock.patch.object(otlpgrpc, "_load_dependencies", side_effect=error), \
                mock.patch.object(otlpgrpc.mdb, "init_db") as init_db:
            with self.assertRaises(SystemExit) as raised:
                otlpgrpc.main()
        self.assertIn("deploy/requirements-otlp.txt", str(raised.exception))
        init_db.assert_not_called()

    def test_requirements_python_compatibility(self):
        path = os.path.join(ROOT, "deploy", "requirements-otlp.txt")
        with io.open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn('grpcio<1.49; python_version == "3.6"', text)
        self.assertIn('opentelemetry-proto<1.13; python_version == "3.6"', text)
        self.assertIn('grpcio>=1.48.2; python_version >= "3.7"', text)
        self.assertIn('opentelemetry-proto>=1.12.0; python_version >= "3.7"', text)
        self.assertIn("新版 Python", text)

    def test_systemd_security_and_optional_environment(self):
        path = os.path.join(ROOT, "deploy", "monitor-otlp-grpc.service")
        with io.open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("WorkingDirectory=/opt/opspulse", text)
        self.assertIn("EnvironmentFile=-/etc/opspulse/monitor.env", text)
        self.assertIn("ExecStart=/usr/bin/python3 /opt/opspulse/otlpgrpc.py", text)
        self.assertNotIn("/opt/server-monitor", text)
        self.assertNotIn("/etc/monitor", text)
        self.assertIn("MONITOR_OTLP_GRPC_HOST=127.0.0.1", text)
        self.assertIn("MONITOR_OTLP_GRPC_PORT=4317", text)
        for setting in ("NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=full", "ProtectHome=true",
                        "ProtectKernelModules=true", "ProtectControlGroups=true", "RestrictAddressFamilies="):
            self.assertIn(setting, text)
        self.assertIn("Nginx", text)
        self.assertIn("防火墙", text)
        self.assertIn("MONITOR_OTLP_GRPC_TLS_CERT", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
