import http.client
import json
import os
import py_compile
import secrets
import shutil
import socket
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from rea_aegis.artifacts import ArtifactError
from rea_aegis.gateway import (
    GatewayServer,
    HandlerLoadError,
    RequestGuard,
    export_client,
    issue_token,
    verify_token,
    serve,
)
from rea_aegis.protect import keygen


class GatewayTests(unittest.TestCase):
    def test_idle_and_incomplete_headers_close_and_release_worker_slots(self):
        master = secrets.token_bytes(32)
        server = GatewayServer(("127.0.0.1", 0), master, lambda value: value)
        thread = threading.Thread(target=server.serve_forever)
        clients = []
        thread.start()
        try:
            for payload in (
                b"",
                b"POST /v1/evaluate HTTP/1.1\r\nHost: localhost\r\nX-Pending: ",
            ):
                client = socket.create_connection(server.server_address, timeout=10)
                clients.append(client)
                if payload:
                    client.sendall(payload)
            for client in clients:
                self.assertEqual(
                    client.recv(1),
                    b"",
                    "Incomplete headers must time out before POST dispatch",
                )
            connection = http.client.HTTPConnection(*server.server_address, timeout=3)
            try:
                connection.request(
                    "POST",
                    "/v1/evaluate",
                    json.dumps({"nonce": "b" * 32, "input": 42}),
                    {"Authorization": "Bearer " + issue_token(master, "after-timeout")},
                )
                response = connection.getresponse()
                self.assertEqual(
                    (response.status, json.loads(response.read())),
                    (200, {"result": 42}),
                )
            finally:
                connection.close()
        finally:
            for client in clients:
                client.close()
            server.shutdown()
            server.server_close()
            thread.join(5)
        acquired = 0
        try:
            while acquired < 16 and server.slots.acquire(blocking=False):
                acquired += 1
            self.assertEqual(acquired, 16)
        finally:
            for _ in range(acquired):
                server.slots.release()

    def test_reused_nonce_and_renewed_windows_expire_at_their_own_deadlines(self):
        guard = RequestGuard(capacity=2, requests_per_minute=1)
        self.assertTrue(guard.claim("a", "same", 2, 0))
        self.assertFalse(guard.claim("a", "same", 100, 2))
        self.assertTrue(guard.claim("b", "same", 120, 2))
        self.assertTrue(guard.claim("a", "same", 180, 60))
        self.assertFalse(guard.claim("a", "same", 180, 120))
        self.assertTrue(guard.claim("b", "other", 200, 120))
        self.assertTrue(guard.claim("a", "same", 240, 180))
        self.assertFalse(guard.claim("a", "same", 240, 181))
        self.assertLessEqual(len(guard.nonces), 2)
        self.assertLessEqual(len(guard.windows), 2)

    def test_concurrent_claims_execute_each_nonce_once(self):
        guard = RequestGuard()
        barrier = threading.Barrier(16)

        def claim(_):
            barrier.wait(timeout=5)
            return guard.claim("one-subject", "one-nonce", 100, 1)

        with ThreadPoolExecutor(max_workers=16) as pool:
            self.assertEqual(sum(pool.map(claim, range(16))), 1)

    def test_bad_server_key_fails_before_loading_handler(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            handler, marker = root / "handler.py", root / "executed"
            handler.write_text(
                f'from pathlib import Path\nPath({str(marker)!r}).write_text("executed")\ndef evaluate(value): return value\n'
            )
            with self.assertRaises(OSError):
                serve(root / "missing.key", f"{handler}:evaluate", 8765)
            self.assertFalse(marker.exists())

    def test_handler_restart_reads_current_source_despite_matching_cache_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            original = b"def evaluate(qty):\n    return qty * 10\n"
            handler.write_bytes(original)
            stamp = handler.stat().st_mtime_ns
            cache = Path(
                py_compile.compile(
                    str(handler),
                    doraise=True,
                    invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
                )
            )
            cached = cache.read_bytes()
            for price in (12, 14):
                with (
                    self.subTest(price=price),
                    patch("rea_aegis.gateway.GatewayServer") as start,
                ):
                    handler.write_bytes(original.replace(b"10", str(price).encode()))
                    os.utime(handler, ns=(stamp, stamp))
                    serve(key, f"{handler}:evaluate", 8765)
                    evaluate = start.call_args.args[2]
                    self.assertEqual(evaluate(3), 3 * price)
                    self.assertNotIn(evaluate.__module__, sys.modules)
                    self.assertEqual(cache.read_bytes(), cached)

    def test_source_handler_honors_encoding_without_creating_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_bytes(
                b'# coding: latin-1\ndef evaluate(value): return "caf\xe9"\n'
            )
            with patch("rea_aegis.gateway.GatewayServer") as start:
                serve(key, f"{handler}:evaluate", 8765)
                self.assertEqual(start.call_args.args[2](None), "café")
            self.assertFalse((root / "__pycache__").exists())

    def test_handler_dataclass_resolves_annotations_while_serving(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                """from __future__ import annotations
from dataclasses import dataclass
from typing import ClassVar, get_type_hints

Quantity = int

@dataclass
class Order:
    price: ClassVar[int] = 29
    quantity: Quantity

def evaluate(value):
    quantity_type = get_type_hints(Order)["quantity"]
    return Order(quantity_type(value)).quantity * Order.price
""",
                encoding="utf-8",
            )
            with patch("rea_aegis.gateway.GatewayServer") as start:
                server = start.return_value.__enter__.return_value

                def request():
                    evaluate = start.call_args.args[2]
                    self.assertEqual(evaluate("3"), 87)

                server.serve_forever.side_effect = request
                serve(key, f"{handler}:evaluate", 8765)
                server.serve_forever.assert_called_once_with()
                self.assertNotIn(start.call_args.args[2].__module__, sys.modules)

    def test_deferred_handlers_fail_before_bind_and_release_the_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                """from functools import partial

class Policy:
    async def __call__(self, value):
        return value

    def stream(self, value):
        yield value

policy = Policy()
configured = partial(policy)
stream = policy.stream
""",
                encoding="utf-8",
            )
            for name in ("policy", "configured", "stream"):
                with (
                    self.subTest(name=name),
                    patch("rea_aegis.gateway.GatewayServer") as start,
                ):
                    before = set(sys.modules)
                    with self.assertRaisesRegex(ArtifactError, name):
                        serve(key, f"{handler}:{name}", 8765)
                    start.assert_not_called()
                    self.assertFalse(
                        any(
                            module.startswith("rea_aegis_private_handler_")
                            for module in set(sys.modules) - before
                        )
                    )

    def test_incompatible_handler_arguments_stop_before_bind(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                """class Policy:
    def __call__(self, request, *, unit): return request
    def total(self, request, unit): return request

policy = Policy()
total = policy.total
def keywords(**kwargs): pass
def required(*args, unit, **kwargs): pass
""",
                encoding="utf-8",
            )
            for name in ("policy", "total", "keywords", "required"):
                with (
                    self.subTest(name=name),
                    patch("rea_aegis.gateway.GatewayServer") as start,
                ):
                    before = set(sys.modules)
                    with self.assertRaisesRegex(
                        ArtifactError, "one positional argument"
                    ):
                        serve(key, f"{handler}:{name}", 8765)
                    start.assert_not_called()
                    self.assertFalse(
                        any(
                            module.startswith("rea_aegis_private_handler_")
                            for module in set(sys.modules) - before
                        )
                    )

    def test_handler_argument_check_uses_the_actual_python_callable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                """from __future__ import annotations
from functools import partial, wraps

def scale(unit, quantity): return unit * quantity
@wraps(scale)
def adapted(value, /): return scale(3, value)
def options(value: Unknown, unit=3, *, offset=0): return value * unit + offset
def variadic(*args): return args[0] * 3
configured = partial(scale, 3)

class Policy:
    def __call__(self, request): return request * 3
policy = Policy()
bound = policy.__call__

class Static:
    @staticmethod
    def __call__(request): return request * 3
static = Static()
""",
                encoding="utf-8",
            )
            for name in (
                "adapted",
                "options",
                "variadic",
                "configured",
                "policy",
                "bound",
                "static",
            ):
                with (
                    self.subTest(name=name),
                    patch("rea_aegis.gateway.GatewayServer") as start,
                ):
                    serve(key, f"{handler}:{name}", 8765)
                    self.assertEqual(start.call_args.args[2](14), 42)

    def test_synchronous_adapter_can_wrap_a_coroutine_function(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                """import asyncio
import inspect
from functools import wraps

async def calculate(value):
    return value * 3

if hasattr(inspect, "markcoroutinefunction"):
    inspect.markcoroutinefunction(calculate)

@wraps(calculate)
def evaluate(value):
    return asyncio.run(calculate(value))
""",
                encoding="utf-8",
            )
            with patch("rea_aegis.gateway.GatewayServer") as start:
                serve(key, f"{handler}:evaluate", 8765)
                self.assertEqual(start.call_args.args[2](14), 42)

    def test_handler_import_failure_removes_its_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text("raise RuntimeError(__name__)\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as caught:
                serve(key, f"{handler}:evaluate", 8765)
            self.assertNotIn(str(caught.exception), sys.modules)

            with patch("rea_aegis.gateway.GatewayServer") as start:
                with self.assertRaises(HandlerLoadError) as diagnostic:
                    serve(key, f"{handler}:evaluate", 8765, diagnose_load_errors=True)
                start.assert_not_called()
            cause = diagnostic.exception.__cause__
            self.assertIsInstance(cause, RuntimeError)
            self.assertNotIn(str(cause), sys.modules)
            self.assertNotIn(str(cause), str(diagnostic.exception))
            self.assertEqual(
                diagnostic.exception.details,
                {"type": "RuntimeError", "file": "policy.py", "line": 1},
            )

    def test_handler_startup_diagnostics_leave_process_exit_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text("raise SystemExit(__name__)\n", encoding="utf-8")
            with patch("rea_aegis.gateway.GatewayServer") as start:
                with self.assertRaises(SystemExit) as caught:
                    serve(key, f"{handler}:evaluate", 8765, diagnose_load_errors=True)
                start.assert_not_called()
            self.assertNotIn(caught.exception.code, sys.modules)

    def test_handler_load_diagnostic_preserves_cause_and_cleans_up_before_bind(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text(
                "def __getattr__(name):\n    raise ImportError(__name__)\n",
                encoding="utf-8",
            )
            with patch("rea_aegis.gateway.GatewayServer") as start:
                with self.assertRaises(HandlerLoadError) as caught:
                    serve(key, f"{handler}:evaluate", 8765)
                start.assert_not_called()
            cause = caught.exception.__cause__
            self.assertIsInstance(cause, ImportError)
            self.assertNotIn(str(cause), sys.modules)
            self.assertNotIn(str(cause), str(caught.exception))

    def test_import_error_while_serving_is_not_a_handler_load_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, handler = root / "master.key", root / "policy.py"
            keygen(key)
            handler.write_text("def evaluate(value): return value\n", encoding="utf-8")
            with patch("rea_aegis.gateway.GatewayServer") as start:
                server = start.return_value.__enter__.return_value
                server.serve_forever.side_effect = ImportError("during service")
                with self.assertRaisesRegex(ImportError, "during service"):
                    serve(key, f"{handler}:evaluate", 8765, diagnose_load_errors=True)

    def test_maximum_unicode_subject_round_trips_with_bounded_capability(self):
        key = secrets.token_bytes(32)
        for subject in ("用户" * 64, "🤖" * 128):
            token = issue_token(key, subject, now=100)
            self.assertLessEqual(len(token), 4096)
            self.assertEqual(verify_token(key, token, now=101)["sub"], subject)
        with self.assertRaises(ArtifactError):
            issue_token(key, "🤖" * 129)
        with self.assertRaises(ArtifactError):
            verify_token(key, "x" * 4097)

    def test_short_master_key_is_rejected(self):
        with self.assertRaises(ArtifactError):
            issue_token(b"short", "user")

    def test_capabilities_are_expiring_signed_and_audience_bound(self):
        key = secrets.token_bytes(32)
        token = issue_token(key, "student", ttl=5, now=100)
        self.assertEqual(verify_token(key, token, now=104)["sub"], "student")
        for candidate, secret, now in [
            (token, key, 105),
            (token, secrets.token_bytes(32), 101),
            (token + "x", key, 101),
            (token, key, 99),
        ]:
            with self.assertRaises(ArtifactError):
                verify_token(secret, candidate, now)

    def test_live_replay_records_and_subject_windows_are_never_evicted_for_capacity(
        self,
    ):
        guard = RequestGuard(capacity=2)
        self.assertTrue(guard.claim("a", "1", 100, 1))
        self.assertTrue(guard.claim("b", "2", 100, 1))
        self.assertFalse(guard.claim("c", "3", 100, 2))
        self.assertFalse(guard.claim("a", "1", 100, 2))
        short = RequestGuard(capacity=1)
        self.assertTrue(short.claim("a", "1", 2, 1))
        self.assertFalse(short.claim("b", "2", 100, 3))
        self.assertTrue(short.claim("b", "2", 100, 62))

    def test_rate_limit_is_per_subject(self):
        guard = RequestGuard(requests_per_minute=1)
        self.assertTrue(guard.claim("a", "first", 100, 1))
        self.assertFalse(guard.claim("a", "second", 100, 2))
        self.assertTrue(guard.claim("b", "third", 100, 2))

    def test_client_export_requires_tls_for_external_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "client.mjs"
            for url in [
                "http://example.com/v1/evaluate",
                "https://user:pass@example.com/",
                "file:///private",
            ]:
                with self.assertRaises(ArtifactError):
                    export_client(url, output)
            export_client("https://api.example.com/v1/evaluate", output)
            self.assertIn("https://api.example.com/v1/evaluate", output.read_text())
            with self.assertRaises(FileExistsError):
                export_client("https://other.example.com/v1/evaluate", output)

    def test_real_http_auth_replay_and_body_limits(self):
        key = secrets.token_bytes(32)
        called = []

        def handler(value):
            called.append(value)
            return {"total": value["amount"] * 7}

        server = GatewayServer(("127.0.0.1", 0), key, handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:

            def request(headers, body):
                conn = http.client.HTTPConnection(*server.server_address, timeout=3)
                try:
                    conn.request("POST", "/v1/evaluate", body, headers)
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    conn.close()

            token = issue_token(key, "student")
            headers = {"Authorization": "Bearer " + token}
            data = json.dumps({"nonce": "a" * 32, "input": {"amount": 6}})
            self.assertEqual(request({}, data)[0], 401)
            # JSON allows trailing spaces. The exact byte limit is inclusive.
            status, result = request(headers, data.ljust(8192))
            self.assertEqual((status, result), (200, {"result": {"total": 42}}))
            self.assertEqual(request(headers, data)[0], 429)
            self.assertEqual(len(called), 1)
            self.assertEqual(request(headers, "x" * 8193)[0], 413)
            # A valid envelope isolates number parsing. Reuse its nonce to
            # confirm invalid inputs never reach the guard or the handler.
            template = (
                '{"nonce":"' + "b" * 32 + '","input":{"amount":3.5,"samples":[VALUE]}}'
            )
            for value in ("NaN", "Infinity", "-Infinity", "1e400", "-1e400"):
                with self.subTest(value=value):
                    self.assertEqual(
                        request(headers, template.replace("VALUE", value)),
                        (400, {"error": "Invalid bounded JSON request"}),
                    )
            self.assertEqual(len(called), 1)
            self.assertEqual(
                request(headers, template.replace("VALUE", "1e308")),
                (200, {"result": {"total": 24.5}}),
            )
            self.assertEqual(called[1], {"amount": 3.5, "samples": [1e308]})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.assertFalse(thread.is_alive())

    @unittest.skipUnless(shutil.which("node"), "Node client runtime required")
    def test_real_generated_client_calls_server_without_shipping_handler_or_key(self):
        key = secrets.token_bytes(32)
        private_rule = "server-only-73491"
        private_policy = {private_rule: 7}

        def evaluate(value):
            return {"result": value * private_policy[private_rule]}

        server = GatewayServer(("127.0.0.1", 0), key, evaluate)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "client.mjs"
                export_client(
                    f"http://127.0.0.1:{server.server_address[1]}/v1/evaluate", output
                )
                code = output.read_text()
                self.assertNotIn(private_rule, code)
                self.assertNotIn(key.hex(), code)
                token = issue_token(key, "test")
                program = 'import {evaluate} from "./client.mjs"; console.log(JSON.stringify(await evaluate(6)));'
                result = subprocess.run(
                    [shutil.which("node"), "--input-type=module", "-e", program],
                    cwd=directory,
                    env={**os.environ, "REA_AEGIS_TOKEN": token},
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"result": 42})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
