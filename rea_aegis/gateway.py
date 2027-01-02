"""Authenticated, replay-bounded gateway for operator-owned server logic."""

from __future__ import annotations

import base64
import hmac
import heapq
import importlib.machinery
import importlib.util
import inspect
import json
import math
import re
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from traceback import walk_tb
from types import FunctionType, MethodType
from urllib.parse import urlsplit

from .artifacts import ArtifactError, parse_json
from .harden import canonical
from .protect import read_key

MAX_REQUEST_BYTES = 8192


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ArtifactError("Invalid capability encoding")
    decoded = base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )
    if _b64(decoded) != value:
        raise ArtifactError("Noncanonical capability encoding")
    return decoded


def _token_key(master: bytes) -> bytes:
    if not isinstance(master, bytes) or len(master) != 32:
        raise ArtifactError("Gateway master key must contain 32 bytes")
    return hmac.digest(master, b"rea-aegis/gateway/v1", "sha256")


def issue_token(
    master: bytes, subject: str, ttl: int = 300, now: int | None = None
) -> str:
    if (
        not subject
        or len(subject) > 128
        or type(ttl) is not int
        or not 1 <= ttl <= 3600
    ):
        raise ArtifactError(
            "Use a nonempty subject (up to 128 characters) and TTL 1..3600"
        )
    now = int(time.time()) if now is None else now
    payload = _b64(
        canonical(
            {
                "aud": "rea-aegis/gateway/v1",
                "sub": subject,
                "iat": now,
                "exp": now + ttl,
            }
        )
    )
    return (
        payload
        + "."
        + _b64(hmac.digest(_token_key(master), payload.encode(), "sha256"))
    )


def verify_token(master: bytes, token: str, now: int | None = None) -> dict:
    if len(token) > 4096 or token.count(".") != 1:
        raise ArtifactError("Invalid capability")
    payload, signature = token.split(".")
    expected = hmac.digest(_token_key(master), payload.encode(), "sha256")
    if not hmac.compare_digest(_unb64(signature), expected):
        raise ArtifactError("Invalid capability")
    claims = parse_json(_unb64(payload))
    now = int(time.time()) if now is None else now
    if (
        not isinstance(claims, dict)
        or claims.get("aud") != "rea-aegis/gateway/v1"
        or not isinstance(claims.get("sub"), str)
        or not 1 <= len(claims["sub"]) <= 128
        or type(claims.get("iat")) is not int
        or type(claims.get("exp")) is not int
        or not 1 <= claims["exp"] - claims["iat"] <= 3600
        or claims["iat"] > now
        or claims["exp"] <= now
    ):
        raise ArtifactError("Expired or invalid capability")
    return claims


class RequestGuard:
    def __init__(self, capacity: int = 10_000, requests_per_minute: int = 60):
        self.capacity = capacity
        self.requests_per_minute = requests_per_minute
        self.nonces: dict[tuple[str, str], int] = {}
        self.windows: dict[str, tuple[int, int]] = {}
        self._nonce_expiry: list[tuple[int, str, str]] = []
        self._window_expiry: list[tuple[int, str]] = []
        self.lock = threading.Lock()

    def claim(self, subject: str, nonce: str, expiry: int, now: int) -> bool:
        with self.lock:
            # Never evict a live replay record to admit another request.
            # One heap entry per live record; only visit records that expired.
            while self._nonce_expiry and self._nonce_expiry[0][0] <= now:
                _, expired_subject, expired_nonce = heapq.heappop(self._nonce_expiry)
                del self.nonces[(expired_subject, expired_nonce)]
            while self._window_expiry and self._window_expiry[0][0] <= now:
                _, expired_subject = heapq.heappop(self._window_expiry)
                del self.windows[expired_subject]
            key = (subject, nonce)
            if (
                expiry <= now
                or key in self.nonces
                or len(self.nonces) >= self.capacity
                or (subject not in self.windows and len(self.windows) >= self.capacity)
            ):
                return False
            start, count = self.windows.get(subject, (now, 0))
            if count >= self.requests_per_minute:
                return False
            self.nonces[key] = expiry
            heapq.heappush(self._nonce_expiry, (expiry, subject, nonce))
            if subject not in self.windows:
                heapq.heappush(self._window_expiry, (start + 60, subject))
            self.windows[subject] = (start, count + 1)
            return True


class GatewayServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self, address, master: bytes, evaluate, *, guard: RequestGuard | None = None
    ):
        _token_key(master)
        self.master = master
        self.evaluate = evaluate
        self.guard = guard or RequestGuard()
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, GatewayHandler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Busy\r\nContent-Length: 0\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def _request_float(text: str) -> float:
    # Valid JSON exponents can overflow float() without calling parse_constant.
    value = float(text)
    if not math.isfinite(value):
        raise ArtifactError("Gateway input contains a non-finite number")
    return value


class GatewayHandler(BaseHTTPRequestHandler):
    # StreamRequestHandler.setup applies this before request lines or headers.
    timeout = 5
    server_version = "REAegis"
    sys_version = ""

    def log_message(self, _format, *args):
        pass

    def _reply(self, code: int, value: dict):
        self._write(code, canonical(value))

    def _write(self, code: int, data: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/v1/evaluate":
            self._reply(404, {"error": "Unknown operation"})
            return
        auth = self.headers.get_all("Authorization", [])
        try:
            if len(auth) != 1 or not auth[0].startswith("Bearer "):
                raise ArtifactError("Missing capability")
            claims = verify_token(self.server.master, auth[0][7:])
        except (ValueError, UnicodeError):
            self._reply(401, {"error": "Valid capability required"})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
            or not 1 <= int(lengths[0]) <= MAX_REQUEST_BYTES
        ):
            self._reply(
                413, {"error": f"Use one Content-Length in 1..{MAX_REQUEST_BYTES}"}
            )
            return
        try:
            data = self.rfile.read(int(lengths[0]))
            if len(data) != int(lengths[0]):
                raise ArtifactError("Truncated request")
            request = parse_json(data, parse_float=_request_float)
            if (
                not isinstance(request, dict)
                or set(request) != {"nonce", "input"}
                or not isinstance(request["nonce"], str)
                or not re.fullmatch(r"[0-9a-f]{32}", request["nonce"])
            ):
                raise ArtifactError("Invalid request")
        except (OSError, ValueError, RecursionError):
            self._reply(400, {"error": "Invalid bounded JSON request"})
            return
        if not self.server.guard.claim(
            claims["sub"], request["nonce"], claims["exp"], int(time.time())
        ):
            self._reply(429, {"error": "Replay, rate, or capacity limit"})
            return
        try:
            result = self.server.evaluate(request["input"])
            # Bound and validate the result before writing any successful response.
            encoded = canonical({"result": result})
            if len(encoded) > 65536:
                raise ArtifactError("Response limit")
        except Exception:
            self._reply(500, {"error": "Server operation failed"})
            return
        self._write(200, encoded)


def export_client(endpoint: str, output: Path) -> dict:
    url = urlsplit(endpoint)
    if (
        url.scheme not in ("https", "http")
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or (
            url.scheme == "http"
            and url.hostname not in ("127.0.0.1", "localhost", "::1")
        )
    ):
        raise ArtifactError("Use HTTPS, or HTTP on a loopback host for local testing")
    code = """import {Buffer} from "node:buffer";
import {randomBytes} from "node:crypto";
import {isNumberObject} from "node:util/types";

const maxRequestBytes = REQUEST_LIMIT;

function checkNumber(value) {
  // JSON.stringify otherwise writes NaN and infinities as null.
  const item = isNumberObject(value) ? +value : value;
  if (typeof item === "number" && !Number.isFinite(item)) {
    throw new TypeError("Gateway input contains a non-finite number");
  }
  return item;
}

function checkedResult(result, status) {
  // Valid JSON numbers can overflow when decoded as JavaScript numbers.
  // Walk only the result, without recursion or another serialization.
  const pending = [result];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === "number" && !Number.isFinite(value)) {
      const message = `Gateway result contains a non-finite number (HTTP ${status})`;
      throw Object.assign(new RangeError(message), {status});
    }
    if (value !== null && typeof value === "object") {
      for (const child of Object.values(value)) pending.push(child);
    }
  }
  return result;
}

export async function evaluate(input, token = process.env.REA_AEGIS_TOKEN) {
  if (!token) throw new Error("A short-lived capability token is required");
  const request = {nonce: randomBytes(16).toString("hex"), input};
  const bodyText = JSON.stringify(request, function (key, value) {
    // The replacer sees the value after toJSON. Only the envelope requires input.
    if (this === request && key === "input" &&
        ["undefined", "function", "symbol"].includes(typeof value)) {
      throw new TypeError("Gateway input must serialize to a JSON value");
    }
    return checkNumber(value);
  });
  const requestBytes = Buffer.byteLength(bodyText, "utf8");
  if (requestBytes > maxRequestBytes) {
    const message = `Gateway request is ${requestBytes} bytes (maximum ${maxRequestBytes})`;
    throw Object.assign(new RangeError(message), {requestBytes, maxRequestBytes});
  }
  const response = await fetch(ENDPOINT, {
    method: "POST", signal: AbortSignal.timeout(10000),
    headers: {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    body: bodyText
  });
  let body;
  try {
    body = await response.json();
  } catch (error) {
    // An empty 503 or a proxy error page has no JSON message. Keep stream errors intact.
    if (!(error instanceof SyntaxError)) throw error;
  }
  const {ok, status} = response;
  if (ok && body && Object.hasOwn(body, "result")) return checkedResult(body.result, status);

  const summary = ok ? "Invalid gateway response" : "Gateway request failed";
  const message = !ok && typeof body?.error === "string" && body.error.trim()
    ? body.error
    : `${summary} (HTTP ${status})`;
  throw Object.assign(new Error(message), {status});
}
""".replace("REQUEST_LIMIT", str(MAX_REQUEST_BYTES)).replace(
        "ENDPOINT", json.dumps(endpoint)
    )
    with output.open("x", encoding="utf-8") as stream:
        stream.write(code)
    return {"output": str(output), "endpoint": endpoint, "server_logic_shipped": False}


class HandlerLoadError(ArtifactError):
    """Keep private source lines and exception messages out of CLI diagnostics."""

    def __init__(
        self, function_name: str, error: Exception, *, origin: str | None = None
    ):
        kind = type(error).__name__
        super().__init__(f"Cannot load handler {function_name!r} ({kind})")
        self.details: dict[str, str | int] = {"type": kind}
        if isinstance(error, SyntaxError):
            if isinstance(error.filename, str) and error.filename:
                self.details["file"] = Path(error.filename).name
            if type(error.lineno) is int and error.lineno > 0:
                self.details["line"] = error.lineno
            if type(error.offset) is int and error.offset > 0:
                self.details["column"] = error.offset
        elif isinstance(error, ImportError):
            if isinstance(error.name, str) and all(
                part.isidentifier() for part in error.name.split(".")
            ):
                # Dynamic imports may put a path or other arbitrary text in name.
                self.details["module"] = error.name
        elif origin:
            self.details["file"] = Path(origin).name
            # Keep the innermost line in the selected file, even when a
            # dependency raised the exception. Never format frames or locals.
            for frame, line in walk_tb(error.__traceback__):
                if frame.f_code.co_filename == origin and line is not None and line > 0:
                    self.details["line"] = line


def _check_handler(target, function_name: str) -> None:
    # Inspect the code that will actually run. A synchronous adapter can
    # inherit __wrapped__ and coroutine markers from an async function.
    configured = type(target) is partial
    while type(target) is partial:
        target = target.func
    bound = type(target) is MethodType
    if type(target) not in (FunctionType, MethodType):
        target = inspect.getattr_static(type(target), "__call__", None)
        bound = type(target) is not staticmethod
    if type(target) in (MethodType, staticmethod, classmethod):
        target = target.__func__
    if type(target) is not FunctionType:
        return

    # Skip unsupported flags on other Python implementations. Never call
    # the handler with sample input or try to consume its result at startup.
    code = target.__code__
    flags = getattr(code, "co_flags", 0)
    for flag, kind in (
        ("CO_COROUTINE", "a coroutine function"),
        ("CO_ASYNC_GENERATOR", "an asynchronous generator function"),
        ("CO_GENERATOR", "a generator function"),
    ):
        if flags & getattr(inspect, flag, 0):
            raise ArtifactError(
                f"Selected handler {function_name!r} is {kind}. "
                "Use a synchronous handler that returns a JSON value."
            )

    # A partial may already supply some arguments or leave placeholders.
    if configured or not hasattr(inspect, "CO_VARARGS"):
        return

    # Count the actual argument slots without following __wrapped__ or
    # evaluating deferred annotations. Bound calls also pass self or cls.
    supplied = 2 if bound else 1
    positional = code.co_argcount
    keyword_only = code.co_varnames[positional : positional + code.co_kwonlyargcount]
    kw_defaults = target.__kwdefaults__ or {}
    if supplied < positional - len(target.__defaults__ or ()):
        reason = "requires more positional arguments"
    elif supplied > positional and not flags & inspect.CO_VARARGS:
        reason = "does not accept a positional request"
    elif any(name not in kw_defaults for name in keyword_only):
        reason = "requires keyword-only arguments"
    else:
        return
    raise ArtifactError(
        f"Selected handler {function_name!r} {reason}. "
        "The gateway passes one positional argument."
    )


class _HandlerSourceLoader(importlib.machinery.SourceFileLoader):
    """Compile the selected file on each start without reading or writing a .pyc."""

    def get_code(self, fullname: str):
        # Same-size edits can retain the timestamp stored in cached bytecode.
        path = self.get_filename(fullname)
        return self.source_to_code(self.get_data(path), path)


@contextmanager
def _loaded_handler(
    path: str, function_name: str, *, diagnose_load_errors: bool = False
):
    # Dataclasses and runtime type hints look up the defining module by name.
    # Give each server its own entry, including when their lifetimes overlap.
    name = f"rea_aegis_private_handler_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ArtifactError("Cannot load the selected handler")
    origin = spec.origin
    if isinstance(spec.loader, importlib.machinery.SourceFileLoader):
        spec.loader = _HandlerSourceLoader(name, origin)
    module = importlib.util.module_from_spec(spec)
    try:
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
            evaluate = getattr(module, function_name, None)
        except Exception as error:
            # Keep other initialization exceptions intact for Python callers
            # unless they opt into the CLI's diagnostics.
            if not diagnose_load_errors and not isinstance(
                error, (SyntaxError, ImportError)
            ):
                raise
            raise HandlerLoadError(function_name, error, origin=origin) from error
        if not callable(evaluate):
            raise ArtifactError(
                f"Selected handler {function_name!r} is missing or not callable"
            )
        _check_handler(evaluate, function_name)
        yield evaluate
    finally:
        if sys.modules.get(name) is module:
            del sys.modules[name]


def serve(
    key_file: Path, handler: str, port: int, *, diagnose_load_errors: bool = False
):
    path, separator, function_name = handler.rpartition(":")
    if not separator or not path or not function_name.isidentifier():
        raise ArtifactError(
            "Select an operator-owned handler as /path/file.py:function"
        )
    if type(port) is not int or not 1 <= port <= 65535:
        raise ArtifactError("Port must be in 1..65535")
    master = read_key(key_file)
    with (
        _loaded_handler(
            path, function_name, diagnose_load_errors=diagnose_load_errors
        ) as evaluate,
        GatewayServer(("127.0.0.1", port), master, evaluate) as server,
    ):
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
