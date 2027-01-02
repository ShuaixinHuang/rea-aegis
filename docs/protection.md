# Protection deployment

## Key lifecycle

`keygen` creates 32 random bytes with exclusive creation and owner-only POSIX
permissions. Store keys outside release output. Code protection derives a distinct
AES key for CommonJS and Linux ELF using HKDF-SHA256. Every payload receives a fresh
96-bit nonce and a 128-bit GCM authentication tag. Format, purpose and source label
are authenticated as additional data. Gateway capability signing has a separate
HMAC-SHA256 derivation domain.

Deliver runtime keys through your licensing or operating-system secret-management
workflow. `REA_AEGIS_KEY_FILE` points to that external key file. Generated CommonJS
loaders contain the authenticated envelope and loader logic, not the master key.
Key material travels to the Node crypto helper over stdin rather than command-line
arguments. Private key values are never included in reports.

Encryption protects distributed code when the adversary lacks the external key.
An authorized host receives plaintext for execution: its debugger or administrator
can inspect that runtime. Choose key delivery and customer access policies around
this trust boundary. Rotate keys and redistribute protected payloads when needed.

## CommonJS and Electron

Use your existing JS/TS compiler or bundler to produce `.cjs`/CommonJS `.js`. The
protector parses CommonJS syntax without executing it, then emits a new `.cjs`
loader. Decryption authenticates the complete payload before `_compile` runs.
Exports, `require`, `__filename` and `__dirname` have normal CommonJS module semantics
at the output location. Ship required dependencies alongside the protected loader.

For Electron, point the package's `main` at the generated `.cjs` and arrange key
delivery before its startup. The integration target is the main process's Node
environment. Browser-only renderers, raw TypeScript and ESM entrypoints should go
through the appropriate build stage. Run your application and installer checks
after changing entrypoints or moving modules.

## Linux ELF

`protect-native` encrypts a selected ELF. `run-native` authenticates and decrypts
it, writes an anonymous Linux memory file, and replaces the launcher process with
the program via `execve`. The plaintext program is not written as a named disk file.
Arguments and the caller's environment are forwarded.

The executable identity is a memory file. Programs depending on their original
`/proc/self/exe`, `$ORIGIN`, executable-relative resources or custom loader layouts
need an integration check and explicit resource configuration. Protection currently
accepts payloads up to 16 MiB; launch requires Linux `memfd` and `/proc/self/fd`.
Ordinary Linux loader permissions and execution policy still apply.

## Logic gateway

Keep the handler file and master key in a server-only directory:

```python
# /srv/private/policy.py — deployed on the server
def evaluate(request):
    return {"total": request["quantity"] * 29}
```

Start `gateway-serve` with `/srv/private/policy.py:evaluate`. This explicitly loads
operator-owned Python code. Validate business inputs inside that handler. The
service binds IPv4 loopback; terminate HTTPS and apply public connection controls
in your reverse proxy. The generated Node ESM client requires HTTPS for external
hosts, with HTTP permitted only for loopback development.

On the development branch, `gateway-serve` registers the handler module before
running its top-level code and keeps it registered while serving requests. This
lets a handler use `@dataclass` with `from __future__ import annotations` and
resolve its module's types with `typing.get_type_hints()`. The module name is
private and changes between loads. If the selected function is missing or
non-callable, the CLI names it in a JSON error on stderr and exits with code 2.

Restart the gateway after editing the handler. On the development branch,
each start compiles the selected `.py` file directly. For example, changing
`qty * 10` to `qty * 12` can leave both the file size and the
[cached timestamp](https://docs.python.org/3/library/py_compile.html#py_compile.PycInvalidationMode.TIMESTAMP)
unchanged. The gateway neither reads nor writes that file's bytecode cache.
Modules imported by the handler still use Python's normal import rules.

The gateway calls `evaluate(request)` synchronously and serializes the return
value as JSON. An `async def` or a function containing `yield` returns a
coroutine or generator object, so requests can fail with HTTP 500. On the
development branch, `gateway-serve` detects these Python functions before
listening, names the handler and its kind in the JSON error, and exits with
code 2. Use a synchronous adapter that returns the finished result.

This check looks at the selected function's [code flags](https://docs.python.org/3/library/inspect.html#code-objects-bit-flags)
when available. It also handles bound methods, ordinary `functools.partial`
objects and Python implementations of `__call__`. Startup never calls the
handler to sample its output. A synchronous function that returns a coroutine
or another value that cannot be serialized will still fail at request time.

The gateway passes the entire JSON input as **one positional argument**. For
example, wrap `price(quantity, unit_price)` in `evaluate(order)` and call
`price(order["quantity"], order["unit_price"])` inside the wrapper. On the
development branch, `gateway-serve` also exits with code 2 before listening
if a Python function, bound method or ordinary Python `__call__` cannot accept
that call. Optional parameters and `*args` are supported. The argument check
skips `functools.partial` and callables without an inspectable Python function.

If executing the `.py` module or looking up the function raises an ordinary
Python exception, the command exits with code 2 before opening the listener.
Check `handler_error.type` in the stderr JSON.
For syntax errors, `file` (basename), `line` and `column` locate the problem
when Python supplies them. For import errors, `module` identifies the import
when Python reports a valid dotted name. An existing module can also fail to
export a requested name.

For other initialization errors, look for the handler's basename in `file`
and the innermost line in that file in `line`, when available. For example,
if `rate = int(os.environ["RATE"])` fails at startup, a `KeyError` points to
a missing setting and a `ValueError` can indicate an invalid integer. The CLI
omits the traceback, source line and exception message, so the invalid value
stays out of this diagnostic. Code in the handler and its dependencies can
still print directly to the console. Explicit exits and keyboard interrupts
retain their usual behavior.

Issue a capability with `gateway-token`. Its audience, subject, issue time and expiry
are authenticated; TTL is 1–3600 seconds. Pass it to the generated client:

```javascript
import { evaluate } from './client.mjs';
// Set REA_AEGIS_TOKEN through the calling application's credential mechanism.
const result = await evaluate({ quantity: 3 });
```

### Supplying a JSON input

The gateway requires an `input` field. With a valid token, calling
`await evaluate(undefined)` used to send only the nonce and receive HTTP 400.
New clients generated on the development branch throw a local `TypeError` if
[`JSON.stringify`](https://tc39.es/ecma262/multipage/structured-data.html#sec-serializejsonproperty)
would omit the field. This includes functions and symbols, and applies after
`toJSON()` runs. Pass `null` explicitly if the handler expects a null value.

Regenerate existing clients with `gateway-client` to get this check. Nested
values keep their usual omission rules. For example, passing
`{input: undefined, items: [undefined]}` sends `{"items":[null]}` as the input.

### Checking numeric inputs

On the development branch, newly generated clients reject `NaN`, `Infinity`
and `-Infinity` with a `TypeError` before sending the request. For example,
`await evaluate({readings: [1, 0 / 0]})` would otherwise send `[1, null]`
under the usual [JSON.stringify rules](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify).
An explicit `null` remains valid. Regenerate existing clients to pick up the
check. Once a client has sent `null`, the server cannot infer its origin.

The server returns HTTP 400 if a JSON number such as `1e400` overflows to
infinity during request decoding. The handler is never called in this case.
Check application-specific ranges and precision requirements in the handler.

### Checking request size

On the development branch, a newly generated client serializes the request once
and measures its [UTF-8 byte length](https://nodejs.org/api/buffer.html#static-method-bufferbytelengthstring-encoding)
before calling `fetch`. The 8,192-byte limit includes the nonce, JSON syntax
and any escapes. A body of exactly 8,192 bytes is allowed.

For example, `await evaluate("界".repeat(3000))` with a valid token produces
a 9,055-byte body. The client rejects the call locally with a `RangeError`.
Check `error.requestBytes` and `error.maxRequestBytes` to see both sizes.
The error has no HTTP status because the request never went out. A proxy
with a smaller limit can still return HTTP 413 for a request the client sends.

Regenerate existing clients to get the check. Serialization still allocates
the full JSON string. The server continues to enforce its own limit.

### Handling client responses

Clients generated on the development branch expect a successful HTTP response
with a JSON `result` field. Values such as `null`, `false` and `0` are valid.
A missing field or invalid JSON on a successful response rejects the call with
an error like `Invalid gateway response (HTTP 200)`.

A Python handler can return an integer such as `10**400` that exceeds the
[numeric range](https://www.rfc-editor.org/rfc/rfc8259#section-6) of JavaScript
numbers. Node decodes it as `Infinity`, which becomes `null` when serialized
again. Newly generated clients reject a non-finite number anywhere in a
successful `result` with a `RangeError`. The error carries the HTTP status,
which can be 200. Finite numbers can still lose precision. Return a decimal
string for a large identifier that must round-trip exactly.

For an HTTP error, read `error.status` to distinguish a busy gateway (503)
from a proxy failure such as 502. The client keeps the gateway's nonempty
JSON `error` message. For an empty response or an HTML error page it uses a
message like `Gateway request failed (HTTP 503)` without copying the page.
Network, timeout and stream errors propagate separately and may lack a status.
The client makes no automatic retries.

Generate a new client file to pick up this behavior. Existing exports are unchanged.

### Request and service limits

`POST /v1/evaluate` takes `Authorization: Bearer <capability>` and JSON with
`nonce` (32 lowercase hex characters) and `input`. The generated client creates a
fresh cryptographic nonce. Subjects support up to 128 Unicode characters; encoded
capabilities are bounded to 4 KiB. The service permits 60 accepted requests per subject
per fixed 60-second window, rejects replay, and never evicts a live replay record to admit
more traffic. Nonce and subject-window capacity is 10,000; overflow fails closed.

The wire boundary admits 8 KiB requests, 64 KiB successful responses and 16 active
connections. The five-second idle read timeout starts before the request line and headers,
as well as covering request bodies. Expiry heaps retire only expired ledger
records, avoiding a full live-ledger scan on each request. Handler exceptions return
a fixed error rather than private code details. Operator-owned handler computation
and allocations need application-level controls. The in-memory ledger resets when
the service restarts; use a shared durable ledger for multi-instance/restart-stable
replay enforcement. Short-lived capabilities are bearer credentials: protect them
with TLS, minimize their lifetime and keep issuance on the server.

## Verification

Run the public CLI tests for all three paths:

```bash
python -m unittest discover -s tests -v
```

`test_protect.py` executes actual encrypted CommonJS and C-produced ELF programs.
`test_gateway.py` runs a live HTTP gateway and its generated Node client. Missing or
wrong keys, modified ciphertext, cross-purpose payloads, replay, expiry and body
limits have negative controls. The release audit/receipt workflow remains available
for the final distribution directory.
