# Changelog

## Unreleased

- Load the current Python handler source on every gateway start, even when an edit preserves both file size and the timestamp stored in a cached `.pyc`.
- Continue auditing later ZIP entries after a member CRC or decoder failure. Report the failed read's budget reservation separately from examined bytes and retain partial coverage with exit code 2.
- Point SARIF viewers to JSON syntax errors in fully read standalone source maps. Use Unicode code point columns and keep the original parser coordinates in `properties.jsonLocation`.
- Reject gateway results that overflow to infinity during JSON decoding in newly generated Node clients. The `RangeError` preserves the successful HTTP status and omits the response contents.
- Report gateway handler initialization and lookup exceptions as JSON on stderr with exit code 2. For errors such as invalid configuration values, show the exception type and the handler file and line when available. Omit the traceback and exception message.
- Continue auditing later ZIP entries when Python cannot open a member due to an unsupported compression method or a missing codec. Report the skipped entry and compression method, check its filename and keep partial coverage with exit code 2.
- Check source map sizes before hashing input files in `harden` and its dry run. Report the number over budget, the largest candidate and up to ten paths with byte counts.
- Inspect inline Base64 source maps with omitted padding or percent-encoded ASCII whitespace. Report embedded sources at the original directive and keep malformed payloads marked as unexamined.
- Locate JSON syntax errors in fully read standalone `.map` files. Audit reports, hardening errors and dry runs give the line and character column without including source text.
- Detect files and directories that occupy the reserved `.rea-aegis.json` path under a different spelling on case-insensitive inputs. Both `harden` and `--dry-run` now report the conflict before hashing or copying files.
- Reject gateway calls locally when JSON serialization would drop the required `input` field. Regenerate the Node client to get a `TypeError` before sending the request. Explicit `null` remains valid.
- Set `--max-entries` for `harden`, its dry run and `verify`. The default stays at 10,000 files and directories. Errors report where enumeration stopped and the minimum number of entries observed, excluding the generated receipt.
- Audit Java `.war` and `.ear` deployments with the bounded ZIP reader. Report nested modules as partial coverage so a compressed web application cannot silently pass as a single scanned file.
- Show how many nonempty `sourcesContent` entries were observed per member and where the first one appears. Text, JSON and SARIF keep a single `embedded-source` finding across inline maps and indexed sections.
- Preview `harden` omissions with `--dry-run`. Review each relative path, byte count and reason before creating the copy. The preview writes no files and reports no digests.
- Stop following Windows directory junctions during release scans. `audit` reports partial coverage, and `harden` and `verify` refuse junctions in the selected tree or at its root.
- Audit files inside Windows `.msix` and `.appx` packages, including the fixed single-disk ZIP64 layout produced by MakeAppx. Inspect the outer directory of `.msixbundle` and `.appxbundle` files and report nested packages as partial coverage.
- Add `verify --summarize-mismatches` to count changed files and failures per field in one pass, with up to ten sorted examples. By default, verification still stops at the first changed file.
- Detect environment files and debug sidecars in ZIPs with Windows-style paths on every platform. Reports use forward slashes and retain each entry's ordinal.
- Diagnose coroutine, generator and async generator handlers before `gateway-serve` opens its listener. The CLI identifies the selected handler in a JSON error and exits with code 2.
- Report Python handlers that cannot accept a single positional request when `gateway-serve` starts. This catches missing arguments before the first request fails with HTTP 500.
- Report embedded sources and decoded markers in separate `.map` files saved with the HTTP `)]}'` prefix. Byte offsets still refer to the original file. Automatic removal rules are unchanged.
- Keep findings from readable members when a shorter or removed interpreter line shifts a copied Python zip application's directory earlier than recorded. Report the byte difference and retain partial coverage (exit 2).
- Inspect standalone Android `.aar` libraries with the bounded ZIP reader. Mark nested AARs and JARs as partial coverage and flag Java and Kotlin source attachments by filename.
- Reject oversized requests in newly generated gateway clients before sending them. The local `RangeError` gives the serialized UTF-8 body size and the 8,192-byte limit.
- Show where a directory or ASAR audit hit `--max-entries` and how many entries were known at that point. Text, JSON and SARIF distinguish the lower bound from the processed member count.
- Detect source map references and inspect inline maps in BOM-marked UTF-16 exports. Findings retain the directive's byte offset in the original member.
- Reject non-finite numbers in newly generated gateway clients before JSON serialization can turn them into `null`. Reject request numbers that overflow to infinity on the server before calling the handler.
- Inspect standalone NuGet `.snupkg` symbol packages with the bounded ZIP reader and mark nested copies as partial coverage. Flag `.cs`, `.fs` and `.vb` source attachments by filename, including in legacy `.symbols.nupkg` packages.
- Locate private-key markers and credential candidates inside inline source maps. Reports now identify the first matching `sourcesContent` entry and retain the byte offset of the map directive.
- Report missing and unexpected files and directories together in `verify` errors. Include exact counts and up to ten sorted relative paths per group in the JSON on stderr.
- Report gateway handler syntax and import failures as JSON on stderr with exit code 2. Include the source location or module name when available and omit the traceback and exception message.
- Identify the options, limits and values that stopped a ZIP or ASAR header check before the audit could list any members. Distinguish malformed ASAR framing from an oversized JSON header.
- Check decoded `sourcesContent` in separate source maps for private-key headers and credential candidates hidden by JSON escapes. Report the matching source's JSON Pointer when no direct byte location exists.
- Let `harden --remove-source-maps` parse larger maps with an explicit `--max-map-bytes` limit. The default remains 2 MiB per map. Errors identify the oversized file and both byte counts.
- Detect private-key headers and credential candidates in UTF-16 files with a byte order mark, including Windows PowerShell exports. Report offsets in the original bytes.
- Report missing paths and directories separately in `harden` errors when one or more `--omit` arguments fail to match input files.
- Load gateway handlers as Python modules for the server lifetime so dataclasses with postponed annotations and runtime type hints work. Missing or non-callable handler names produce a JSON error and exit code 2.
- Report partial audit coverage for Brotli (`.br`) and Zstandard (`.zst`) assets, including precompressed copies shipped alongside uncompressed files.
- Audit standalone Firefox `.xpi` extensions with the bounded ZIP reader. Nested extensions now report partial coverage.
- Keep partial audit reports and return exit code 2 when Zstandard decompression fails on Python 3.14. ZIP read errors identify the member by ordinal and name.
- Preserve HTTP status in generated gateway client errors, including empty 503 responses and HTML proxy errors. Reject successful responses that lack a JSON `result` field.
- Show which content limits stopped each partial read, including per-member byte counts in JSON and SARIF and the corresponding CLI options in text.
- Detect private-key markers and credential candidates in source text carried by inline source maps, even when minification removes them from the bundle's executable code.
- Report filename findings for unpacked ASAR files and encrypted ZIP members while keeping their contents explicitly unexamined.
- Recognize inline source maps in webpack eval bundles so reports distinguish embedded source text from maps built without sources.
- Audit copied Python zip applications when an added or longer interpreter line shifts the ZIP directory past its recorded offset.
- Report the relative path and mismatched receipt fields on `verify` failures so CI can distinguish changed content, byte count and POSIX executable state.
- Count the declared size of unpacked ASAR files in text, JSON and SARIF reports without reading external files or consuming the content budget.
- Audit Python `.pyz` and `.pyzw` applications with the bounded ZIP reader and report partial coverage when they appear inside another artifact.
- Preserve the original severity of each SARIF result and show which findings meet the CLI threshold, even on partial scans.
- Report partial coverage for npm `.tgz` packages and common compressed tar filenames, both standalone and inside other artifacts.
- Record the effective `--fail-on` threshold and audit exit code in CLI text, JSON and SARIF reports.
- Fix a crash when redirecting `rea-aegis --help` to a pipe or file using Windows CP1252 or ASCII.
- Accept Windows path separators in `harden --omit` on Windows and keep forward slashes in receipts.
- Test receipt errors on Windows with Python 3.14 in CI, including deeply nested arrays that reach schema validation on some interpreters.
- Detect embedded sources in inline JavaScript and CSS source maps whose data URLs contain literal asterisks.
- Show zero-based byte offsets in text findings without printing matched values.
- Reject reserved receipt paths and oversized receipts before copying. Account for the generated receipt in the output entry budget and verify the digest returned by hardening.
- Validate digest syntax, accept uppercase hexadecimal pins, and report excessive receipt nesting as a verification error.
- Identify missing or unexpected output paths during verification and preserve the original hardening error when cleanup encounters a filesystem error.

- Expose entry, member, total, ZIP carrier, and archive header budgets in the audit CLI. A zero content budget still inventories entries and reports partial coverage for unread content.
- Apply entry limits to standalone files as well as directory and archive inputs.
- Include member-relative byte offsets in SARIF for byte-pattern findings and examined/declared byte totals in text reports.
- Verify wheels built from the source distribution in CI and retain both tested distribution files as run artifacts.

- Enforce the shared directory entry budget during enumeration, before sorting or allocating an unbounded directory listing. Oversized directories fail closed with partial audit coverage.
- Reject negative, boolean and non-integer scan limits; retain zero-byte budgets for inventory-only traversal.
- Add regression coverage for bounded enumeration, resource cleanup and directory budget boundaries.

## 0.1.1 — 2026-11-14

- Apply idle connection timeouts before request-line/header parsing, releasing gateway worker slots for incomplete requests.
- Index nonce and rate-window expiry with bounded heaps instead of scanning live records on every request.
- Accept the full supported 128-character Unicode subject range in issued capabilities, retaining a 4 KiB encoded-token bound.
- Add real-socket timeout/recovery, concurrent replay, expiry-boundary and Unicode regressions, plus a reproducible ledger benchmark.

## 0.1.0 — 2026-11-14

- Key-separated AES-256-GCM/HKDF protection for CommonJS and Linux ELF.
- Authenticated CommonJS module loading and anonymous-memory ELF execution.
- Server-held logic gateway with short-lived capabilities, bounded replay/rate state and a generated ESM client.

- Read-only release exposure audit for directories, files, classic ZIP and Electron ASAR.
- Bounded content scanning with explicit partial coverage, duplicate member identities,
  and sensitive-match reports without matched values.
- Opt-in directory-copy hardening for source maps and exact file omissions.
- Deterministic SHA-256 receipts with optional external hash pins, file/directory
  inventory verification and POSIX executable-state checks.
- JSON, SARIF 2.1.0, CI exit codes, a self-owned demo, and a cross-platform test matrix.
