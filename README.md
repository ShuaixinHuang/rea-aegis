<div align="center">

# REAegis

**Find accidental source and secret exposure before you ship.**

[![CI](https://github.com/ShuaixinHuang/rea-aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/ShuaixinHuang/rea-aegis/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

REAegis is a Python CLI for auditing release directories, ZIP archives and Electron ASAR packages. It flags embedded source maps, private-key markers and credential candidates, and can verify the integrity of a separate release copy. It also supports authenticated code protection and server-held logic.

[中文说明](docs/README.zh-CN.md) · [Try the demo](#reproduce-the-demo) · [Threat model](SECURITY.md)

</div>

## Why

A bundled source map can carry your original TypeScript even when the application ships minified JavaScript. A release directory can also accidentally include environment files, private-key material, or debug sidecars.

REAegis makes those observations explicit and provides a small, reviewable hardening workflow:

```text
audit release → choose removals → create a separate copy → pin receipt → verify
```

Protection mechanisms, supported formats and reproducible verification are documented below. See the [security model](SECURITY.md) for deployment boundaries and the [verification record](docs/verification.md) for test conditions. REAegis is independently maintained.

## Install

Python 3.11+ with **no third-party Python runtime dependencies**. Authenticated code protection uses Node.js 20+ and its built-in cryptography. Version 0.1.1 is distributed on GitHub.

```bash
python -m pip install "git+https://github.com/ShuaixinHuang/rea-aegis.git@v0.1.1"
rea-aegis --version
```

Source archives and release notes are available on [Releases](https://github.com/ShuaixinHuang/rea-aegis/releases).

## Reproduce the demo

Install v0.1.1 using the command above. Choose a fresh destination if `../demo-protected` already exists. The last two commands use Node.js to compare the sample's runtime output.

```bash
git clone --depth 1 --branch v0.1.1 https://github.com/ShuaixinHuang/rea-aegis.git
cd rea-aegis
rea-aegis audit examples/demo --format json   # exit 1: embedded source
rea-aegis harden examples/demo ../demo-protected --remove-source-maps
# Copy receipt_sha256 from the harden output and pass it here.
rea-aegis verify ../demo-protected --receipt-sha256 YOUR_RECORDED_SHA256
rea-aegis audit ../demo-protected --format json # exit 0 at high threshold
node examples/demo/main.js
node ../demo-protected/main.js
```

Both Node commands print `{"total":13.5}`. The source map disappears; `main.js` remains byte-identical. Its mapping reference remains and is still reported at medium severity. This demonstrates source exposure reduction with byte-preserved runtime code and matching application output. See the verification record for the complete test conditions.

## Maintenance and feedback

Check [GitHub Releases](https://github.com/ShuaixinHuang/rea-aegis/releases) for published versions, the [changelog](CHANGELOG.md) for pending fixes, and [CI runs](https://github.com/ShuaixinHuang/rea-aegis/actions/workflows/ci.yml?query=branch%3Amain) for test results on Linux, macOS and Windows. The [verification record](docs/verification.md) describes the fixtures and what the checks establish.

If a public or synthetic release artifact gives an unexpected result, [report an audit issue](https://github.com/ShuaixinHuang/rea-aegis/issues/new?template=audit-report.yml). Follow the [security policy](SECURITY.md) for vulnerabilities or sensitive details.

## Three protection layers

| Layer | Mechanism | Deployment |
| --- | --- | --- |
| JavaScript / TypeScript / Electron main | AES-256-GCM encrypted CommonJS, purpose-separated HKDF keys, authentication before module compilation | Compile/bundle to CommonJS; supply a key from outside the release |
| Linux native executables | Whole-ELF authenticated encryption and memory-file execution | External key; Linux `memfd` launcher; original arguments forwarded |
| Server-held logic | Server-only Python handler, signed short-lived capabilities, replay ledger and per-subject rate limits | Loopback gateway behind your HTTPS reverse proxy; generated ESM client |

Keys are never embedded by the protection commands. The gateway exports the endpoint contract while retaining its master key and business handler on the server. The release verification layer records the resulting file inventory and hashes.

```bash
# Keep this directory outside anything you distribute.
rea-aegis keygen ../operator/master.key
mkdir protected

# JS/TS: use the CommonJS output of your existing build. Electron main can point to this .cjs.
rea-aegis protect-js ./dist/core.cjs ./protected/core.cjs --key-file ../operator/master.key
REA_AEGIS_KEY_FILE=../operator/master.key node ./protected/core.cjs

# Native: protect an owned Linux executable, then authenticate and execute from memory.
rea-aegis protect-native ./dist/app ./protected/app.aegis --key-file ../operator/master.key
rea-aegis run-native ./protected/app.aegis --key-file ../operator/master.key -- argument

# Server: the handler and master key stay on the server.
rea-aegis gateway-serve --handler /srv/private/policy.py:evaluate --key-file /srv/private/master.key
rea-aegis gateway-token --subject customer-1 --ttl 300 --key-file /srv/private/master.key
rea-aegis gateway-client https://api.example.com/v1/evaluate ./protected/client.mjs
```

See the [deployment guide](docs/protection.md) for key delivery, CommonJS/Electron integration, native runtime context and the gateway contract. The protection tests actually execute encrypted CommonJS and a self-owned C-produced ELF, exercise a generated client against a live local gateway, and reject missing keys, tampering, expired capabilities and replay.

## Use

```bash
# Read-only audit. Point this at your release output, not your source checkout.
rea-aegis audit ./dist
rea-aegis audit ./app.zip --format json
rea-aegis audit ./app.asar --format sarif > report.sarif

# Explicit opt-in: remove interpretable v3 .map files and one exact file.
# The destination must not exist and must be disjoint from the input.
rea-aegis harden ./dist ./protected --remove-source-maps --omit .env

# Save the printed receipt_sha256 in trusted CI/release metadata, then:
rea-aegis verify ./protected --receipt-sha256 YOUR_RECORDED_SHA256
rea-aegis audit ./protected
```

`--omit` accepts exact, existing file paths relative to the input. It does not expand globs. On Windows, `--omit config\local.txt` and `--omit config/local.txt` select the same file. Receipts always use `/`.

On the development branch, suppose `dist` contains `.env` and `config/local.json`. Running `rea-aegis harden dist protected --omit .env --omit config --omit debug.pdb` exits with code 2 before creating the copy. The JSON error on stderr lists `["config"]` under `invalid_omissions.directories` and `["debug.pdb"]` under `invalid_omissions.missing`. Each list is sorted and contains each path once. To omit the two existing files, use `--omit .env --omit config/local.json`.

Automatic removal requires a recognizable v3 source map. A malformed or oversized map stops the operation before the copy is created. An application may load a `.map` or configuration file at runtime. Always run your application's tests before shipping.

On the development branch, if a separate `.map` file contains a JSON syntax error, look for a message such as `Invalid JSON at line 4, column 8.` The [JSON decoder](https://docs.python.org/3/library/json.html#json.JSONDecodeError) counts lines and character columns from 1. The diagnostic omits the source text.

`audit` records the position on the `unexamined` finding in `json_location` (SARIF `properties.jsonLocation`). A partial read can end mid-value, so only fully read files get a position. For `harden --remove-source-maps`, including `--dry-run`, check `path`, `json_location.line` and `json_location.column` in the JSON on stderr. A well-formed JSON file with an unsupported map structure has no syntax position.

SARIF viewers can use `physicalLocation.region` to jump to the error. Columns count Unicode code points. If the parser reaches EOF immediately after a newline, `json_location` points to column 1 of the next line. The audit JSON also gives `json_eof_position` for the equivalent SARIF position just past the line terminator on the last physical line.

The input is unchanged. Kept files retain their exact bytes, empty directories are preserved, and POSIX executable bits are checked. `audit` and `harden` operate on file bytes. `run-native` explicitly executes an authenticated ELF payload; `gateway-serve` runs your selected server-side handler. Symlinks and special files are refused during hardening and verification.

### Previewing a hardened copy

On the development branch, run `rea-aegis harden dist protected --remove-source-maps --omit .env --dry-run` to see what would be left out. The JSON report sets `dry_run` to `true` and gives `kept_files`, `removed_files` and `removed_bytes`. The `removed` list shows each relative `path`, its `bytes` and the `reason` in path order. For example, `.env` gets `explicit-omit` and a recognized `main.js.map` gets `source-map`. An explicit omission takes priority and counts only once.

The preview reads the input files and applies the usual map and receipt size limits. Supply an unused output path under an existing directory. The command creates no copy or receipt, so it cannot verify the output, test write access or reserve the path. The report includes filenames and omits contents and hashes. After reviewing the list, rerun without `--dry-run` to process the current files and obtain the receipt hash.

Both the preview and the copy reserve `.rea-aegis.json` at the input root, even with `--omit`. In a [case-insensitive directory](https://learn.microsoft.com/en-us/windows/wsl/case-sensitivity), a file or directory named `.REA-AEGIS.JSON` occupies that path too. Use the original release directory if you see this error. Nested names such as `assets/.rea-aegis.json` are allowed. The preview checks the input directory's lookup rules. A different output filesystem may have additional naming restrictions.

### Copying releases with many files

On the development branch, `harden` and `verify` accept `--max-entries` just like `audit`. The default is 10,000. For example, a release with 10,000 scripts under `assets/` and one source map at the root has 10,002 entries. The input budget counts the directory and the map selected for removal.

```bash
rea-aegis harden dist protected --remove-source-maps --max-entries 10002 --dry-run
rea-aegis harden dist protected --remove-source-maps --max-entries 10002
rea-aegis verify protected --receipt-sha256 YOUR_RECORDED_SHA256 --max-entries 10001
```

After removing the map, verification counts 10,001 entries. The root and generated receipt are excluded. Each command uses its own limit. Raising it can increase memory use and processing time. The 4 MiB receipt size limit still applies.

If the limit is exceeded, the command exits with code 2. Check `entry_limit.directory` and `entry_limit.minimum_entries` in the JSON on stderr. The count is a lower bound because enumeration stops at the first excess entry.

### Checking Windows directory junctions

A [directory junction](https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions) such as `dist/assets` can point to a shared directory outside the release. On the development branch, `rea-aegis audit dist` reports the junction as one `unexamined` entry, skips its contents and continues checking other files. Coverage is partial and the exit code is 2.

`harden` and `verify` refuse junctions, even if the linked files match the receipt. All three commands reject a junction selected as the root. Stage the files you intend to ship in a regular directory and rerun the command. These checks cover the selected root and entries encountered below it. They do not check every parent of the supplied path. Keep the tree stable while the command runs.

### Removing large source maps

On the development branch, `harden --remove-source-maps` parses up to 2 MiB per map by default. A [webpack source map](https://webpack.js.org/configuration/devtool/) can exceed that size when it includes the original sources. Both preview and copy check the inventory for oversized candidates before hashing any files. Files explicitly selected with `--omit` skip map classification.

If any candidate exceeds the limit, the command exits with code 2. The JSON error on stderr gives the first oversized file's relative `path`, its size in `map_bytes` and the current `max_map_bytes`. Check `oversized_maps.count` for the total, `oversized_maps.largest` for the largest file's path and byte count, and `oversized_maps.examples` for up to ten entries in path order. These sizes come from the inventory. Each candidate's size is checked again after hashing.

For example, to allow up to 4 MiB per map, run `rea-aegis harden dist protected --remove-source-maps --max-map-bytes 4194304`. Parsing JSON can take more memory than the file size. This option requires `--remove-source-maps` and leaves `audit` limits unchanged. A successful run still reads every input file in full for its digest.

### Diagnosing a verification failure

On the development branch, `verify` exits with code 2 and writes JSON to stderr when the copy differs from its receipt. If a packaging step renamed a directory and dropped an empty one, check both `inventory.files` and `inventory.directories` in the same error. For each `missing` or `unexpected` group, `count` gives the full total and `paths` lists up to ten relative paths in sorted order. Empty groups are omitted. Fix the inventory before checking file contents.

Once the inventory matches, use `path` to identify the first mismatched file and `mismatched_fields` to see which checks failed. A same-length edit changes `sha256`. Converting LF to CRLF also changes `bytes`. On POSIX, a lost executable bit can produce just `["executable"]`.

If a packaging step may have rewritten several files, run `rea-aegis verify ./protected --receipt-sha256 YOUR_RECORDED_SHA256 --summarize-mismatches`. Once the inventory matches, this reads every file even after a mismatch. On failure, `file_mismatches.count` counts each changed file once. `field_counts` counts failures per field, so one file can contribute to several fields. `examples` shows up to ten changed files in relative path order, each with its `path` and `mismatched_fields`.

These errors omit file contents and digest values. A wrong receipt pin stops verification before either comparison. If a read fails or the final inventory differs, verification reports that error without partial totals.

### CI exit codes

| Code | Meaning |
| --- | --- |
| `0` | The configured audit completed with no finding at/above the chosen threshold, or verification succeeded |
| `1` | Audit findings reached the threshold (`--fail-on high` by default) |
| `2` | Incomplete coverage, unsupported layout, invalid input, or another error |

Partial scans never silently pass CI. JSON and SARIF 2.1.0 carry coverage and errors. Byte offsets identify sensitive matches without including matched values in reports; filenames and selected artifact paths remain visible.

On the development branch, saved CLI reports include the effective threshold and exit code. Look for `fail_on` and `exit_code` in text or JSON, or `properties.failOn` and `exitCode` under `runs[0].invocations[0]` in SARIF. A completed scan that reaches the threshold has `executionSuccessful: true` and exit code 1. Partial coverage takes precedence and returns 2 even if the scan already found a high-severity issue.

For example, with `--fail-on critical`, both `high` and `critical` findings have SARIF level `error`. Each result in `runs[0].results` preserves its original `properties.severity`. Filter CLI results on `properties.meetsThreshold` to select just the critical findings in this example. Check the invocation exit code separately for incomplete coverage.

### Diagnosing a partial read

On the development branch, run `rea-aegis audit examples/demo/main.js.map --max-file-bytes 64`. The `unexamined` finding names `--max-file-bytes`. Replace it with `--max-total-bytes 64` and the same 64 bytes are read, this time limited by the shared budget. If both limits stop the read, the finding names both. All three cases exit with code 2.

For a short read, JSON findings include the member's `examined_bytes` and `declared_bytes`. When a budget was reached, `limited_by` lists the matching keys in `limits` (`file_bytes`, `total_bytes`, or both). SARIF uses `examinedBytes`, `declaredBytes` and `limitedBy` in the result's `properties`. Encrypted ZIP entries and external ASAR files remain unread regardless of these limits.

### Finding where a directory or ASAR scan stopped

On the development branch, `--max-entries` counts files and directories across the entire input, excluding the root. Suppose `app` contains `main.js` and four files under `static/`. With `rea-aegis audit app --max-entries 3 --format json`, the audit stops while listing `static` and exits with code 2. It reports `"entry_limit": {"directory": "static", "minimum_entries": 4}`. The root appears as `.`.

The filesystem reader stops at the first excess entry. An [ASAR](https://github.com/electron/asar) header can already list all four children, giving a minimum of six for the same tree. More entries may exist in unvisited directories. Compare this lower bound with `limits.files` before choosing a new budget. The separate `members` count covers only processed entries. SARIF records `directory` and `minimumEntries` under `runs[0].invocations[0].properties.entryLimit`.

### Diagnosing an archive scan with zero members

On the development branch, `rea-aegis audit release.zip --max-entries 1 --max-header-bytes 101` can report both limits in one error. For example, a ZIP containing `a.txt` and `b.txt` with a 102-byte central directory reports `--max-entries 1 (2 entries)` and `--max-header-bytes 101 (102 bytes)`. The scan exits with code 2. No members have been examined.

For these checks, compare JSON `exceeded_limits` with `limits`. In this example, `exceeded_limits` is `{"files": 2, "header_bytes": 102}`. SARIF carries the same values in `runs[0].invocations[0].properties.exceededLimits`.

Only the check that stopped the scan contributes values. An oversized ZIP reports its file size under `archive_bytes` before the directory is read. A copied zipapp's prefix and directory share the header budget once the directory passes its own check. For ASAR, `header_bytes` measures the declared JSON length. Treat archive declarations as unverified and review available resources before raising limits.

### Reading Windows paths in ZIP archives

On the development branch, `rea-aegis audit release.zip` treats backslashes in ZIP member names as directory separators on every host. For example, a [legacy .NET Framework archive](https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-ziparchiveentry-fullname-path-separator) containing `config\.env.production` now triggers `environment-file` on Linux too. If the next entry uses forward slashes, the report distinguishes `zip[0]/config/.env.production` from `zip[1]/config/.env.production`. The audit reads each original entry separately. This convention also applies when the producer intended a literal backslash in a ZIP name. Filesystem paths are unchanged.

### Locating an unreadable ZIP member

On the development branch, if Python cannot open a ZIP member because its compression method is unsupported or a codec is missing, the audit marks it `unexamined` and continues with the next entry. The member counts toward the inventory and declared bytes. Its name can still trigger findings, and its unread contents consume no content budget. Coverage stays partial and the exit code is 2.

For example, Python 3.12 can report `compression method 93` for `zip[0]/config/.env.production` and still detect embedded source in a Deflate-compressed `zip[1]/bundle.js.map`. To inspect the [Zstandard-compressed member](https://docs.python.org/3.14/library/zipfile.html#zipfile.ZIP_ZSTANDARD), use Python 3.14 or later with the optional [`compression.zstd` module](https://docs.python.org/3.14/library/compression.zstd.html).

Look for the zero-based member index in the text error, JSON `errors` or SARIF invocation notifications to distinguish duplicate names.

If a member fails its CRC check during a read, the audit marks it `unexamined` and continues with later entries. A failed read may already have consumed its allowance. The finding shows how many bytes are charged to the total budget as `reserved_bytes` (SARIF `reservedBytes`). None count as examined. For example, if the first read fails after requesting 416 bytes with `--max-total-bytes 421`, the audit can examine up to 5 bytes from later entries. Coverage remains partial with exit code 2.

This also applies to premature EOF and decoder errors identified as member data failures. Archive I/O errors, including indistinguishable BZIP2 errors, and malformed local headers can still stop the scan. A bounded read may end before the CRC is checked.

### Use the audit as a CI gate

Run the audit against the finished artifact. This Bash step preserves the report for inspection while forwarding the audit's original exit code to CI.

```bash
status=0
rea-aegis audit ./dist --format json --fail-on high > rea-aegis-report.json || status=$?
case "$status" in
  1) echo "Review the findings that reached the release threshold." >&2 ;;
  2) echo "Review coverage, unread members, and errors before releasing." >&2 ;;
esac
exit "$status"
```

Configure your CI to retain the report on failure if the scan output can be shared with everyone who has access to the job. Reports include paths and filenames.

### Checking Windows PowerShell exports

[Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1) writes UTF-16LE by default with `Out-File`. On the development branch, `rea-aegis audit dist/export.txt --format json` checks for private-key headers and credential candidates in UTF-16 text with a little- or big-endian byte order mark (BOM). The reported `byte_offset` counts from the beginning of the file or archive member, including the BOM. The audit does not guess UTF-16 without a BOM.

If you export a bundle with `Get-Content -Raw -Encoding UTF8 dist/main.js | Out-File export.js`, run `rea-aegis audit export.js` on the copy too. The audit checks `sourceMappingURL` directives in BOM-marked UTF-16 text. An inline map can still contain the original source. An external reference is reported without fetching its target.

### Checking webpack development bundles

On the development branch, `rea-aegis audit dist/main.js --format json` recognizes inline maps followed by webpack's escaped `sourceURL=webpack-internal:///` footer. With [`eval-source-map`](https://webpack.js.org/configuration/devtool/), check for `embedded-source` to see whether a map contains original source text. A map without source text can still trigger `source-map`. The audit reads the bundle without running it. To remove an inline map, change the build settings and rebuild. `harden --remove-source-maps` only removes separate map files.

An inline `data:application/json;base64,...` map can still expose source text after a tool strips the trailing `=` or `==`. The audit follows the [Fetch data URL](https://fetch.spec.whatwg.org/#data-urls) [Base64 decoding rules](https://infra.spec.whatwg.org/#forgiving-base64-decode) for the payload. It accepts omitted padding and ignores percent-encoded ASCII whitespace such as `%0A`. Malformed padding or an invalid character still results in partial coverage and exit code 2.

One `embedded-source` finding can cover many modules. For example, if two inline maps in one bundle contain `[null, "a"]` and `["b", "a", ""]` in [`sourcesContent`](https://tc39.es/ecma426/#sec-source-map-format), the finding reports `embedded_source_count: 3`. Each nonempty string counts once per occurrence, including duplicates. The `byte_offset` points to the first contributing directive and `source_pointer` gives `/sourcesContent/1` within that map.

Separate `.map` files use the same count and pointer without a directive offset. The count includes embedded sections of indexed maps. On a partial scan it covers only the entries observed. Text shows the count and first pointer. SARIF uses `properties.embeddedSourceCount` and `properties.sourcePointer`.

With [`inline-source-map`](https://webpack.js.org/configuration/devtool/), a comment removed by minification can survive in the map's `sourcesContent`. The development branch checks each embedded source for private-key markers and credential candidates. For example, `rea-aegis audit dist/main.js --fail-on critical` exits with code 1 on a complete scan if a private-key header appears only in the encoded source.

Each of these rules reports at most once per member. A direct byte match takes priority, followed by a UTF-16 match. For a match found only in an inline map, the offset points to the start of the map's `# sourceMappingURL` or `@ sourceMappingURL` directive.

Two findings can share that offset and come from different sources. Decode the map at that offset and use the [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901.html) in `source_pointer` (JSON), `properties.sourcePointer` (SARIF) or the text message. For example, `/sourcesContent/2` identifies the third entry. Look up `sources[2]` in the same map for its [source name](https://tc39.es/ecma426/#sec-source-map-format). The pointer identifies the first matching entry for that rule in document order.

Reports omit the original source names and matched text. The audit does not validate credentials or follow maps inside embedded sources.

### Locating a marker in a separate source map

On the development branch, `rea-aegis audit dist/main.js.map --format json` checks each decoded [`sourcesContent` entry](https://tc39.es/ecma426/#sec-source-map-format). For example, a credential candidate at the start of a line can follow a literal `\n` in the JSON file. Decoding the string restores the line break and the word boundary.

If only the decoded source matches, look for `source_pointer` in JSON or `properties.sourcePointer` in a SARIF result. The text report shows the same [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901.html). For example, `/sections/1/map/sourcesContent/0` identifies the first source slot in the second section's map. These findings omit the byte offset. The audit does not fetch missing sources or external sections.

If you saved an HTTP response body as `site.js.map`, its first line may start with `)]}'`. The [source map specification](https://tc39.es/ecma426/#sec-FetchSourceMap) allows this prefix over HTTP(S). On the development branch, `rea-aegis audit site.js.map` skips that line when parsing the map. Byte offsets and read limits still include the prefix. Inline data URLs and `harden --remove-source-maps` still require a map that parses directly as JSON.

### Reviewing unread archive entries

On the development branch, unpacked ASAR files and encrypted ZIP members can trigger filename rules alongside `unexamined`. For example, an entry named `config/.env.production` gets a high-severity `environment-file` finding. The name alone cannot establish what the file contains or whether an ASAR sidecar was distributed. Check the actual release files before drawing conclusions.

Source filenames, debug sidecars and nested archives follow the same rule. These findings have no byte offset. Coverage stays partial and the CLI exits with code 2, even when a filename meets the configured threshold.

### Reading ASAR coverage

On the development branch, `rea-aegis audit app.asar` includes the sizes of [unpacked files](https://www.electronjs.org/docs/latest/tutorial/asar-archives#adding-unpacked-files-to-asar-archives) in the declared byte total. For example, 16 packed bytes and a 1,024-byte external file give `examined_bytes=16/1040` when all packed bytes were read. The external size comes from the header. The audit never opens the sidecar, reports partial coverage and exits with code 2. Audit `app.asar.unpacked` separately to check the files you ship.

### Auditing Windows app packages

On the development branch, run `rea-aegis audit Demo.msix --format json` or pass the corresponding `.appx` file. For example, an `embedded-source` finding at `zip[2]/Assets/app.js.map` means the third package entry contains original source text. The default high threshold gives exit code 1 on a complete scan with that finding.

[MakeAppx](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool) can write ZIP64 records even for small packages. The reader accepts classic ZIP and the fixed single-disk ZIP64 layout tested with Windows SDK 10.0.26100.0 for these packages and their bundles. The existing ZIP limits apply, including the default 32 MiB archive limit. Other file types gain no ZIP64 support.

For a [bundle](https://learn.microsoft.com/en-us/windows/msix/package/app-package-formats) (`.msixbundle` or `.appxbundle`), the audit checks the outer entries. Each included package triggers `nested-archive`, partial coverage and exit code 2. Audit the individual packages separately, including any referenced by a flat bundle. The reader does not follow manifest references, install apps or validate package signatures.

### Auditing Java web and enterprise archives

On the development branch, run `rea-aegis audit portal.war --format json` to check the files in a [Java web archive](https://docs.oracle.com/javaee/7/tutorial/packaging003.htm). For example, a compressed `assets/main.js.map` can contain the original sources. A complete scan with that `embedded-source` finding exits with code 1 at the default threshold.

For an [enterprise archive](https://docs.oracle.com/javaee/7/tutorial/packaging001.htm), run `rea-aegis audit suite.ear` and check for `nested-archive`. A WAR inside the EAR or a JAR in a WAR's `WEB-INF/lib` makes coverage partial (exit 2). Audit each packaged module separately. The same applies to a WAR or EAR inside a release directory.

Standalone WAR and EAR files use the existing classic ZIP limits, including the default 32 MiB archive limit. The audit reads entries without extracting them, deploying the application or checking its server configuration.

### Auditing Android libraries

On the development branch, run `rea-aegis audit widget.aar --format json` on the library itself. [Android archives](https://developer.android.com/studio/projects/android-library#aar-contents) use ZIP and can contain both assets and JARs. For example, the audit can report `embedded-source` in `assets/main.js.map` and `nested-archive` for `classes.jar` in the same run.

Nested archives mean partial coverage and exit code 2. Audit the corresponding JARs separately to inspect their entries. The same applies to an AAR inside a release directory. Standalone AARs use the existing ZIP limits. The audit does not validate the Android manifest or decode bytecode.

If you also publish a sources JAR, use `rea-aegis audit widget-sources.jar --fail-on low` to review Java and Kotlin sources. The filename rule flags `.java` and `.kt` as low-severity `source-attachment` findings in all inputs. Publishing source code may be intentional.

### Auditing NuGet symbol packages

On the development branch, audit the [symbol package](https://learn.microsoft.com/en-us/nuget/create-packages/symbol-packages-snupkg) alongside the main `.nupkg`. For example, run `rea-aegis audit Example.1.0.0.snupkg --fail-on medium` to flag a packaged `.pdb` as a medium-severity `debug-sidecar`. The default high threshold allows that finding. Check whether you meant to distribute the debug symbols.

[Legacy symbol packages](https://learn.microsoft.com/en-us/nuget/create-packages/symbol-packages) can also include source files. Use `--fail-on low` to include `source-attachment` findings in the exit decision. The filename rule now covers `.cs`, `.fs` and `.vb` in all inputs, including ordinary directories.

Standalone `.snupkg` files use the same ZIP checks and limits as `.nupkg`. A nested package produces partial coverage (exit 2). Audit it separately to inspect its members. The audit does not decode PDB structures or validate packages for publication.

### Auditing Firefox extensions

On the development branch, run `rea-aegis audit extension.xpi --format json` to inspect a [packaged Firefox extension](https://extensionworkshop.com/documentation/publish/package-your-extension/). The same package under a `.zip` or `.xpi` name gets the same ZIP checks and limits. For example, an `embedded-source` finding at `zip[2]/main.js.map` means the third entry contains original source text.

If the extension is inside a release directory, ZIP or ASAR, the outer audit reports `nested-archive` and exits with partial coverage (2). Audit the extension separately to inspect its members. The audit does not install the extension or verify its signature.

### Auditing Python zip applications

On the development branch, run `rea-aegis audit app.pyz --format json` to inspect the files packaged by [Python's zipapp](https://docs.python.org/3/library/zipapp.html). Standalone `.pyz` and `.pyzw` files use the same limits and layout checks as classic ZIP archives. The audit reads members without launching the application or extracting files to disk.

For example, `python -m zipapp app.pyz -o copy.pyz -p "/usr/bin/env python3"` can add an interpreter line to an existing archive. If the ZIP directory starts later than its recorded offset, the reader checks that the adjusted first local header follows exactly one interpreter line. The line and the central directory must fit together within `--max-header-bytes`.

Shortening or removing the interpreter line when copying an application can move the directory earlier than recorded. The audit keeps findings from readable members and reports how many bytes the directory moved. Coverage stays partial (exit 2) because Python may fail to launch the copy. Rebuild from the source directory with the desired `-p` setting to restore matching offsets. If the adjusted offsets fall outside the file area or the remaining prefix is invalid, the audit stops before listing members.

If a directory, ZIP or ASAR contains a zip application, the outer audit reports `nested-archive` and exits with partial coverage (2). Audit the zip application separately to check its members.

### Checking precompressed web assets

With [Caddy’s `precompressed` option for `file_server`](https://caddyserver.com/docs/caddyfile/directives/file_server), a request for `bundle.js` can return `bundle.js.br` or `bundle.js.zst`. An older compressed copy can still contain an inline source map after a rebuild removes it from `bundle.js`.

On the development branch, `rea-aegis audit dist` flags `.br`, `.zst` and `.gz` files by name with `nested-archive`, partial coverage and exit code 2. Byte counts cover the stored data read within the configured limits. The audit does not decompress these files or compare them with their siblings. To check what clients receive, decompress each shipped copy separately and audit the result.

### Auditing npm packages

On the development branch, auditing a `.tgz` file from [npm pack](https://docs.npmjs.com/cli/v10/commands/npm-pack/) reports `nested-archive`, partial coverage and exit code 2. REAegis checks the container bytes within the configured limits and does not unpack tar members. To inspect individual files, audit the directory staged for packaging. That scan covers the staged files only.

The same filename rule covers `.tar.gz`, `.tar.bz2`, `.tbz`, `.tbz2`, `.tar.xz`, `.txz`, `.tar.zst` and `.tzst`, including files inside a directory, ZIP or ASAR.

## Capabilities in 0.1.1

| Input / capability | Support |
| --- | --- |
| Directory audit | Hidden files included; links are reported and not followed |
| Single file audit | Bounded byte-marker and filename rules |
| Classic single-disk ZIP audit | Directory framing checked before member allocation; duplicate names keep separate ordinal identities; no extraction |
| Electron ASAR audit | Packed member ranges and v3 maps; links/unpacked sidecars remain explicitly unexamined |
| Directory hardening | Opt-in source-map removal and exact file omissions; separate output only |
| Verification | File/directory inventory, SHA-256 bytes, POSIX executable state, optional external receipt hash pin |
| Authenticated CommonJS protection | External key, AES-256-GCM/HKDF, preserved CommonJS module exports |
| Native protection | Encrypted Linux ELF and authenticated `memfd` execution |
| Logic gateway | Server-held handler, short-lived capabilities, replay/rate/capacity enforcement, generated Node ESM client |

Rules observe v3 source maps and embedded sources, `sourceMappingURL` markers, private-key headers, credential-shaped tokens, `.env` files, source attachments, and debug sidecars. A credential candidate is not a validated credential. A source attachment may be necessary for normal operation. Native binaries are scanned for those byte markers only; their executable structures are not decoded.

Defaults: **10,000 entries**, **2 MiB per member**, **64 MiB total content**, **32 MiB ZIP carrier**, **4 MiB archive header**. Larger/unread members, encrypted members and nested archives produce partial coverage. Raise `--max-file-bytes` / `--max-total-bytes` deliberately when appropriate. `complete` refers to these configured checks, not full program analysis or proof of secrecy.

An unsigned receipt detects changes only relative to the receipt you trust. An attacker who can replace both output and receipt can recompute both. Record its SHA-256 outside the artifact and pass `--receipt-sha256`; that still does not replace release signing or prove runtime equivalence.

## Develop

```bash
python -m pip install '.[dev]'
python -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

Node.js 20+ is required for protection and its runtime tests. CI installs it explicitly. Linux native execution tests additionally use a C compiler. Tests cover public CLI behavior, bounded/malformed containers, duplicate member provenance, symlinks, failure cleanup, deterministic receipts, inventory drift, receipt tampering and external trust pins. See [verification notes](docs/verification.md) for actual results and limitations.

## Roadmap

1. Extend Electron integration across common packaging and key-delivery workflows.
2. Add native launch providers for more operating systems with real producer/runtime tests.
3. Add signed release attestations and managed key-delivery adapters.

Contributions should bring a concrete exposure, reproducible input, and verification for both normal and malformed cases. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Copyright © 2026 ShuaixinHuang.
