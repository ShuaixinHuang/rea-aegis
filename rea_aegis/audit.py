"""Evidence-oriented rules: observations are not claims of exploitability."""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import re
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import asdict
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote_to_bytes

from . import __version__
from .artifacts import (
    ZIP_SUFFIXES,
    ArchiveLimitError,
    Limits,
    Member,
    TreeEntryLimitError,
    members,
    parse_json,
)

SEVERITY = {"note": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RULES = {
    "source-map": ("medium", "Source map exposes source names and mappings."),
    "embedded-source": ("high", "Source map contains embedded original source text."),
    "source-map-reference": (
        "medium",
        "A sourceMappingURL marker is present; its target was not fetched.",
    ),
    "private-key": (
        "critical",
        "Private-key material marker found. Rotate real keys before publishing.",
    ),
    "credential-candidate": (
        "high",
        "Credential-shaped value found; validity was not tested.",
    ),
    "environment-file": (
        "high",
        "Environment configuration is shipped. Review it for credentials.",
    ),
    "source-attachment": (
        "low",
        "Source-language file is shipped; it may also be required at runtime.",
    ),
    "debug-sidecar": ("medium", "Debug sidecar exposes analysis metadata."),
    "unexamined": ("note", "Member content was not fully examined."),
    "nested-archive": ("note", "Archive members were not inspected."),
}
# SARIF rule summaries also apply to entries known only from archive metadata.
FILENAME_DESCRIPTIONS = {
    "environment-file": "Filename suggests an environment file.",
    "source-attachment": "Filename suggests a source file.",
    "debug-sidecar": "Path suggests a debug sidecar.",
    "nested-archive": "Filename suggests an archive or compressed file.",
}
# Includes standalone formats that the artifact reader treats as ordinary files.
COMPRESSED_ASSET_SUFFIXES = (".br", ".gz", ".zst")
ARCHIVE_SUFFIXES = ZIP_SUFFIXES + (
    *COMPRESSED_ASSET_SUFFIXES,
    ".asar",
    ".7z",
    ".tar",
    ".tgz",
    ".tar.bz2",
    ".tbz",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".tzst",
)
PRIVATE_KEY = re.compile(
    rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
TOKEN = re.compile(rb"\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36,255})\b")
SENSITIVE_RULES = ((PRIVATE_KEY, "private-key"), (TOKEN, "credential-candidate"))
# Keep the same ASCII word boundaries as the byte patterns in decoded text.
TEXT_SENSITIVE_RULES = tuple(
    (re.compile(pattern.pattern.decode("ascii"), re.ASCII), rule)
    for pattern, rule in SENSITIVE_RULES
)
REFERENCE = re.compile(rb"[#@][ \t]*sourceMappingURL[ \t]*=")
# A literal '*' can be part of a data URL. Only '*/' ends a CSS comment.
# Match webpack's escaped newline and sourceURL footer literally, including case.
INLINE_MAP = re.compile(
    rb"(?i:[#@][ \t]*sourceMappingURL[ \t]*=[ \t]*(data:\S*?))"
    rb"(?=\s|\*/|\\n//# sourceURL=webpack-internal:///|$)"
)
TEXT_REFERENCE = re.compile(REFERENCE.pattern.decode("ascii"), re.ASCII)
TEXT_INLINE_MAP = re.compile(INLINE_MAP.pattern.decode("ascii"), re.ASCII)


def inline_source_map(url: bytes) -> dict | None:
    header, sep, body = url[5:].partition(b",")
    if not sep or header.lower().split(b";", 1)[0] != b"application/json":
        return None
    try:
        data = unquote_to_bytes(body)
        if header.lower().endswith(b";base64"):
            # Fetch data URLs use WHATWG forgiving-base64 after percent decoding.
            # Only ASCII whitespace and entirely omitted padding are optional.
            data = data.translate(None, b"\t\n\f\r ")
            remainder = len(data) % 4
            if remainder:
                if remainder == 1 or b"=" in data:
                    return None
                data += b"=" * (4 - remainder)
            elif data.endswith(b"==="):
                return None
            data = base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error):
        return None
    return source_map(data)


def source_map(
    data: bytes,
    *,
    allow_http_prefix: bool = False,
    syntax_location: dict[str, int] | None = None,
    eof_position: dict[str, int] | None = None,
) -> dict | None:
    """Optionally record a JSON syntax position without retaining the document."""
    prefix_size = 0
    try:
        if allow_http_prefix and data.startswith(b")]}'"):
            # ECMA-426 FetchSourceMap leaves the first CR or LF as whitespace
            # and decodes the rest as UTF-8. Only separate-map audits opt in.
            newline = re.search(rb"[\r\n]", data)
            if newline is None:
                return None
            prefix_size = newline.start()
            value = parse_json(data[prefix_size:].decode("utf-8"))
        else:
            value = parse_json(data)
    except json.JSONDecodeError as error:
        if syntax_location is not None:
            # JSONDecodeError counts LF. Include lone CR line breaks without
            # double-counting CRLF or allocating a copy of the source text.
            doc, pos = error.doc, error.pos
            lone_cr = doc.count("\r", 0, pos) - doc.count("\r\n", 0, pos)
            syntax_location.update(
                line=error.lineno + lone_cr,
                column=min(error.colno, pos - doc.rfind("\r", 0, pos)),
            )
            if (
                eof_position is not None
                and pos == len(doc)
                and doc.endswith(("\r", "\n"))
            ):
                # SARIF 2.1 §3.30.2 example 8 places EOF after the terminator
                # on the last physical line. Keep the parser position intact.
                end = pos - (2 if doc.endswith("\r\n") else 1)
                start = max(doc.rfind("\r", 0, end), doc.rfind("\n", 0, end)) + 1
                column = pos - start + 1
                if start == 0 and prefix_size:
                    # A prefix-only file still has the original first line.
                    column += len(data[:prefix_size].decode("utf-8", errors="replace"))
                eof_position.update(line=syntax_location["line"] - 1, column=column)
        return None
    except (ValueError, UnicodeError, RecursionError):
        return None
    if (
        isinstance(value, dict)
        and type(value.get("version")) is int
        and value["version"] == 3
        and (
            isinstance(value.get("mappings"), str)
            or isinstance(value.get("sections"), list)
        )
    ):
        return value
    return None


def source_map_contents(
    value: dict,
    *,
    on_source: Callable[[str], None] | None = None,
    on_source_at: Callable[[str, str], None] | None = None,
) -> tuple[bool, bool]:
    embedded = external = False
    pending: list[tuple[dict, str, int | None]] = [(value, "", None)]
    while pending:
        item, prefix, section_index = pending.pop()
        # Siblings share the parent prefix until their own map is visited.
        if section_index is not None and on_source_at is not None:
            prefix += f"/sections/{section_index}/map"
        content = item.get("sourcesContent")
        if isinstance(content, list):
            for index, source in enumerate(content):
                if isinstance(source, str) and source:
                    embedded = True
                    if on_source is None and on_source_at is None:
                        break
                    if on_source is not None:
                        on_source(source)
                    if on_source_at is not None:
                        on_source_at(source, f"{prefix}/sourcesContent/{index}")
        sections = item.get("sections")
        if not isinstance(sections, list):
            continue
        # Select the first pointer in document order. Keep the original
        # traversal order for callers using only the source text callback.
        indices = range(len(sections))
        for index in reversed(indices) if on_source_at is not None else indices:
            section = sections[index]
            if not isinstance(section, dict):
                continue
            if "url" in section:
                external = True
            nested = section.get("map")
            if isinstance(nested, dict):
                pending.append((nested, prefix, index))
    return embedded, external


def filename_rules(path: PurePosixPath) -> Iterator[str]:
    """Yield rules that require only the member path."""
    name = path.name.lower()
    if name == ".env" or (
        name.startswith(".env.")
        and not name.endswith((".example", ".sample", ".template"))
    ):
        yield "environment-file"
    if name.endswith(
        (
            ".ts",
            ".tsx",
            ".py",
            ".c",
            ".cpp",
            ".cs",
            ".fs",
            ".vb",
            ".rs",
            ".go",
            ".java",
            ".kt",
        )
    ):
        yield "source-attachment"
    if name.endswith((".pdb", ".debug", ".dwarf")) or any(
        part.lower().endswith(".dsym") for part in path.parts
    ):
        yield "debug-sidecar"
    if name.endswith(ARCHIVE_SUFFIXES):
        yield "nested-archive"


def _utf16_text(data: bytes) -> str:
    if data.startswith(codecs.BOM_UTF16_LE):
        encoding = "utf-16-le"
    elif data.startswith(codecs.BOM_UTF16_BE):
        encoding = "utf-16-be"
    else:
        return ""

    # Explicit endianness keeps the BOM. Each lone surrogate occupies one
    # code unit, as does its replacement. The read may end mid-character.
    return data.decode(encoding, errors="replace")


def _utf16_markers(text: str) -> Iterator[tuple[str, int]]:
    for expression, rule in (
        *TEXT_SENSITIVE_RULES,
        (TEXT_REFERENCE, "source-map-reference"),
    ):
        match = expression.search(text)
        if match:
            # Byte counts are independent of endianness and include surrogate pairs.
            yield rule, len(text[: match.start()].encode("utf-16-le"))


def _inline_maps(data: bytes, utf16: str) -> Iterator[tuple[int, bytes]]:
    for match in INLINE_MAP.finditer(data):
        yield match.start(), match.group(1)
    # Advance by disjoint spans so many directives never rescan the same prefix.
    previous = offset = 0
    for match in TEXT_INLINE_MAP.finditer(utf16):
        offset += len(utf16[previous : match.start()].encode("utf-16-le"))
        previous = match.start()
        yield offset, match.group(1).encode("utf-8")


def inspect(
    member: Member,
    *,
    limits: Limits | None = None,
    examined_before: int = 0,
    reserved_before: int = 0,
) -> list[dict]:
    findings = []

    def add(rule: str, detail: str | None = None, offset: int | None = None):
        severity, message = RULES[rule]
        row = {
            "rule": rule,
            "severity": severity,
            "path": member.path,
            "message": detail or message,
        }
        if offset is not None:
            row["byte_offset"] = offset
        findings.append(row)
        return row

    if member.kind == "directory":
        return findings
    path = PurePosixPath(member.path)
    if member.kind != "file":
        if member.kind == "external":
            add(
                "unexamined",
                f"External ASAR file was not read (declared size {member.size} B).",
            )
        elif member.kind == "unreadable":
            if member.read_error is None:
                row = add("unexamined", "ZIP member could not be opened.")
            else:
                row = add(
                    "unexamined",
                    f"ZIP member read failed. Reserved {member.reserved_bytes} bytes "
                    "from the total budget.",
                )
                row["reserved_bytes"] = member.reserved_bytes
            row.update(examined_bytes=0, declared_bytes=member.size)
        else:
            add("unexamined", f"{member.kind} member was not followed or read.")
        if member.kind in ("external", "encrypted", "unreadable"):
            action = "examined" if member.read_error is not None else "read"
            for rule in filename_rules(path):
                add(rule, f"{FILENAME_DESCRIPTIONS[rule]} Contents were not {action}.")
        return findings
    read = len(member.data)
    if read != member.size:
        message = f"Only {read} of {member.size} bytes were examined."
        limited_by = []
        # A short read need not have reached either configured limit.
        if limits is not None and read < member.size:
            if read == limits.file_bytes:
                limited_by.append("file_bytes")
            if examined_before + reserved_before + read == limits.total_bytes:
                limited_by.append("total_bytes")
        if limited_by:
            options = ("--max-" + key.replace("_", "-") for key in limited_by)
            message += " Reached " + " and ".join(options) + "."
        row = add("unexamined", message)
        row.update(examined_bytes=read, declared_bytes=member.size)
        if limited_by:
            row["limited_by"] = limited_by

    # Keep one finding per member, even for bundles with a map per module.
    # Count during the existing walk and retain only the first location.
    embedded_count = 0
    first_pointer = None
    embedded_row = None

    def record_embedded(pointer: str):
        nonlocal embedded_count, first_pointer
        if embedded_count == 0:
            first_pointer = pointer
        embedded_count += 1

    name = path.name.lower()
    source_hits: dict[str, str] = {}
    if name.endswith(".map"):
        # The end of a budget-limited read can look like a syntax error.
        location = {}
        eof_position = {}
        parsed = source_map(
            member.data,
            allow_http_prefix=True,
            syntax_location=location if read == member.size else None,
            eof_position=eof_position,
        )
        if parsed is not None:
            # JSON escapes can hide a marker or change its word boundaries.
            def record_source(source: str, pointer: str):
                record_embedded(pointer)
                for expression, rule in TEXT_SENSITIVE_RULES:
                    if rule not in source_hits and expression.search(source):
                        source_hits[rule] = pointer

            add("source-map")
            embedded, external = source_map_contents(parsed, on_source_at=record_source)
            if embedded:
                embedded_row = add("embedded-source")
            if external:
                add(
                    "unexamined",
                    "Indexed source map references unread external sections.",
                )
        elif location:
            row = add(
                "unexamined",
                f"Invalid JSON at line {location['line']}, column {location['column']}.",
            )
            row["json_location"] = location
            if eof_position:
                row["json_eof_position"] = eof_position
        else:
            add(
                "unexamined",
                "Map-named member could not be interpreted as a v3 source map.",
            )
    # Prefer raw matches, then UTF-16 byte positions, then decoded map locations.
    matched_rules: set[str] = set()
    for expression, rule in (*SENSITIVE_RULES, (REFERENCE, "source-map-reference")):
        match = expression.search(member.data)
        if match:
            # No matched values/snippets: sensitive content never enters a report.
            add(rule, offset=match.start())
            matched_rules.add(rule)
    utf16 = _utf16_text(member.data)
    for rule, offset in _utf16_markers(utf16):
        if rule not in matched_rules:
            add(rule, offset=offset)
            matched_rules.add(rule)
    if name.endswith(".map"):
        for rule, pointer in source_hits.items():
            if rule not in matched_rules:
                row = add(
                    rule, f"{RULES[rule][1]} Found in decoded source at {pointer}."
                )
                row["source_pointer"] = pointer
    else:

        def add_inline(rule: str, at: int, detail: str | None = None):
            if rule not in matched_rules:
                add(rule, detail, at)
                matched_rules.add(rule)

        def inspect_source(source: str, pointer: str):
            # Scan one original at a time. Never expand maps inside sources.
            record_embedded(pointer)
            for expression, rule in TEXT_SENSITIVE_RULES:
                if rule not in matched_rules and expression.search(source):
                    row = add(
                        rule,
                        f"{RULES[rule][1]} Found at {pointer} in the inline source map. "
                        "Offset points to the map directive.",
                        at,
                    )
                    row["source_pointer"] = pointer
                    matched_rules.add(rule)

        for at, url in _inline_maps(member.data, utf16):
            parsed = inline_source_map(url)
            if parsed is None:
                add_inline(
                    "unexamined", at, "Inline source map could not be interpreted."
                )
            else:
                add_inline("source-map", at, "Inline v3 source map is attached.")
                embedded, external = source_map_contents(
                    parsed, on_source_at=inspect_source
                )
                if embedded and embedded_row is None:
                    embedded_row = add("embedded-source", offset=at)
                if external:
                    add_inline(
                        "unexamined",
                        at,
                        "Indexed source map references unread external sections.",
                    )

    if embedded_row is not None:
        embedded_row.update(
            source_pointer=first_pointer, embedded_source_count=embedded_count
        )
        unit = "entry" if embedded_count == 1 else "entries"
        embedded_row["message"] = (
            f"Found {embedded_count} nonempty sourcesContent {unit} in this member. "
            f"First at {first_pointer}."
        )
    for rule in filename_rules(path):
        if rule == "nested-archive" and name.endswith(COMPRESSED_ASSET_SUFFIXES):
            add(
                rule,
                "Filename suggests compression. Decompressed content was not inspected.",
            )
        else:
            add(rule)
    return findings


def audit(path: Path, limits: Limits = Limits()) -> dict:
    findings, errors = [], []
    exceeded = {}
    entry_limit = None
    count = size = examined = reserved = 0
    try:
        for member in members(path, limits):
            count += 1
            size += member.size
            if member_error := member.open_error or member.read_error:
                errors.append(member_error)
            findings.extend(
                inspect(
                    member,
                    limits=limits,
                    examined_before=examined,
                    reserved_before=reserved,
                )
            )
            examined += len(member.data)
            reserved += member.reserved_bytes
    except (
        OSError,
        ValueError,
        RuntimeError,
        EOFError,
        NotImplementedError,
        zipfile.BadZipFile,
    ) as error:
        message = str(error)
        if isinstance(error, ArchiveLimitError):
            exceeded = error.exceeded
        elif isinstance(error, TreeEntryLimitError):
            message += " Check --max-entries."
            entry_limit = {
                "directory": error.directory,
                "minimum_entries": error.minimum_entries,
            }
        errors.append(message)
    partial = bool(errors) or any(
        row["rule"] in ("unexamined", "nested-archive") for row in findings
    )
    severity_counts = dict.fromkeys(SEVERITY, 0)
    for row in findings:
        severity_counts[row["severity"]] += 1
    report = {
        "schema_version": 1,
        "tool": {"name": "rea-aegis", "version": __version__},
        "artifact": str(path),
        "coverage": "partial" if partial else "complete",
        "members": count,
        "declared_bytes": size,
        "examined_bytes": examined,
        "limits": asdict(limits),
        "severity_counts": severity_counts,
        "findings": findings,
        "errors": errors,
    }
    if exceeded:
        report["exceeded_limits"] = exceeded
    if entry_limit:
        report["entry_limit"] = entry_limit
    return report


def _meets_threshold(row: dict, fail_on: str) -> bool:
    return SEVERITY[row["severity"]] >= SEVERITY[fail_on]


def exit_status(report: dict, fail_on: str) -> int:
    if report["coverage"] != "complete":
        return 2
    return int(any(_meets_threshold(row, fail_on) for row in report["findings"]))


def sarif(report: dict) -> dict:
    levels = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "note": "note",
    }
    invocation = {
        "executionSuccessful": report["coverage"] == "complete",
        "toolExecutionNotifications": [
            {"level": "error", "message": {"text": message}}
            for message in report["errors"]
        ],
    }
    # A direct audit() call has no CLI threshold or process exit code.
    if "exit_code" in report:
        invocation["exitCode"] = report["exit_code"]
        invocation["properties"] = {"failOn": report["fail_on"]}
    if "exceeded_limits" in report:
        invocation.setdefault("properties", {})["exceededLimits"] = report[
            "exceeded_limits"
        ]
    if "entry_limit" in report:
        limit = report["entry_limit"]
        invocation.setdefault("properties", {})["entryLimit"] = {
            "directory": limit["directory"],
            "minimumEntries": limit["minimum_entries"],
        }

    def result_properties(row: dict) -> dict:
        # High and critical share "error", while low and note share "note".
        properties = {"severity": row["severity"]}
        if "fail_on" in report:
            properties["meetsThreshold"] = _meets_threshold(row, report["fail_on"])
        if "examined_bytes" in row:
            properties["examinedBytes"] = row["examined_bytes"]
            properties["declaredBytes"] = row["declared_bytes"]
        if "limited_by" in row:
            properties["limitedBy"] = row["limited_by"]
        if "reserved_bytes" in row:
            properties["reservedBytes"] = row["reserved_bytes"]
        if "source_pointer" in row:
            properties["sourcePointer"] = row["source_pointer"]
        if "json_location" in row:
            properties["jsonLocation"] = row["json_location"]
        if "embedded_source_count" in row:
            properties["embeddedSourceCount"] = row["embedded_source_count"]
        return properties

    def physical_location(row: dict) -> dict:
        location = {
            "artifactLocation": {
                "uri": quote(row["path"], safe="/", errors="surrogateescape")
            }
        }
        if "byte_offset" in row:
            location["region"] = {"byteOffset": row["byte_offset"], "byteLength": 1}
        elif "json_location" in row:
            point = row.get("json_eof_position", row["json_location"])
            location["region"] = {
                "startLine": point["line"],
                "startColumn": point["column"],
                "endColumn": point["column"],
            }
        return location

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rea-aegis",
                        "version": __version__,
                        "rules": [
                            {
                                "id": name,
                                "shortDescription": {
                                    "text": FILENAME_DESCRIPTIONS.get(name, message)
                                },
                            }
                            for name, (_, message) in RULES.items()
                        ],
                    }
                },
                "columnKind": "unicodeCodePoints",
                "invocations": [invocation],
                "properties": {
                    "coverage": report["coverage"],
                    "artifact": report["artifact"],
                    "members": report["members"],
                    "declaredBytes": report["declared_bytes"],
                    "examinedBytes": report["examined_bytes"],
                    "limits": report["limits"],
                    "severityCounts": report["severity_counts"],
                },
                "results": [
                    {
                        "ruleId": row["rule"],
                        "level": levels[row["severity"]],
                        "properties": result_properties(row),
                        "message": {"text": row["message"]},
                        "locations": [{"physicalLocation": physical_location(row)}],
                    }
                    for row in report["findings"]
                ],
            }
        ],
    }
