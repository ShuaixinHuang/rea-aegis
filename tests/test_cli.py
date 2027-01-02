import base64
import json
import os
import py_compile
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipapp
import zipfile
from unittest.mock import patch
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_native_separator_forwards_flags_and_empty_arguments_verbatim(self):
        from rea_aegis.cli import main

        with patch("rea_aegis.cli.run_native") as run:
            self.assertEqual(
                main(
                    [
                        "run-native",
                        "program.aegis",
                        "--key-file",
                        "master.key",
                        "--",
                        "--key-file",
                        "",
                        "hello",
                    ]
                ),
                0,
            )
        run.assert_called_once_with(
            Path("program.aegis"), Path("master.key"), ["--key-file", "", "hello"]
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "rea_aegis", *map(str, args)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_help_can_be_piped_through_legacy_encodings(self):
        for encoding in ("cp1252", "ascii"):
            with self.subTest(encoding=encoding):
                with patch.dict(
                    os.environ, PYTHONIOENCODING=f"{encoding}:strict", LANGUAGE="C"
                ):
                    result = self.cli("--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                for command in ("rea-aegis", "audit", "harden", "verify", "--version"):
                    self.assertIn(command, result.stdout)

    def test_map_json_syntax_location_is_shared_without_showing_source(self):
        source, output = self.root / "dist", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        path = source / "assets/main.js.map"
        data = (
            '{\n  "version": 3,\n  "sourcesContent": ["privateMarker"],\n  "界": !\n}'
        )
        path.write_bytes(data.encode())
        location = {"line": 4, "column": 8}
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli("audit", source, "--format", fmt)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("privateMarker", result.stdout)
                self.assertIn("Invalid JSON at line 4, column 8", result.stdout)
                if fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["coverage"], "partial")
                    (row,) = report["findings"]
                    self.assertEqual(row["rule"], "unexamined")
                    self.assertEqual(row["json_location"], location)
                if fmt == "sarif":
                    run = json.loads(result.stdout)["runs"][0]
                    self.assertEqual(run["columnKind"], "unicodeCodePoints")
                    (row,) = run["results"]
                    self.assertEqual(row["properties"]["jsonLocation"], location)
                    self.assertEqual(
                        row["locations"][0]["physicalLocation"]["region"],
                        {"startLine": 4, "startColumn": 8, "endColumn": 8},
                    )

        for options in (("--dry-run",), ()):
            with self.subTest(options=options):
                result = self.cli(
                    "harden", source, output, "--remove-source-maps", *options
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("privateMarker", result.stderr)
                details = json.loads(result.stderr)
                self.assertIn("Invalid JSON at line 4, column 8", details["error"])
                self.assertEqual(details["path"], "assets/main.js.map")
                self.assertEqual(details["json_location"], location)
                self.assertFalse(output.exists())
                self.assertEqual(path.read_bytes(), data.encode())

    def test_http_map_prefix_enables_audit_only(self):
        source, output = self.root / "dist", self.root / "copy"
        source.mkdir()
        path = source / "site.js.map"
        candidate = "ghp_" + "x" * 36
        # The escaped newline in the JSON hides the word boundary from a byte scan.
        body = {
            "version": 3,
            "sources": ["site.ts"],
            "names": [],
            "mappings": "AAAA",
            "sourcesContent": ["// originalMarker\n" + candidate],
        }
        data = b")]}'\n" + json.dumps(body).encode()
        path.write_bytes(data)
        result = self.cli("audit", source, "--format", "json")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn(candidate, result.stdout)
        self.assertNotIn("originalMarker", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "complete")
        rows = {r["rule"]: r for r in report["findings"]}
        self.assertEqual(
            set(rows), {"source-map", "embedded-source", "credential-candidate"}
        )
        self.assertEqual(
            rows["credential-candidate"]["source_pointer"], "/sourcesContent/0"
        )
        self.assertNotIn("byte_offset", rows["credential-candidate"])

        result = self.cli("harden", source, output, "--remove-source-maps")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Cannot classify map", json.loads(result.stderr)["error"])
        self.assertFalse(output.exists())
        self.assertEqual(path.read_bytes(), data)

    def test_copy_entry_budget_counts_directories_and_omissions_but_not_receipt(self):
        source, output = self.root / "dist", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        (source / "assets/main.js").write_bytes(b"run()")
        (source / "assets/data.json").write_bytes(b"{}")
        (source / ".env").write_bytes(b"MODE=demo")
        args = ("harden", source, output, "--omit", ".env")
        for options in (("--dry-run",), ()):
            with self.subTest(options=options):
                result = self.cli(*args, "--max-entries", 3, *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertFalse(output.exists())
                error = json.loads(result.stderr)
                self.assertIn("--max-entries", error["error"])
                self.assertEqual(
                    error["entry_limit"], {"directory": "assets", "minimum_entries": 4}
                )

        preview = self.cli(*args, "--max-entries", 4, "--dry-run")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout)["removed_files"], 1)
        self.assertFalse(output.exists())
        copied = self.cli(*args, "--max-entries", 4)
        self.assertEqual(copied.returncode, 0, copied.stderr)
        pin = json.loads(copied.stdout)["receipt_sha256"]
        check = ("verify", output, "--receipt-sha256", pin)
        limited = self.cli(*check, "--max-entries", 2)
        self.assertEqual(limited.returncode, 2, limited.stderr)
        error = json.loads(limited.stderr)
        self.assertIn("Entry limit exceeded (2)", error["error"])
        self.assertEqual(
            error["entry_limit"], {"directory": "assets", "minimum_entries": 3}
        )
        verified = self.cli(*check, "--max-entries", 3)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertTrue(json.loads(verified.stdout)["receipt_pinned"])

    def test_harden_checks_receipt_spelling_against_the_input_filesystem(self):
        for kind in ("file", "directory"):
            with self.subTest(kind=kind):
                source, output = self.root / kind, self.root / f"{kind}-copy"
                source.mkdir()
                entry = source / ".REA-AEGIS.JSON"
                if kind == "file":
                    entry.write_bytes(b"original")
                else:
                    entry.mkdir()
                args = ("harden", source, output, "--remove-source-maps")
                preview = self.cli(*args, "--dry-run")
                self.assertFalse(output.exists())
                actual = self.cli(*args)
                if (source / ".rea-aegis.json").exists():
                    self.assertEqual(preview.returncode, 2, preview.stderr)
                    self.assertEqual(actual.returncode, 2, actual.stderr)
                    self.assertEqual(preview.stdout, "")
                    self.assertEqual(actual.stderr, preview.stderr)
                    error = json.loads(actual.stderr)["error"]
                    self.assertIn("reserved receipt path", error)
                    self.assertIn(".rea-aegis.json", error)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(preview.returncode, 0, preview.stderr)
                    self.assertEqual(actual.returncode, 0, actual.stderr)
                    self.assertTrue((output / ".rea-aegis.json").is_file())
                    copy = output / entry.name
                    if kind == "file":
                        self.assertEqual(copy.read_bytes(), b"original")
                    else:
                        self.assertTrue(copy.is_dir())
                self.assertTrue(entry.exists())

    def test_harden_dry_run_matches_actual_omissions_without_creating_output(self):
        source, output = self.root / "dist", self.root / "protected"
        (source / "assets").mkdir(parents=True)
        files = {
            "main.js": b"run()",
            "main.js.map": (ROOT / "examples/demo/main.js.map").read_bytes(),
            "assets/lookup.map": b"application data",
            ".env": b"MODE=demo",
        }
        for name, data in files.items():
            (source / name).write_bytes(data)
        args = (
            "harden",
            source,
            output,
            "--remove-source-maps",
            "--omit",
            "assets/lookup.map",
            "--omit",
            ".env",
            "--omit",
            ".env",
        )
        preview = self.cli(*args, "--dry-run")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(preview.stderr, "")
        self.assertFalse(output.exists())
        for name, data in files.items():
            self.assertEqual((source / name).read_bytes(), data)

        actual = self.cli(*args)
        self.assertEqual(actual.returncode, 0, actual.stderr)
        self.assertNotIn("dry_run", json.loads(actual.stdout))
        receipt = json.loads((output / ".rea-aegis.json").read_bytes())
        self.assertEqual(
            json.loads(preview.stdout),
            {
                "dry_run": True,
                "output": str(output),
                "kept_files": 1,
                "removed_files": 3,
                "removed_bytes": sum(
                    len(data) for name, data in files.items() if name != "main.js"
                ),
                "removed": [
                    {key: row[key] for key in ("path", "bytes", "reason")}
                    for row in receipt["removed"]
                ],
            },
        )

    def test_harden_dry_run_reports_policy_errors_without_a_partial_plan(self):
        source, output = self.root / "dist", self.root / "protected"
        source.mkdir()
        (source / ".env").touch()
        (source / "bad.map").write_bytes(b"lookup")
        args = ("harden", source, output, "--omit", ".env", "--remove-source-maps")
        for options in (("--omit", "missing"), ("--max-map-bytes", "2"), ()):
            with self.subTest(options=options):
                preview = self.cli(*args, *options, "--dry-run")
                actual = self.cli(*args, *options)
                self.assertEqual(preview.returncode, 2)
                self.assertEqual(preview.stdout, "")
                self.assertEqual(preview.stderr, actual.stderr)
                self.assertFalse(json.loads(preview.stderr)["ok"])
                self.assertFalse(output.exists())

    def test_real_cli_audit_harden_verify_and_tamper(self):
        source = ROOT / "examples/demo"
        report = self.cli("audit", source, "--format", "json")
        self.assertEqual(report.returncode, 1, report.stderr)
        self.assertTrue(
            any(
                r["rule"] == "embedded-source"
                for r in json.loads(report.stdout)["findings"]
            )
        )
        output = self.root / "protected"
        protected = self.cli("harden", source, output, "--remove-source-maps")
        self.assertEqual(protected.returncode, 0, protected.stderr)
        receipt_hash = json.loads(protected.stdout)["receipt_sha256"]
        checked = self.cli("verify", output, "--receipt-sha256", receipt_hash)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        after = self.cli("audit", output, "--format", "json")
        self.assertEqual(after.returncode, 0, after.stderr)
        self.assertNotIn(
            "embedded-source", [r["rule"] for r in json.loads(after.stdout)["findings"]]
        )
        self.assertIn(
            "source-map-reference",
            [r["rule"] for r in json.loads(after.stdout)["findings"]],
        )
        (output / "main.js").write_text("changed")
        self.assertEqual(self.cli("verify", output).returncode, 2)

    @unittest.skipUnless(
        shutil.which("node"), "Node.js required for the real runtime smoke test"
    )
    def test_real_node_output_before_and_after_is_identical(self):
        source = ROOT / "examples/demo"
        output = self.root / "protected"
        result = self.cli("harden", source, output, "--remove-source-maps")
        self.assertEqual(result.returncode, 0, result.stderr)

        def run(directory):
            return subprocess.run(
                [shutil.which("node"), "main.js"],
                cwd=directory,
                capture_output=True,
                check=True,
                timeout=10,
            ).stdout

        before, after = run(source), run(output)
        self.assertEqual(before, after)
        self.assertEqual(json.loads(after), {"total": 13.5})

    def test_text_report_shows_byte_offset_without_matching_value(self):
        path = self.root / "release.txt"
        marker = "-----BEGIN PRIVATE KEY-----"
        path.write_bytes(b"hi " + marker.encode())
        result = self.cli("audit", path)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('"release.txt" (byte 3)', result.stdout)
        self.assertNotIn(marker, result.stdout)

    def test_utf16_markers_reach_threshold_at_original_byte_offsets(self):
        path = self.root / "export.txt"
        header = "-----BEGIN PRIVATE KEY-----"
        token = "ghp_" + "x" * 36
        text = f"\ufeff例🚀\r\n{header}\r\nid={token}\r\n"
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                data = text.encode(encoding)
                path.write_bytes(data)
                result = self.cli(
                    "audit", path, "--fail-on", "critical", "--format", "json"
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn(header, result.stdout)
                self.assertNotIn(token, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                self.assertCountEqual(
                    [(r["rule"], r["byte_offset"]) for r in report["findings"]],
                    [
                        ("private-key", data.index(header.encode(encoding))),
                        ("credential-candidate", data.index(token.encode(encoding))),
                    ],
                )

    def test_utf16_inline_map_reports_original_directive_offsets(self):
        path = self.root / "export.js"
        header = "-----BEGIN PRIVATE KEY-----"
        data = {"version": 3, "mappings": "", "sourcesContent": [None, header]}
        payload = base64.b64encode(json.dumps(data).encode()).decode()
        prefix = "\ufeff/* 例🚀 */\r\n//"
        text = prefix + "# sourceMappingURL=data:application/json;base64," + payload
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                path.write_bytes(text.encode(encoding))
                result = self.cli(
                    "audit", path, "--fail-on", "critical", "--format", "json"
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn(header, result.stdout)
                self.assertNotIn(payload, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                rows = {row["rule"]: row for row in report["findings"]}
                self.assertEqual(
                    set(rows),
                    {
                        "source-map-reference",
                        "source-map",
                        "embedded-source",
                        "private-key",
                    },
                )
                for row in rows.values():
                    self.assertEqual(row["byte_offset"], len(prefix.encode(encoding)))
                self.assertEqual(
                    rows["private-key"]["source_pointer"], "/sourcesContent/1"
                )

    def test_inline_map_keeps_literal_asterisks_in_js_and_css(self):
        source_map = {
            "version": 3,
            "sources": ["original"],
            "names": [],
            "mappings": "AAAA",
            "sourcesContent": ["/* internalMarker */"],
        }
        # JavaScript's encodeURIComponent leaves asterisks unescaped.
        payload = quote(json.dumps(source_map), safe="*")
        annotation = f"# sourceMappingURL=data:application/json,{payload}"
        for name, text in (
            ("app.js", f"//{annotation}\n"),
            ("app.css", f"/*{annotation}*/"),
        ):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(text.encode())
                result = self.cli("audit", path, "--format", "json")
                self.assertEqual(result.returncode, 1, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                findings = {row["rule"]: row for row in report["findings"]}
                self.assertEqual(findings["embedded-source"]["byte_offset"], 2)
                self.assertNotIn("internalMarker", result.stdout)

    def test_audit_finds_sources_in_unpadded_inline_maps(self):
        path = self.root / "bundle.js"
        prefix = b"run();\n//# sourceMappingURL=data:application/json;base64,"
        data = (ROOT / "examples/demo/main.js.map").read_bytes()
        for padding in (1, 2):
            with self.subTest(padding=padding):
                # Adjust only trailing JSON whitespace to exercise both endings.
                body = data + b" " * (-(len(data) + padding) % 3)
                encoded = base64.b64encode(body)
                payload = encoded.rstrip(b"=")
                self.assertEqual(len(encoded) - len(payload), padding)
                path.write_bytes(prefix + payload)
                result = self.cli("audit", path, "--format", "json")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertNotIn("calculateTotal", result.stdout)
                self.assertNotIn(payload.decode(), result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                rows = {row["rule"]: row for row in report["findings"]}
                self.assertEqual(
                    set(rows), {"source-map-reference", "source-map", "embedded-source"}
                )
                row = rows["embedded-source"]
                self.assertEqual(row["byte_offset"], prefix.index(b"#"))
                self.assertEqual(row["source_pointer"], "/sourcesContent/0")

    def test_webpack_eval_maps_distinguish_embedded_sources_from_nosources(self):
        path = self.root / "bundle.js"
        for embedded in (True, False):
            with self.subTest(embedded=embedded):
                data = {"version": 3, "sources": ["app.js"], "mappings": "AAAA"}
                if embedded:
                    data["sourcesContent"] = ["console.log('originalMarker')"]
                payload = base64.b64encode(json.dumps(data).encode()).decode()
                # webpack serializes the module and both comments as a JS string.
                module = (
                    "console.log(1);\n"
                    "//# sourceMappingURL=data:application/json;charset=utf-8;base64,"
                    f"{payload}\n//# sourceURL=webpack-internal:///./app.js\n"
                )
                bundle = f"eval({json.dumps(module)});".encode()
                path.write_bytes(bundle)
                result = self.cli("audit", path, "--format", "json")
                self.assertEqual(result.returncode, int(embedded), result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                offsets = {
                    row["rule"]: row["byte_offset"] for row in report["findings"]
                }
                at = bundle.index(b"# sourceMappingURL")
                expected = {"source-map-reference": at, "source-map": at}
                if embedded:
                    expected["embedded-source"] = at
                self.assertEqual(offsets, expected)
                self.assertNotIn("originalMarker", result.stdout)
                self.assertNotIn(payload, result.stdout)

    def test_embedded_source_counts_and_first_locations_in_all_reports(self):
        leaf = {
            "version": 3,
            "mappings": "",
            "sources": ["skip.ts", "empty.ts", "hidden.ts"],
            "sourcesContent": [None, "", "originalMarker"],
        }
        section = {"offset": {"line": 0, "column": 0}, "map": leaf}
        indexed = {"version": 3, "sections": [section]}
        (self.root / "site.map").write_bytes(json.dumps(indexed).encode())

        def inline(data):
            payload = base64.b64encode(json.dumps(data).encode())
            return (
                b"//# sourceMappingURL=data:application/json;base64," + payload + b"\n"
            )

        prefix = inline({"version": 3, "mappings": ""})
        (self.root / "app.js").write_bytes(prefix + inline(indexed) + inline(leaf))
        pointer = "/sections/0/map/sourcesContent/2"
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli("audit", self.root, "--format", fmt)
                self.assertEqual(result.returncode, 1, result.stderr)
                for value in ("hidden.ts", "originalMarker"):
                    self.assertNotIn(value, result.stdout + result.stderr)
                if fmt == "text":
                    self.assertIn("1 nonempty sourcesContent entry", result.stdout)
                    self.assertIn("2 nonempty sourcesContent entries", result.stdout)
                    self.assertEqual(result.stdout.count(pointer), 2)
                    self.assertIn(f"(byte {len(prefix) + 2})", result.stdout)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["severity_counts"]["high"], 2)
                    rows = {
                        r["path"]: r
                        for r in report["findings"]
                        if r["rule"] == "embedded-source"
                    }
                    self.assertEqual(rows["site.map"]["embedded_source_count"], 1)
                    self.assertNotIn("byte_offset", rows["site.map"])
                    self.assertEqual(rows["app.js"]["embedded_source_count"], 2)
                    self.assertEqual(rows["app.js"]["byte_offset"], len(prefix) + 2)
                    for row in rows.values():
                        self.assertEqual(row["source_pointer"], pointer)
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    rows = [
                        r for r in run["results"] if r["ruleId"] == "embedded-source"
                    ]
                    self.assertCountEqual(
                        [r["properties"]["embeddedSourceCount"] for r in rows], [1, 2]
                    )
                    for row in rows:
                        self.assertEqual(row["properties"]["sourcePointer"], pointer)
                        location = row["locations"][0]["physicalLocation"]
                        if location["artifactLocation"]["uri"] == "app.js":
                            self.assertEqual(
                                location["region"]["byteOffset"], len(prefix) + 2
                            )
                        else:
                            self.assertNotIn("region", location)

    def test_sensitive_markers_only_in_inline_sources_reach_the_ci_threshold(self):
        path = self.root / "app.js"
        header = "-----BEGIN PRIVATE KEY-----"
        candidate = "ghp_" + "z" * 36
        pointers = {
            "private-key": "/sourcesContent/1",
            "credential-candidate": "/sourcesContent/2",
        }
        data = {
            "version": 3,
            "sources": ["entry.js", "private-a.js", "private-b.js"],
            "sourcesContent": ["console.log(7)", f"// {header}", f"// {candidate}"],
            "names": [],
            "mappings": "AAAA",
        }
        payload = base64.b64encode(json.dumps(data).encode()).decode()
        prefix = b"console.log(7);\n//"
        path.write_bytes(
            prefix
            + b"# sourceMappingURL=data:application/json;base64,"
            + payload.encode()
        )
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit", path, "--format", fmt, "--fail-on", "critical"
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                for value in (
                    header,
                    candidate,
                    payload,
                    "console.log",
                    *data["sources"],
                ):
                    self.assertNotIn(value, result.stdout + result.stderr)
                if fmt == "text":
                    self.assertIn("CRITICAL private-key", result.stdout)
                    self.assertIn("credential-candidate", result.stdout)
                    for rule, pointer in pointers.items():
                        line = next(
                            line for line in result.stdout.splitlines() if rule in line
                        )
                        self.assertIn(f"(byte {len(prefix)})", line)
                        self.assertIn(pointer, line)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["coverage"], "complete")
                    self.assertEqual(report["severity_counts"]["critical"], 1)
                    self.assertEqual(report["severity_counts"]["high"], 2)
                    rows = {r["rule"]: r for r in report["findings"]}
                    for rule, pointer in pointers.items():
                        self.assertEqual(rows[rule]["byte_offset"], len(prefix))
                        self.assertEqual(rows[rule]["source_pointer"], pointer)
                        self.assertIn("inline source map", rows[rule]["message"])
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    rows = {r["ruleId"]: r for r in run["results"]}
                    for rule, pointer in pointers.items():
                        row = rows[rule]
                        self.assertEqual(row["properties"]["sourcePointer"], pointer)
                        self.assertIs(
                            row["properties"]["meetsThreshold"], rule == "private-key"
                        )
                        location = row["locations"][0]["physicalLocation"]
                        self.assertEqual(location["region"]["byteOffset"], len(prefix))

    def test_decoded_map_markers_use_source_pointers_without_leaking_values(self):
        path = self.root / "bundle.js.map"
        candidate = "ghp_" + "x" * 36
        header = "-----BEGIN PRIVATE KEY-----"
        data = {
            "version": 3,
            "mappings": "",
            "sources": ["omitted.js", "first.js", "second.js"],
            "sourcesContent": [None, f"/*\n{candidate}\n*/", header],
        }
        # An escaped newline leaves a literal 'n' before the candidate in JSON.
        path.write_bytes(json.dumps(data).replace("BEGIN", r"\u0042EGIN").encode())
        pointers = {
            "credential-candidate": "/sourcesContent/1",
            "private-key": "/sourcesContent/2",
        }
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit", path, "--format", fmt, "--fail-on", "critical"
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                for value in (candidate, "PRIVATE KEY", "first.js", "second.js"):
                    self.assertNotIn(value, result.stdout + result.stderr)
                if fmt == "text":
                    for pointer in pointers.values():
                        self.assertIn(pointer, result.stdout)
                    self.assertNotIn("(byte ", result.stdout)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["coverage"], "complete")
                    rows = {r["rule"]: r for r in report["findings"]}
                    for rule, pointer in pointers.items():
                        self.assertEqual(rows[rule]["source_pointer"], pointer)
                        self.assertNotIn("byte_offset", rows[rule])
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    rows = {r["ruleId"]: r for r in run["results"]}
                    for rule, pointer in pointers.items():
                        row = rows[rule]
                        self.assertEqual(row["properties"]["sourcePointer"], pointer)
                        self.assertIs(
                            row["properties"]["meetsThreshold"], rule == "private-key"
                        )
                        self.assertNotIn(
                            "region", row["locations"][0]["physicalLocation"]
                        )

    def test_web_archive_exposes_sources_and_ear_reports_unread_modules(self):
        web = self.root / "portal.war"
        with zipfile.ZipFile(web, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("WEB-INF/web.xml", b"<web-app/>")
            archive.write(ROOT / "examples/demo/main.js.map", "assets/main.js.map")

        result = self.cli("audit", web, "--format", "json")
        self.assertEqual(result.returncode, 1, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(report["members"], 2)
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("source-map", "zip[1]/assets/main.js.map"),
                ("embedded-source", "zip[1]/assets/main.js.map"),
            ],
        )

        suite = self.root / "suite.ear"
        with zipfile.ZipFile(suite, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("META-INF/application.xml", b"<application/>")
            archive.write(web, "portal.WAR")
            archive.writestr("lib/shared.jar", b"opaque")
            archive.writestr("config/.env.production", b"MODE=demo")

        result = self.cli("audit", suite, "--format", "json")
        self.assertEqual(result.returncode, 2, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 4)
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("nested-archive", "zip[1]/portal.WAR"),
                ("nested-archive", "zip[2]/lib/shared.jar"),
                ("environment-file", "zip[3]/config/.env.production"),
            ],
        )

    def test_android_library_inspects_assets_but_keeps_nested_jar_partial(self):
        classes = self.root / "classes.jar"
        with zipfile.ZipFile(classes, "w") as jar:
            jar.writestr("demo/Widget.class", b"synthetic")
        package = self.root / "widget.aar"
        with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("AndroidManifest.xml", b"<manifest/>")
            archive.write(classes, "classes.jar")
            archive.write(ROOT / "examples/demo/main.js.map", "assets/main.js.map")

        result = self.cli("audit", package, "--format", "json")
        self.assertEqual(result.returncode, 2, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 3)
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("nested-archive", "zip[1]/classes.jar"),
                ("source-map", "zip[2]/assets/main.js.map"),
                ("embedded-source", "zip[2]/assets/main.js.map"),
            ],
        )
        limited = self.cli("audit", package, "--format", "json", "--max-entries", 2)
        self.assertEqual(limited.returncode, 2, limited.stdout)
        report = json.loads(limited.stdout)
        self.assertEqual(report["members"], 0)
        self.assertEqual(report["exceeded_limits"], {"files": 3})

        package.write_bytes(b"invalid archive")
        broken = self.cli("audit", package, "--format", "json")
        self.assertEqual(broken.returncode, 2, broken.stdout)
        self.assertTrue(json.loads(broken.stdout)["errors"])

    def test_windows_app_package_exposes_sources_and_bundle_stays_partial(self):
        package = self.root / "Demo.MSIX"
        bundle = self.root / "Demo.msixbundle"

        def make_package(path, manifest, name, payload):
            # Exercise ZIP64 member metadata without a multi-gigabyte fixture.
            with (
                patch.object(zipfile, "ZIP64_LIMIT", 0),
                zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive,
            ):
                archive.writestr(manifest, b"<Package/>")
                archive.write(payload, name)
            # MakeAppx fills every classic disk, count and size/offset field.
            data = bytearray(path.read_bytes())
            data[-18:-2] = b"\xff" * 16
            path.write_bytes(data)

        make_package(
            package,
            "AppxManifest.xml",
            "Assets/main.js.map",
            ROOT / "examples/demo/main.js.map",
        )
        make_package(
            bundle, "AppxMetadata/AppxBundleManifest.xml", package.name, package
        )
        result = self.cli("audit", package, "--format", "json")
        self.assertEqual(result.returncode, 1, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(report["members"], 2)
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("source-map", "zip[1]/Assets/main.js.map"),
                ("embedded-source", "zip[1]/Assets/main.js.map"),
            ],
        )
        result = self.cli("audit", bundle, "--format", "json")
        self.assertEqual(result.returncode, 2, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [("nested-archive", "zip[1]/Demo.MSIX")],
        )

    def test_nuget_symbols_report_pdb_and_respect_zip_limits(self):
        package = self.root / "Example.1.0.0.snupkg"
        with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Example.nuspec", b"<package/>")
            archive.writestr("lib/net8.0/Example.pdb", b"synthetic-symbol-data")

        result = self.cli("audit", package, "--format", "json", "--fail-on", "medium")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn("synthetic-symbol-data", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(report["members"], 2)
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [("debug-sidecar", "zip[1]/lib/net8.0/Example.pdb")],
        )
        limited = self.cli("audit", package, "--format", "json", "--max-entries", "1")
        self.assertEqual(limited.returncode, 2, limited.stdout)
        report = json.loads(limited.stdout)
        self.assertEqual(report["members"], 0)
        self.assertEqual(report["exceeded_limits"], {"files": 2})

        package.write_bytes(b"invalid archive")
        broken = self.cli("audit", package, "--format", "json")
        self.assertEqual(broken.returncode, 2, broken.stdout)
        self.assertEqual(json.loads(broken.stdout)["coverage"], "partial")

    def test_firefox_extension_keeps_zip_findings_and_limits(self):
        package = self.root / "demo.xpi"
        with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                "manifest.json", '{"manifest_version":3,"name":"Demo","version":"1.0"}'
            )
            for name in ("main.js", "main.js.map"):
                archive.write(ROOT / "examples" / "demo" / name, name)
        zipped = package.with_suffix(".zip")
        zipped.write_bytes(package.read_bytes())

        reports = []
        for path in (package, zipped):
            result = self.cli("audit", path, "--format", "json")
            self.assertEqual(result.returncode, 1, result.stdout)
            report = json.loads(result.stdout)
            self.assertEqual(report.pop("artifact"), str(path))
            self.assertEqual(report["members"], 3)
            self.assertIn(
                ("embedded-source", "zip[2]/main.js.map"),
                [(row["rule"], row["path"]) for row in report["findings"]],
            )
            reports.append(report)
        self.assertEqual(reports[0], reports[1])

        limited = self.cli("audit", package, "--max-archive-bytes", "1")
        self.assertEqual(limited.returncode, 2, limited.stdout)
        self.assertIn("members=0", limited.stdout)
        package.write_bytes(b"not a zip")
        self.assertEqual(self.cli("audit", package).returncode, 2)

    def test_copied_zipapp_with_added_or_longer_interpreter_keeps_findings(self):
        source = self.root / "src"
        source.mkdir()
        (source / "__main__.py").write_bytes(b"raise SystemExit(99)\n")
        (source / ".env").write_bytes(b"MODE=example\n")
        for name, previous, compressed in (
            ("copy.pyz", None, True),
            ("copy.PYZW", "/usr/bin/python3", False),
        ):
            with self.subTest(name=name):
                original = self.root / "original.pyz"
                copied = self.root / name
                zipapp.create_archive(
                    source, original, interpreter=previous, compressed=compressed
                )
                zipapp.create_archive(
                    original, copied, interpreter="/usr/bin/env python3"
                )
                reports = []
                for path in (original, copied):
                    result = self.cli("audit", path, "--format", "json")
                    self.assertEqual(result.returncode, 1, result.stdout)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["coverage"], "complete")
                    self.assertEqual(report["members"], 2)
                    self.assertEqual(report.pop("artifact"), str(path))
                    reports.append(report)
                self.assertEqual(reports[0], reports[1])

    def test_shorter_or_removed_zipapp_interpreter_retains_partial_findings(self):
        source = self.root / "src"
        source.mkdir()
        (source / "__main__.py").write_bytes(b"raise SystemExit(99)\n")
        (source / ".env").write_bytes(b"MODE=example\n")
        original = self.root / "original.pyz"
        for name, interpreter, compressed in (
            ("short.pyz", "python", True),
            ("removed.PYZW", None, False),
        ):
            with self.subTest(name=name):
                copied = self.root / name
                zipapp.create_archive(
                    source,
                    original,
                    interpreter="/usr/bin/env python3",
                    compressed=compressed,
                )
                zipapp.create_archive(original, copied, interpreter=interpreter)
                delta = original.stat().st_size - copied.stat().st_size
                result = self.cli("audit", copied, "--format", "json")
                self.assertEqual(result.returncode, 2, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "partial")
                self.assertEqual(report["members"], 2)
                self.assertIn(f"{delta} bytes earlier", report["errors"][0])
                self.assertIn("Rebuild", report["errors"][0])
                self.assertCountEqual(
                    [row["rule"] for row in report["findings"]],
                    ["environment-file", "source-attachment"],
                )
                self.assertEqual(report["examined_bytes"], report["declared_bytes"])

    def test_zipapp_reports_packaged_environment_and_python_source(self):
        source = self.root / "app"
        source.mkdir()
        main = b'print("hello")\n'
        config = b"HOST=localhost\n"
        (source / "__main__.py").write_bytes(main)
        (source / ".env").write_bytes(config)
        for name, compressed, interpreter in (
            ("app.pyz", True, None),
            ("app.PYZW", False, "/usr/bin/env python3"),
        ):
            with self.subTest(name=name):
                app = self.root / name
                zipapp.create_archive(
                    source, app, interpreter=interpreter, compressed=compressed
                )
                with zipfile.ZipFile(app) as archive:
                    names = archive.namelist()
                result = self.cli("audit", app, "--format", "json")
                self.assertEqual(result.returncode, 1, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "complete")
                self.assertEqual(report["members"], 2)
                self.assertEqual(report["examined_bytes"], len(main) + len(config))
                self.assertCountEqual(
                    [(row["rule"], row["path"]) for row in report["findings"]],
                    [
                        ("environment-file", f"zip[{names.index('.env')}]/.env"),
                        (
                            "source-attachment",
                            f"zip[{names.index('__main__.py')}]/__main__.py",
                        ),
                    ],
                )

    def test_windows_zip_paths_expose_environment_and_debug_files_on_every_host(self):
        path = self.root / "release.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name in (
                r"config\.env.production",
                r"Widget.dSYM\Contents/Resources\DWARF\Widget",
                r"config\.env.example",
                "Widget.dSYM\\",
            ):
                # ZipInfo's constructor converts backslashes on Windows.
                entry = zipfile.ZipInfo()
                entry.filename = name
                archive.writestr(entry, b"" if name.endswith("\\") else b"demo")
        result = self.cli("audit", path, "--format", "json")
        self.assertEqual(result.returncode, 1, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(report["members"], 4)
        self.assertEqual(report["examined_bytes"], 12)
        self.assertEqual(
            [(row["rule"], row["path"]) for row in report["findings"]],
            [
                ("environment-file", "zip[0]/config/.env.production"),
                ("debug-sidecar", "zip[1]/Widget.dSYM/Contents/Resources/DWARF/Widget"),
            ],
        )

    def test_unread_archive_names_keep_encrypted_zip_findings_in_sarif(self):
        path = self.root / "release.zip"
        marker = b"-----BEGIN PRIVATE KEY-----"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("config/.env", marker)
            archive.writestr("app.js", b"abc")
        # Synthetic encryption flags on the first entry. Its bytes must stay unread.
        data = bytearray(path.read_bytes())
        data[6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1
        path.write_bytes(data)
        result = self.cli("audit", path, "--format", "sarif", "--max-total-bytes", "3")
        self.assertEqual(result.returncode, 2, result.stdout)
        run = json.loads(result.stdout)["runs"][0]
        self.assertEqual(run["properties"]["coverage"], "partial")
        self.assertEqual(run["properties"]["examinedBytes"], 3)
        self.assertEqual(run["properties"]["declaredBytes"], len(marker) + 3)
        self.assertEqual(run["invocations"][0]["exitCode"], 2)
        rows = {row["ruleId"]: row for row in run["results"]}
        self.assertEqual(set(rows), {"unexamined", "environment-file"})
        env = rows["environment-file"]
        self.assertEqual(
            env["properties"], {"severity": "high", "meetsThreshold": True}
        )
        rules = {row["id"]: row for row in run["tool"]["driver"]["rules"]}
        summary = rules["environment-file"]["shortDescription"]["text"]
        self.assertIn("Filename", summary)
        self.assertEqual(env["message"]["text"], f"{summary} Contents were not read.")
        location = env["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "zip%5B0%5D/config/.env")
        self.assertNotIn("region", location)
        self.assertNotIn("BEGIN PRIVATE KEY", result.stdout)

    def test_unsupported_zip_method_keeps_later_findings_in_all_reports(self):
        path = self.root / "mixed.zip"
        config = b"-----BEGIN PRIVATE KEY-----"
        mapping = (
            b'{"version":3,"mappings":"","sourcesContent":["onlySyntheticSource"]}'
        )
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("config/.env", config)
            archive.writestr("app.js.map", mapping, zipfile.ZIP_DEFLATED)
        # A synthetic unknown method in both headers works on every Python version.
        data = bytearray(path.read_bytes())
        struct.pack_into("<H", data, 8, 65534)
        struct.pack_into("<H", data, data.index(b"PK\x01\x02") + 10, 65534)
        path.write_bytes(data)

        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit", path, "--format", fmt, "--max-total-bytes", len(mapping)
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("onlySyntheticSource", result.stdout)
                self.assertIn("compression method 65534", result.stdout)
                self.assertIn("zip[0]/config/.env", result.stdout)
                if fmt == "text":
                    self.assertIn("coverage=partial", result.stdout)
                    self.assertIn("environment-file", result.stdout)
                    self.assertIn("embedded-source", result.stdout)
                    self.assertIn("zip[1]/app.js.map", result.stdout)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["members"], 2)
                    self.assertEqual(
                        report["declared_bytes"], len(config) + len(mapping)
                    )
                    self.assertEqual(report["examined_bytes"], len(mapping))
                    self.assertIn("zip[0]/config/.env", report["errors"][0])
                    self.assertEqual(
                        [(row["path"], row["rule"]) for row in report["findings"]],
                        [
                            ("zip[0]/config/.env", "unexamined"),
                            ("zip[0]/config/.env", "environment-file"),
                            ("zip[1]/app.js.map", "source-map"),
                            ("zip[1]/app.js.map", "embedded-source"),
                        ],
                    )
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    invocation = run["invocations"][0]
                    self.assertFalse(invocation["executionSuccessful"])
                    self.assertEqual(invocation["exitCode"], 2)
                    (error,) = invocation["toolExecutionNotifications"]
                    self.assertIn("zip[0]/config/.env", error["message"]["text"])
                    rows = {row["ruleId"]: row for row in run["results"]}
                    self.assertTrue(
                        rows["embedded-source"]["properties"]["meetsThreshold"]
                    )
                    unread = rows["unexamined"]["properties"]
                    self.assertEqual(unread["examinedBytes"], 0)
                    self.assertEqual(unread["declaredBytes"], len(config))
                    self.assertNotIn("limitedBy", unread)

    def test_bad_zip_crc_preserves_later_map_within_budget_in_all_reports(self):
        path = self.root / "release.zip"
        config = b"-----BEGIN PRIVATE KEY-----"
        mapping = b'{"version":3,"mappings":"","sourcesContent":["syntheticSource"]}'
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("config/.env", config)
            archive.writestr("app.js.map", mapping)
        # Change the first entry's recorded CRC without disturbing either stream.
        data = bytearray(path.read_bytes())
        data[data.index(b"PK\x01\x02") + 16] ^= 1
        path.write_bytes(data)
        with zipfile.ZipFile(path) as archive:
            self.assertEqual(archive.testzip(), "config/.env")
            self.assertEqual(archive.read("app.js.map"), mapping)

        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit",
                    path,
                    "--format",
                    fmt,
                    "--max-total-bytes",
                    len(config) + len(mapping),
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("syntheticSource", result.stdout)
                self.assertNotIn("BEGIN PRIVATE KEY", result.stdout)
                self.assertIn("zip[0]/config/.env", result.stdout)
                if fmt == "text":
                    self.assertIn("environment-file", result.stdout)
                    self.assertIn("embedded-source", result.stdout)
                    self.assertNotIn("private-key", result.stdout)
                    self.assertIn("coverage=partial", result.stdout)
                    self.assertIn(f"Reserved {len(config)} bytes", result.stdout)
                    self.assertIn("zip[1]/app.js.map", result.stdout)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["members"], 2)
                    self.assertEqual(
                        report["declared_bytes"], len(config) + len(mapping)
                    )
                    self.assertEqual(report["examined_bytes"], len(mapping))
                    self.assertEqual(
                        [row["rule"] for row in report["findings"]],
                        [
                            "unexamined",
                            "environment-file",
                            "source-map",
                            "embedded-source",
                        ],
                    )
                    self.assertEqual(
                        report["findings"][0]["reserved_bytes"], len(config)
                    )
                    self.assertEqual(
                        report["findings"][-1]["path"], "zip[1]/app.js.map"
                    )
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    rows = {r["ruleId"]: r for r in run["results"]}
                    self.assertIn("environment-file", rows)
                    self.assertNotIn("private-key", rows)
                    self.assertTrue(
                        rows["embedded-source"]["properties"]["meetsThreshold"]
                    )
                    self.assertEqual(
                        rows["unexamined"]["properties"]["reservedBytes"], len(config)
                    )
                    self.assertEqual(run["properties"]["examinedBytes"], len(mapping))
                    self.assertFalse(run["invocations"][0]["executionSuccessful"])

    @unittest.skipUnless(hasattr(zipfile, "ZIP_ZSTANDARD"), "ZIP Zstandard support")
    def test_damaged_zstandard_member_keeps_earlier_findings_in_all_reports(self):
        try:
            from compression.zstd import ZstdError
        except ImportError:
            self.skipTest("Optional compression.zstd module unavailable")

        path = self.root / "build.zip"
        config = b"HOST=demo\n"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(".env", config)
            archive.writestr("app.js", b"console.log(42)", zipfile.ZIP_ZSTANDARD)
            info = archive.getinfo("app.js")
        valid = self.cli("audit", path, "--format", "json")
        self.assertEqual(valid.returncode, 1, valid.stderr)
        self.assertEqual(json.loads(valid.stdout)["coverage"], "complete")

        # Damage the frame, leaving both ZIP headers and the first member intact.
        data = bytearray(path.read_bytes())
        name, extra = struct.unpack_from("<HH", data, info.header_offset + 26)
        data[info.header_offset + 30 + name + extra] ^= 1
        path.write_bytes(data)
        with zipfile.ZipFile(path) as archive:
            with self.assertRaises((ZstdError, zipfile.BadZipFile)):
                archive.read("app.js")

        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli("audit", path, "--format", fmt)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stderr, "")
                self.assertIn("environment-file", result.stdout)
                self.assertNotIn("HOST=demo", result.stdout)
                if fmt == "text":
                    self.assertIn("coverage=partial", result.stdout)
                    self.assertIn("zip[1]/app.js", result.stdout)
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["coverage"], "partial")
                    self.assertEqual(report["members"], 2)
                    self.assertEqual(report["examined_bytes"], len(config))
                    self.assertEqual(
                        report["findings"][-1]["reserved_bytes"],
                        len(b"console.log(42)"),
                    )
                    self.assertIn("zip[1]/app.js", report["errors"][0])
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    self.assertEqual(run["results"][0]["ruleId"], "environment-file")
                    invocation = run["invocations"][0]
                    self.assertFalse(invocation["executionSuccessful"])
                    self.assertEqual(invocation["exitCode"], 2)
                    error = invocation["toolExecutionNotifications"][0]
                    self.assertIn("zip[1]/app.js", error["message"]["text"])

    def test_precompressed_assets_keep_an_otherwise_clean_release_partial(self):
        script = self.root / "bundle.js"
        script.write_bytes(b"console.log(42);\n" * 32)
        self.assertEqual(self.cli("audit", self.root).returncode, 0)

        # Node 22 zlib.brotliCompressSync and zstdCompressSync on the script.
        sidecars = {
            "bundle.js.br": "1b1f02f8c529e71195042d3bc2e5dbab10020b045ebc24fb7ed96800",
            "bundle.js.zst": "28b52ffd602001c5000088636f6e736f6c652e6c6f67283432293b0a010019503597",
        }
        for name, encoded in sidecars.items():
            path = self.root / name
            path.write_bytes(bytes.fromhex(encoded))
            result = self.cli("audit", path, "--fail-on", "critical")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("nested-archive", result.stdout)
            self.assertIn("Decompressed content was not inspected", result.stdout)

        result = self.cli("audit", self.root, "--format", "json")
        self.assertEqual(result.returncode, 2, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 3)
        self.assertEqual(
            report["examined_bytes"], sum(p.stat().st_size for p in self.root.iterdir())
        )
        self.assertCountEqual(
            [(row["rule"], row["path"]) for row in report["findings"]],
            [("nested-archive", name) for name in sidecars],
        )

    def test_tgz_is_incomplete_standalone_and_inside_zip(self):
        source = self.root / "index.js"
        source.write_bytes(b"module.exports = 42;")
        package = self.root / "demo-1.0.0.tgz"
        with tarfile.open(package, "w:gz") as archive:
            archive.add(source, arcname="package/index.js")
        release = self.root / "release.zip"
        with zipfile.ZipFile(release, "w") as archive:
            archive.write(package, "packages/DEMO.TGZ")

        for path, label in (
            (package, package.name),
            (release, "zip[0]/packages/DEMO.TGZ"),
        ):
            with self.subTest(path=path):
                result = self.cli("audit", path, "--format", "json")
                self.assertEqual(result.returncode, 2, result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"], "partial")
                self.assertEqual(report["members"], 1)
                self.assertEqual(report["examined_bytes"], package.stat().st_size)
                self.assertEqual(
                    [(row["rule"], row["path"]) for row in report["findings"]],
                    [("nested-archive", label)],
                )

    def test_cli_can_lower_archive_and_entry_limits(self):
        archive = self.root / "release.zip"
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("a.txt", "a")
            zipped.writestr("b.txt", "b")
        # Each central-directory record has a 46-byte header and a 5-byte name.
        width = 2 * (46 + 5)
        for flag, report_key, observed in (
            ("--max-entries", "files", 2),
            ("--max-archive-bytes", "archive_bytes", archive.stat().st_size),
            ("--max-header-bytes", "header_bytes", width),
        ):
            result = self.cli("audit", archive, "--format", "json", flag, "1")
            self.assertEqual(result.returncode, 2, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["limits"][report_key], 1)
            self.assertEqual(report["exceeded_limits"], {report_key: observed})
            self.assertIn(flag, report["errors"][0])
            self.assertEqual(report["coverage"], "partial")
        result = self.cli(
            "audit",
            archive,
            "--format",
            "json",
            "--max-entries",
            2,
            "--max-header-bytes",
            width,
            "--max-archive-bytes",
            archive.stat().st_size,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["members"], 2)
        self.assertNotIn("exceeded_limits", report)

    def test_entry_limit_locates_stopped_directory_without_claiming_a_total(self):
        (self.root / ".env").write_bytes(b"demo")
        folder = self.root / "app" / "static"
        folder.mkdir(parents=True)
        for name in ("one", "two", "three"):
            (folder / name).touch()
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit", self.root, "--max-entries", 3, "--format", fmt
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("--max-entries", result.stdout)
                self.assertIn("app/static", result.stdout)
                self.assertIn("at least 4 entries", result.stdout)
                self.assertIn("environment-file", result.stdout)
                if fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["members"], 3)
                    self.assertEqual(report["examined_bytes"], 4)
                    self.assertEqual(report["limits"]["files"], 3)
                    self.assertEqual(
                        report["entry_limit"],
                        {"directory": "app/static", "minimum_entries": 4},
                    )
                elif fmt == "sarif":
                    run = json.loads(result.stdout)["runs"][0]
                    invocation = run["invocations"][0]
                    self.assertFalse(invocation["executionSuccessful"])
                    self.assertEqual(invocation["exitCode"], 2)
                    self.assertEqual(
                        invocation["properties"]["entryLimit"],
                        {"directory": "app/static", "minimumEntries": 4},
                    )
        retry = self.cli("audit", self.root, "--max-entries", 6, "--format", "json")
        self.assertEqual(retry.returncode, 1, retry.stderr)
        self.assertNotIn("entry_limit", json.loads(retry.stdout))

    def test_zip_directory_reports_both_exceeded_limits_before_reading_members(self):
        path = self.root / "dist.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("a.txt", "one")
            archive.writestr("b.txt", "two")
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli(
                    "audit",
                    path,
                    "--format",
                    fmt,
                    "--max-entries",
                    1,
                    "--max-header-bytes",
                    101,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                if fmt == "text":
                    self.assertIn("members=0", result.stdout)
                    self.assertIn("examined_bytes=0/0", result.stdout)
                    message = result.stdout
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(
                        report["exceeded_limits"], {"files": 2, "header_bytes": 102}
                    )
                    self.assertEqual(report["findings"], [])
                    (message,) = report["errors"]
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    (invocation,) = run["invocations"]
                    self.assertFalse(invocation["executionSuccessful"])
                    self.assertEqual(invocation["properties"]["failOn"], "high")
                    self.assertEqual(
                        invocation["properties"]["exceededLimits"],
                        {"files": 2, "header_bytes": 102},
                    )
                    message = invocation["toolExecutionNotifications"][0]["message"][
                        "text"
                    ]
                self.assertIn("--max-entries 1", message)
                self.assertIn("--max-header-bytes 101", message)
                self.assertIn("2 entries", message)
                self.assertIn("102 bytes", message)
                self.assertNotIn("--max-archive-bytes", message)

    def test_audit_reports_record_threshold_and_exit_code(self):
        path = self.root / ".env"
        path.write_bytes(b"HOST=localhost")
        for options, threshold, code in (
            ([], "high", 1),
            (["--fail-on", "critical"], "critical", 0),
            (["--max-file-bytes", "0"], "high", 2),
        ):
            for fmt in ("text", "json", "sarif"):
                with self.subTest(options=options, fmt=fmt):
                    result = self.cli("audit", path, "--format", fmt, *options)
                    self.assertEqual(result.returncode, code, result.stderr)
                    if fmt == "text":
                        self.assertIn(f"fail_on={threshold}", result.stdout)
                        self.assertIn(f"exit_code={code}", result.stdout)
                    elif fmt == "json":
                        report = json.loads(result.stdout)
                        self.assertEqual(report["fail_on"], threshold)
                        self.assertEqual(report["exit_code"], code)
                        self.assertEqual(report["severity_counts"]["high"], 1)
                    else:
                        run = json.loads(result.stdout)["runs"][0]
                        invocation = run["invocations"][0]
                        self.assertEqual(invocation["properties"]["failOn"], threshold)
                        self.assertEqual(invocation["exitCode"], code)
                        self.assertIs(invocation["executionSuccessful"], code != 2)

    def test_sarif_identifies_which_error_reaches_the_cli_threshold(self):
        (self.root / ".env").write_bytes(b"HOST=localhost")
        (self.root / "marker.txt").write_bytes(b"-----BEGIN PRIVATE KEY-----")
        result = self.cli(
            "audit", self.root, "--format", "sarif", "--fail-on", "critical"
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("BEGIN PRIVATE KEY", result.stdout)
        run = json.loads(result.stdout)["runs"][0]
        rows = {row["ruleId"]: row for row in run["results"]}
        self.assertEqual(rows["environment-file"]["level"], "error")
        self.assertEqual(rows["private-key"]["level"], "error")
        self.assertEqual(rows["environment-file"]["properties"]["severity"], "high")
        self.assertEqual(rows["private-key"]["properties"]["severity"], "critical")
        self.assertIs(rows["environment-file"]["properties"]["meetsThreshold"], False)
        self.assertIs(rows["private-key"]["properties"]["meetsThreshold"], True)

    def test_sarif_keeps_threshold_matches_when_coverage_is_partial(self):
        (self.root / "app.py").write_bytes(b"print(1)")
        (self.root / "app.pdb").touch()
        result = self.cli(
            "audit",
            self.root,
            "--format",
            "sarif",
            "--fail-on",
            "low",
            "--max-file-bytes",
            "0",
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        run = json.loads(result.stdout)["runs"][0]
        rows = {row["ruleId"]: row for row in run["results"]}
        self.assertEqual(rows["unexamined"]["level"], "note")
        self.assertEqual(rows["source-attachment"]["level"], "note")
        self.assertEqual(rows["unexamined"]["properties"]["severity"], "note")
        self.assertEqual(rows["source-attachment"]["properties"]["severity"], "low")
        self.assertIs(rows["unexamined"]["properties"]["meetsThreshold"], False)
        self.assertIs(rows["source-attachment"]["properties"]["meetsThreshold"], True)
        self.assertIs(rows["debug-sidecar"]["properties"]["meetsThreshold"], True)

    def test_truncated_members_report_the_limiting_budgets_in_all_formats(self):
        for name in ("a.js", "b.js", "c.js"):
            (self.root / name).write_bytes(b"123456")
        options = ("--max-file-bytes", "4", "--max-total-bytes", "8")
        expected = [
            (4, ["file_bytes"]),
            (4, ["file_bytes", "total_bytes"]),
            (0, ["total_bytes"]),
        ]
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                result = self.cli("audit", self.root, *options, "--format", fmt)
                self.assertEqual(result.returncode, 2, result.stderr)
                if fmt == "text":
                    rows = result.stdout.splitlines()[1:]
                    self.assertEqual(len(rows), 3)
                    for line, (read, limits) in zip(rows, expected):
                        self.assertIn(f"Only {read} of 6 bytes", line)
                        self.assertEqual(
                            "--max-file-bytes" in line, "file_bytes" in limits
                        )
                        self.assertEqual(
                            "--max-total-bytes" in line, "total_bytes" in limits
                        )
                elif fmt == "json":
                    report = json.loads(result.stdout)
                    self.assertEqual(report["examined_bytes"], 8)
                    self.assertEqual(report["declared_bytes"], 18)
                    rows = report["findings"]
                    self.assertEqual(
                        [(r["examined_bytes"], r["limited_by"]) for r in rows], expected
                    )
                    self.assertEqual([r["declared_bytes"] for r in rows], [6, 6, 6])
                else:
                    run = json.loads(result.stdout)["runs"][0]
                    rows = [r["properties"] for r in run["results"]]
                    self.assertEqual(
                        [(r["examinedBytes"], r["limitedBy"]) for r in rows], expected
                    )
                    self.assertEqual([r["declaredBytes"] for r in rows], [6, 6, 6])

    def test_incomplete_is_distinct_from_no_high_findings(self):
        path = self.root / "file"
        path.write_bytes(b"a" * 10)
        result = self.cli("audit", path, "--max-file-bytes", "1", "--format", "sarif")
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertFalse(report["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_audit_passes_all_configured_budgets_to_the_report(self):
        result = self.cli(
            "audit",
            ROOT / "examples/demo",
            "--format",
            "json",
            "--max-entries",
            "2",
            "--max-file-bytes",
            "0",
            "--max-total-bytes",
            "0",
            "--max-archive-bytes",
            "30",
            "--max-header-bytes",
            "20",
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["examined_bytes"], 0)
        self.assertEqual(report["members"], 2)
        self.assertEqual(
            report["limits"],
            {
                "files": 2,
                "file_bytes": 0,
                "total_bytes": 0,
                "archive_bytes": 30,
                "header_bytes": 20,
            },
        )

    def test_invalid_arguments_and_missing_file_are_errors(self):
        self.assertEqual(
            self.cli("audit", self.root, "--max-file-bytes", "-1").returncode, 2
        )
        self.assertEqual(self.cli("audit", self.root / "missing").returncode, 2)
        self.assertEqual(self.cli("harden", self.root, self.root / "out").returncode, 2)

    def test_map_budget_allows_a_large_map_only_at_a_sufficient_limit(self):
        source, output = self.root / "dist", self.root / "copy"
        source.mkdir()
        (source / "app.js").write_bytes(b"console.log(42)")
        path = source / "app.js.map"
        data = json.dumps(
            {"version": 3, "mappings": "", "sourcesContent": ["x" * (2 * 1024**2)]}
        ).encode()
        path.write_bytes(data)
        args = ("harden", source, output, "--remove-source-maps")
        for options, limit in (
            ((), 2 * 1024**2),
            (("--max-map-bytes", len(data) - 1), len(data) - 1),
        ):
            with self.subTest(limit=limit):
                result = self.cli(*args, *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                error = json.loads(result.stderr)
                self.assertIn("--max-map-bytes", error["error"])
                self.assertEqual(error["path"], path.name)
                self.assertEqual(error["map_bytes"], len(data))
                self.assertEqual(error["max_map_bytes"], limit)
                self.assertFalse(output.exists())

        result = self.cli(*args, "--max-map-bytes", len(data))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(path.read_bytes(), data)
        self.assertFalse((output / path.name).exists())
        self.assertEqual((output / "app.js").read_bytes(), b"console.log(42)")
        pin = json.loads(result.stdout)["receipt_sha256"]
        checked = self.cli("verify", output, "--receipt-sha256", pin)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_map_budget_reports_all_overages_before_parsing_or_copying(self):
        source, output = self.root / "dist", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        base = b'{"version":3,"mappings":"","sourcesContent":["privateMarker"]}'
        (source / "exact.map").write_bytes(base)
        (source / "omit.map").write_bytes(base + b" " * 100)
        (source / "other.bin").write_bytes(b"x" * 2048)
        expected = []
        for index in range(12):
            name = f"assets/app{index:02}.MAP"
            body = base + b" " * (index + 1)
            (source / name).write_bytes(body)
            expected.append({"path": name, "map_bytes": len(body)})

        args = ("harden", source, output, "--remove-source-maps", "--omit", "omit.map")
        for options in (("--dry-run",), ()):
            with self.subTest(options=options):
                result = self.cli(*args, "--max-map-bytes", len(base), *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("privateMarker", result.stderr)
                error = json.loads(result.stderr)
                self.assertEqual(error["path"], expected[0]["path"])
                self.assertEqual(error["map_bytes"], expected[0]["map_bytes"])
                self.assertEqual(error["max_map_bytes"], len(base))
                self.assertEqual(
                    error["oversized_maps"],
                    {"count": 12, "largest": expected[-1], "examples": expected[:10]},
                )
                self.assertFalse(output.exists())

        limit = error["oversized_maps"]["largest"]["map_bytes"]
        result = self.cli(*args, "--max-map-bytes", limit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["removed_files"], 14)
        self.assertEqual((output / "other.bin").read_bytes(), b"x" * 2048)

    def test_map_budget_requires_map_removal_and_cannot_admit_invalid_maps(self):
        source, output = self.root / "dist", self.root / "copy"
        source.mkdir()
        (source / "lookup.map").write_bytes(b"runtime data")
        args = ("harden", source, output, "--max-map-bytes", 4194304)
        unused = self.cli(*args, "--omit", "lookup.map")
        self.assertEqual(unused.returncode, 2)
        self.assertIn(
            "requires --remove-source-maps", json.loads(unused.stderr)["error"]
        )
        self.assertFalse(output.exists())
        malformed = self.cli(*args, "--remove-source-maps")
        self.assertEqual(malformed.returncode, 2)
        self.assertIn("Cannot classify map", json.loads(malformed.stderr)["error"])
        self.assertFalse(output.exists())

    def test_omit_accepts_native_separators_and_records_portable_paths(self):
        source = self.root / "source"
        output = self.root / "output"
        relative = Path("config") / "local.txt"
        (source / "config").mkdir(parents=True)
        (source / relative).write_bytes(b"private")
        (source / "local.txt").write_bytes(b"keep")

        result = self.cli("harden", source, output, "--omit", relative)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((source / relative).read_bytes(), b"private")
        self.assertFalse((output / relative).exists())
        self.assertEqual((output / "local.txt").read_bytes(), b"keep")
        receipt = json.loads((output / ".rea-aegis.json").read_bytes())
        self.assertEqual(receipt["policy"]["omit"], ["config/local.txt"])
        self.assertEqual(receipt["removed"][0]["path"], "config/local.txt")
        digest = json.loads(result.stdout)["receipt_sha256"]
        checked = self.cli("verify", output, "--receipt-sha256", digest)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_omit_reports_all_missing_files_and_directories_before_copying(self):
        source, output = self.root / "dist", self.root / "protected"
        (source / "config").mkdir(parents=True)
        (source / "config/local.json").write_bytes(b"private-value")
        (source / "main.js").write_bytes(b"keep")
        result = self.cli(
            "harden",
            source,
            output,
            "--omit",
            "debug.pdb",
            "--omit",
            "config/local.json",
            "--omit",
            "config",
            "--omit",
            Path("config") / "old.json",
            "--omit",
            "config/old.json",
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        details = json.loads(result.stderr)
        self.assertIs(details["ok"], False)
        self.assertIn("--omit", details["error"])
        self.assertEqual(
            details["invalid_omissions"],
            {"missing": ["config/old.json", "debug.pdb"], "directories": ["config"]},
        )
        for value in ("private-value", "local.json", "main.js"):
            self.assertNotIn(value, result.stderr)
        self.assertFalse(output.exists())
        self.assertEqual((source / "config/local.json").read_bytes(), b"private-value")

    def test_omit_rejects_ambiguous_paths_before_copying(self):
        source = self.root / "source"
        output = self.root / "output"
        (source / "config").mkdir(parents=True)
        (source / "config" / "local.txt").touch()
        invalid = [
            r"config\.\local.txt",
            r"config\\local.txt",
            r"..\local.txt",
            r"C:\local.txt",
        ]
        if os.name != "nt":
            invalid.append(r"config\local.txt")
        for name in invalid:
            with self.subTest(name=name):
                result = self.cli("harden", source, output, "--omit", name)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Not a portable relative file path", result.stderr)
                self.assertNotIn("invalid_omissions", json.loads(result.stderr))
                self.assertFalse(output.exists())

    def test_verify_reports_file_and_directory_changes_in_one_pass(self):
        source, output = self.root / "release", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        (source / "cache/empty").mkdir(parents=True)
        for name in ("z.js", "a.css"):
            (source / "assets" / name).write_bytes(b"private-value")
        (source / ".env").touch()
        (source / "index.html").touch()
        copied = self.cli("harden", source, output, "--omit", ".env")
        self.assertEqual(copied.returncode, 0, copied.stderr)
        pin = json.loads(copied.stdout)["receipt_sha256"]
        (output / "assets").rename(output / "static")
        (output / "cache/empty").rmdir()

        result = self.cli("verify", output, "--receipt-sha256", pin)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        details = json.loads(result.stderr)
        self.assertIs(details["ok"], False)
        self.assertEqual(
            details["inventory"],
            {
                "files": {
                    "missing": {"count": 2, "paths": ["assets/a.css", "assets/z.js"]},
                    "unexpected": {
                        "count": 2,
                        "paths": ["static/a.css", "static/z.js"],
                    },
                },
                "directories": {
                    "missing": {"count": 2, "paths": ["assets", "cache/empty"]},
                    "unexpected": {"count": 1, "paths": ["static"]},
                },
            },
        )
        for value in (pin, "private-value", "index.html", ".env", ".rea-aegis.json"):
            self.assertNotIn(value, result.stderr)
        wrong_pin = self.cli("verify", output, "--receipt-sha256", "0" * 64)
        self.assertEqual(wrong_pin.returncode, 2)
        self.assertNotIn("inventory", json.loads(wrong_pin.stderr))

    def test_verify_identifies_changed_file_fields_without_printing_values(self):
        source = self.root / "release"
        output = self.root / "copy"
        (source / "config").mkdir(parents=True)
        (source / ".env").touch()
        (source / "config/app.txt").write_bytes(b"version=1\n")
        result = self.cli("harden", source, output, "--omit", ".env")
        self.assertEqual(result.returncode, 0, result.stderr)
        pin = json.loads(result.stdout)["receipt_sha256"]

        for content, fields in (
            (b"version=2\n", ["sha256"]),
            (b"version=1\r\n", ["sha256", "bytes"]),
        ):
            with self.subTest(fields=fields):
                (output / "config/app.txt").write_bytes(content)
                checked = self.cli("verify", output, "--receipt-sha256", pin)
                self.assertEqual(checked.returncode, 2)
                self.assertEqual(checked.stdout, "")
                self.assertEqual(
                    json.loads(checked.stderr),
                    {
                        "ok": False,
                        "error": "Output file differs from receipt: config/app.txt",
                        "path": "config/app.txt",
                        "mismatched_fields": fields,
                    },
                )

        wrong_pin = self.cli("verify", output, "--receipt-sha256", "0" * 64)
        self.assertEqual(wrong_pin.returncode, 2)
        error = json.loads(wrong_pin.stderr)
        self.assertIn("externally pinned", error["error"])
        self.assertNotIn("path", error)
        self.assertNotIn("mismatched_fields", error)

    @unittest.skipUnless(os.name == "nt", "Windows directory junctions")
    def test_directory_junctions_stay_out_of_audits_and_hardened_copies(self):
        import _winapi

        source, output = self.root / "dist", self.root / "copy"
        shared = self.root / "shared"
        source.mkdir()
        shared.mkdir()
        (source / "app.js").write_bytes(b"demo")
        (source / "dev.txt").touch()
        (shared / "outside.py").write_bytes(b"# local")
        _winapi.CreateJunction(str(shared), str(source / "assets"))

        scan = self.cli("audit", source, "--max-entries", 3, "--format", "json")
        self.assertEqual(scan.returncode, 2, scan.stdout)
        report = json.loads(scan.stdout)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 3)
        self.assertEqual(report["examined_bytes"], 4)
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [("unexamined", "assets")],
        )
        self.assertIn("junction", report["findings"][0]["message"])
        self.assertNotIn("outside.py", scan.stdout)

        copy = self.cli("harden", source, output, "--omit", "dev.txt")
        self.assertEqual(copy.returncode, 2, copy.stdout)
        self.assertIn("junction", json.loads(copy.stderr)["error"])
        self.assertFalse(output.exists())
        self.assertEqual((shared / "outside.py").read_bytes(), b"# local")

    @unittest.skipUnless(os.name == "nt", "Windows directory junctions")
    def test_junction_roots_and_linked_copies_are_refused(self):
        import _winapi

        source, output = self.root / "dist", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        (source / "assets/index.html").write_bytes(b"same bytes")
        (source / "dev.txt").touch()
        copy = self.cli("harden", source, output, "--omit", "dev.txt")
        self.assertEqual(copy.returncode, 0, copy.stderr)
        pin = json.loads(copy.stdout)["receipt_sha256"]
        alias = self.root / "alias"
        _winapi.CreateJunction(str(output), str(alias))
        scan = self.cli("audit", alias, "--format", "json")
        self.assertEqual(scan.returncode, 2)
        report = json.loads(scan.stdout)
        self.assertEqual(report["members"], 0)
        self.assertIn("junction", report["errors"][0])
        verify = self.cli("verify", alias, "--receipt-sha256", pin)
        self.assertEqual(verify.returncode, 2)
        self.assertIn("junction", json.loads(verify.stderr)["error"])
        extra = self.root / "extra"
        copy = self.cli("harden", alias, extra, "--omit", "assets/index.html")
        self.assertEqual(copy.returncode, 2)
        self.assertIn("junction", json.loads(copy.stderr)["error"])
        self.assertFalse(extra.exists())

        # An identical inventory and bytes should not mask a linked directory.
        (output / "assets").rename(self.root / "original")
        _winapi.CreateJunction(str(self.root / "original"), str(output / "assets"))
        verify = self.cli("verify", output, "--receipt-sha256", pin)
        self.assertEqual(verify.returncode, 2)
        self.assertIn("junction", json.loads(verify.stderr)["error"])

    def test_verify_summarizes_changes_across_files_on_request(self):
        source, output = self.root / "dist", self.root / "copy"
        (source / "assets").mkdir(parents=True)
        (source / ".env").touch()
        names = ["assets/app.css", "assets/app.js", "index.html"]
        for name in names:
            (source / name).write_bytes(b"version=1\n")
        copied = self.cli("harden", source, output, "--omit", ".env")
        self.assertEqual(copied.returncode, 0, copied.stderr)
        pin = json.loads(copied.stdout)["receipt_sha256"]
        args = ("verify", output, "--receipt-sha256", pin)
        clean = self.cli(*args, "--summarize-mismatches")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(clean.stdout, self.cli(*args).stdout)

        (output / names[0]).write_bytes(b"version=1\r\n")
        (output / names[1]).write_bytes(b"version=2\n")
        (output / names[2]).write_bytes(b"version=1\r\n")
        result = self.cli(*args, "--summarize-mismatches")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            json.loads(result.stderr),
            {
                "ok": False,
                "error": "Files differing from receipt: 3",
                "file_mismatches": {
                    "count": 3,
                    "field_counts": {"sha256": 3, "bytes": 2},
                    "examples": [
                        {"path": names[0], "mismatched_fields": ["sha256", "bytes"]},
                        {"path": names[1], "mismatched_fields": ["sha256"]},
                        {"path": names[2], "mismatched_fields": ["sha256", "bytes"]},
                    ],
                },
            },
        )

    def test_missing_receipt_and_invalid_json_have_structured_errors(self):
        self.assertEqual(self.cli("verify", self.root).returncode, 2)
        (self.root / ".rea-aegis.json").write_text("{")
        result = self.cli("verify", self.root)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(json.loads(result.stderr)["ok"])

    def test_verify_rejects_deeply_nested_array_with_structured_error(self):
        (self.root / ".rea-aegis.json").write_bytes(b"[" * 10_000 + b"]" * 10_000)
        result = self.cli("verify", self.root)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        error = json.loads(result.stderr)
        self.assertIs(error["ok"], False)
        # Some Python JSON decoders reach schema validation at this depth.
        self.assertIn(
            error["error"],
            (
                "Receipt JSON nesting exceeds the parser limit",
                "Unsupported receipt schema",
            ),
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the ESM client")
    def test_gateway_client_limits_the_serialized_utf8_body_before_fetch(self):
        exported = self.cli(
            "gateway-client",
            "http://127.0.0.1:8765/v1/evaluate",
            self.root / "client.mjs",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        program = r"""
import assert from "node:assert/strict";
import {evaluate} from "./client.mjs";

const bytes = text => new TextEncoder().encode(text).length;
const prefix = '例🚀"\n';
const envelope = JSON.stringify({nonce: "0".repeat(32), input: prefix});
const exact = prefix + "x".repeat(8192 - bytes(envelope));
let calls = 0;
globalThis.fetch = async (_, {body}) => {
  calls++;
  assert.equal(bytes(body), 8192);
  const {input, nonce} = JSON.parse(body);
  assert.match(nonce, /^[a-f0-9]{32}$/);
  return Response.json({result: input === exact});
};
let reads = 0;
const input = {toJSON() { reads++; return exact; }};
assert.equal(await evaluate(input, "fixture"), true);
assert.equal(reads, 1);
assert.equal(calls, 1);

await assert.rejects(evaluate(exact + "x", "fixture"), error => {
  assert.ok(error instanceof RangeError);
  assert.equal(error.requestBytes, 8193);
  assert.equal(error.maxRequestBytes, 8192);
  assert.equal(error.status, undefined);
  assert.equal(error.message, "Gateway request is 8193 bytes (maximum 8192)");
  return true;
});
assert.equal(calls, 1);
"""
        result = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-e", program],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the ESM client")
    def test_gateway_client_rejects_omitted_input_before_fetch(self):
        exported = self.cli(
            "gateway-client",
            "http://127.0.0.1:8765/v1/evaluate",
            self.root / "client.mjs",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        program = """
import assert from "node:assert/strict";
import {evaluate} from "./client.mjs";

let calls = 0;
globalThis.fetch = async (_, {body}) => {
  calls++;
  const request = JSON.parse(body);
  assert.ok(Object.hasOwn(request, "input"));
  return Response.json({result: request.input});
};
let reads = 0;
const omitted = {toJSON(key) {
  assert.equal(key, "input");
  reads++;
  return undefined;
}};
for (const input of [undefined, Symbol("missing"), () => 1, omitted]) {
  await assert.rejects(evaluate(input, "fixture"), {
    name: "TypeError", message: "Gateway input must serialize to a JSON value"
  });
}
assert.equal(reads, 1);
assert.equal(calls, 0);
for (const input of [null, false, 0, ""]) {
  assert.equal(await evaluate(input, "fixture"), input);
}
const nested = {input: undefined, items: [undefined]};
assert.deepEqual(await evaluate(nested, "fixture"), {items: [null]});
assert.equal(calls, 5);
"""
        result = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-e", program],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the ESM client")
    def test_gateway_client_rejects_nonfinite_numbers_before_fetch(self):
        exported = self.cli(
            "gateway-client",
            "http://127.0.0.1:8765/v1/evaluate",
            self.root / "client.mjs",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        program = """
import assert from "node:assert/strict";
import {evaluate} from "./client.mjs";

let calls = 0;
globalThis.fetch = async (_, options) => {
  calls++;
  const {input} = JSON.parse(options.body);
  return Response.json({result: input});
};
for (const input of [
  NaN, Infinity, -Infinity, {samples: [1, NaN]}, new Number(Infinity),
  {reading: {toJSON() { return -Infinity; }}}
]) {
  await assert.rejects(evaluate(input, "fixture"), {
    name: "TypeError", message: "Gateway input contains a non-finite number"
  });
}
assert.equal(calls, 0);
let reads = 0;
const input = {get samples() {
  reads++;
  return [null, 0, -2.5, Number.MAX_VALUE, new Number(7), "NaN"];
}};
assert.deepEqual(await evaluate(input, "fixture"), {
  samples: [null, 0, -2.5, Number.MAX_VALUE, 7, "NaN"]
});
assert.equal(reads, 1);
assert.equal(calls, 1);
"""
        result = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-e", program],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the ESM client")
    def test_gateway_client_rejects_overflow_in_successful_json_results(self):
        exported = self.cli(
            "gateway-client",
            "http://127.0.0.1:8765/v1/evaluate",
            self.root / "client.mjs",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        # Parse the wire text directly. JSON.stringify would replace infinity with null.
        program = """
import assert from "node:assert/strict";
import {evaluate} from "./client.mjs";

const huge = "1" + "0".repeat(400);
for (const result of ["1e400", "-1e400", huge, `{"readings":[1,{"private":-${huge}}]}`]) {
  globalThis.fetch = async () => new Response(`{"result":${result}}`, {status: 200});
  await assert.rejects(evaluate(1, "fixture"), {
    name: "RangeError", status: 200,
    message: "Gateway result contains a non-finite number (HTTP 200)"
  });
}
const valid = {items: [Number.MAX_VALUE, -1e308, null, "1e400", "Infinity"]};
globalThis.fetch = async () => new Response(`{"result":${JSON.stringify(valid)},"extra":1e400}`);
assert.deepEqual(await evaluate(1, "fixture"), valid);
const deep = "[".repeat(10000) + "1e400" + "]".repeat(10000);
globalThis.fetch = async () => new Response(`{"result":${deep}}`, {status: 201});
await assert.rejects(evaluate(1, "fixture"), {
  name: "RangeError", status: 201,
  message: "Gateway result contains a non-finite number (HTTP 201)"
});
globalThis.fetch = async () => new Response('{"result":1e400,"error":"Busy"}', {status: 503});
await assert.rejects(evaluate(1, "fixture"), {name: "Error", status: 503, message: "Busy"});
"""
        result = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-e", program],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the ESM client")
    def test_gateway_client_distinguishes_http_errors_and_missing_results(self):
        exported = self.cli(
            "gateway-client",
            "http://127.0.0.1:8765/v1/evaluate",
            self.root / "client.mjs",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        # Use Node's Response parser with fixed gateway and proxy responses.
        program = """
import assert from "node:assert/strict";
import {evaluate} from "./client.mjs";

async function rejected(status, body, message) {
  globalThis.fetch = async () => new Response(body, {status});
  await assert.rejects(evaluate(1, "fixture"), {name: "Error", status, message});
}
await rejected(503, null, "Gateway request failed (HTTP 503)");
await rejected(502, "<html>proxy details</html>", "Gateway request failed (HTTP 502)");
await rejected(429, '{"error":"Busy"}', "Busy");
await rejected(500, '{"error":42}', "Gateway request failed (HTTP 500)");
await rejected(204, null, "Invalid gateway response (HTTP 204)");
for (const body of ["null", "{}", "[]", "invalid", '{"error":"unexpected"}']) {
  await rejected(200, body, "Invalid gateway response (HTTP 200)");
}
for (const result of [null, false, 0, "", [1], {ok: true}]) {
  globalThis.fetch = async () => new Response(JSON.stringify({result}));
  assert.deepEqual(await evaluate(1, "fixture"), result);
}
const failure = new TypeError("stream interrupted");
globalThis.fetch = async () => ({json: async () => { throw failure; }});
await assert.rejects(evaluate(1, "fixture"), error => error === failure);
"""
        result = subprocess.run(
            [shutil.which("node"), "--input-type=module", "-e", program],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_gateway_serve_reports_missing_or_noncallable_handler_as_json(self):
        key, handler = self.root / "master.key", self.root / "policy.py"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        handler.write_text('price = "private-value"\n', encoding="utf-8")
        for name in ("missing", "price"):
            with self.subTest(name=name):
                result = self.cli(
                    "gateway-serve", "--key-file", key, "--handler", f"{handler}:{name}"
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                details = json.loads(result.stderr)
                self.assertIs(details["ok"], False)
                self.assertIn(repr(name), details["error"])
                self.assertNotIn("private-value", result.stderr)

    def test_gateway_serve_reports_coroutine_and_generator_handlers_as_json(self):
        key, handler = self.root / "master.key", self.root / "policy.py"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        handler.write_text(
            'async def price(value): return "private-value"\n'
            'def stream(value): yield "private-value"\n'
            'async def events(value): yield "private-value"\n',
            encoding="utf-8",
        )
        for name, kind in (
            ("price", "a coroutine function"),
            ("stream", "a generator function"),
            ("events", "an asynchronous generator function"),
        ):
            with self.subTest(name=name):
                result = self.cli(
                    "gateway-serve", "--key-file", key, "--handler", f"{handler}:{name}"
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                details = json.loads(result.stderr)
                self.assertIs(details["ok"], False)
                self.assertIn(f"{name!r} is {kind}", details["error"])
                self.assertIn("synchronous handler", details["error"])
                self.assertNotIn("private-value", result.stderr)

    def test_gateway_serve_explains_incompatible_handler_arguments(self):
        key, handler = self.root / "master.key", self.root / "policy.py"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        handler.write_text(
            "def empty(): pass\n"
            "def price(quantity, unit, currency='private-value'): pass\n"
            "def calculate(order, *, private_rate): pass\n",
            encoding="utf-8",
        )
        for name, reason in (
            ("empty", "does not accept a positional request"),
            ("price", "requires more positional arguments"),
            ("calculate", "requires keyword-only arguments"),
        ):
            with self.subTest(name=name):
                result = self.cli(
                    "gateway-serve", "--key-file", key, "--handler", f"{handler}:{name}"
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                details = json.loads(result.stderr)
                self.assertFalse(details["ok"])
                self.assertIn(f"{name!r} {reason}", details["error"])
                self.assertIn("one positional argument", details["error"])
                self.assertNotIn("private", result.stderr)

    def test_gateway_serve_reports_current_syntax_error_even_with_stale_bytecode(self):
        key, handler = self.root / "master.key", self.root / "policy.py"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        # Neither version can start a listener. The old one has no evaluate().
        original = b'def previous(value):\n    return ("private-value" + 1)\n'
        handler.write_bytes(original)
        stamp = handler.stat().st_mtime_ns
        py_compile.compile(
            str(handler),
            doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
        )
        handler.write_bytes(
            original.replace(b"previous", b"evaluate").replace(b"+ 1", b"+  ")
        )
        os.utime(handler, ns=(stamp, stamp))
        result = self.cli(
            "gateway-serve", "--key-file", key, "--handler", f"{handler}:evaluate"
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("private-value", result.stderr)
        diagnostic = json.loads(result.stderr)["handler_error"]
        self.assertEqual(diagnostic["type"], "SyntaxError")
        self.assertEqual(diagnostic["file"], "policy.py")
        self.assertEqual(diagnostic["line"], 2)

    def test_gateway_serve_reports_syntax_location_without_source(self):
        key, handler = self.root / "master.key", self.root / "policy.py"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        handler.write_text(
            'def evaluate(value):\n    return ("private-value" + )\n', encoding="utf-8"
        )
        result = self.cli(
            "gateway-serve", "--key-file", key, "--handler", f"{handler}:evaluate"
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        details = json.loads(result.stderr)
        self.assertIs(details["ok"], False)
        self.assertIn("evaluate", details["error"])
        diagnostic = details["handler_error"]
        self.assertEqual(diagnostic["type"], "SyntaxError")
        self.assertEqual(diagnostic["file"], "policy.py")
        self.assertEqual(diagnostic["line"], 2)
        self.assertGreater(diagnostic["column"], 0)
        self.assertNotIn("private-value", result.stderr)

    def test_gateway_serve_reports_import_type_and_module_without_message(self):
        key = self.root / "master.key"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        for i, (source, expected) in enumerate(
            [
                (
                    "import rea_aegis_missing_dependency  # private-value",
                    {
                        "type": "ModuleNotFoundError",
                        "module": "rea_aegis_missing_dependency",
                    },
                ),
                (
                    "from math import rea_aegis_missing_symbol  # private-value",
                    {"type": "ImportError", "module": "math"},
                ),
                ('raise ImportError("private-value")', {"type": "ImportError"}),
                (
                    'raise ImportError("failed", name="/private-value/plugin")',
                    {"type": "ImportError"},
                ),
            ]
        ):
            with self.subTest(source=source):
                handler = self.root / f"policy_{i}.py"
                handler.write_text(source + "\n", encoding="utf-8")
                result = self.cli(
                    "gateway-serve",
                    "--key-file",
                    key,
                    "--handler",
                    f"{handler}:evaluate",
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                details = json.loads(result.stderr)
                self.assertIs(details["ok"], False)
                self.assertEqual(details["handler_error"], expected)
                self.assertNotIn("private-value", result.stderr)

    def test_gateway_serve_reports_handler_initialization_without_private_values(self):
        key = self.root / "master.key"
        self.assertEqual(self.cli("keygen", key).returncode, 0)
        cases = [
            (
                'import os\nrate = os.environ["REA_TEST_MISSING"]  # private-source',
                "KeyError",
                2,
            ),
            (
                'import os\ndef rate():\n    return int(os.environ["REA_TEST_RATE"])\nvalue = rate()',
                "ValueError",
                3,
            ),
            (
                'def __getattr__(name):\n    raise TypeError("private-message")',
                "TypeError",
                2,
            ),
        ]
        with patch.dict(os.environ, REA_TEST_RATE="private-value"):
            os.environ.pop("REA_TEST_MISSING", None)
            for i, (source, kind, line) in enumerate(cases):
                with self.subTest(kind=kind):
                    handler = self.root / f"policy_{i}.py"
                    handler.write_text(source + "\n", encoding="utf-8")
                    result = self.cli(
                        "gateway-serve",
                        "--key-file",
                        key,
                        "--handler",
                        f"{handler}:evaluate",
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, "")
                    details = json.loads(result.stderr)
                    self.assertIs(details["ok"], False)
                    self.assertIn("evaluate", details["error"])
                    self.assertEqual(
                        details["handler_error"],
                        {"type": kind, "file": handler.name, "line": line},
                    )
                    self.assertNotIn("private-", result.stderr)
                    self.assertNotIn("REA_TEST", result.stderr)
                    self.assertNotIn(str(self.root), details["error"])

    def test_operator_key_capability_and_client_cli_workflow(self):
        from rea_aegis.gateway import verify_token
        from rea_aegis.protect import read_key

        key = self.root / "operator" / "master.key"
        generated = self.cli("keygen", key)
        self.assertEqual(generated.returncode, 0, generated.stderr)
        issued = self.cli(
            "gateway-token", "--key-file", key, "--subject", "ci-user", "--ttl", "60"
        )
        self.assertEqual(issued.returncode, 0, issued.stderr)
        claims = verify_token(read_key(key), json.loads(issued.stdout)["token"])
        self.assertEqual(claims["sub"], "ci-user")
        client = self.root / "client.mjs"
        exported = self.cli(
            "gateway-client", "https://api.example.com/v1/evaluate", client
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertFalse(json.loads(exported.stdout)["server_logic_shipped"])
        self.assertNotIn(read_key(key).hex(), client.read_text())


if __name__ == "__main__":
    unittest.main()
