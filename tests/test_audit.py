import base64
import io
import json
import os
import struct
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote_from_bytes

from rea_aegis.artifacts import Limits, Member
from rea_aegis.audit import audit, exit_status, inspect, sarif
from rea_aegis.cli import main


def source_map():
    return json.dumps(
        {
            "version": 3,
            "sources": ["private.ts"],
            "mappings": "AAAA",
            "sourcesContent": ["export const algorithm = 42;"],
        }
    ).encode()


def asar(tree, payload=b""):
    text = json.dumps(tree).encode()
    padding = b"\0" * (-len(text) % 4)
    inner = 4 + len(text) + len(padding)
    return struct.pack("<4I", 4, inner + 4, inner, len(text)) + text + padding + payload


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_embedded_sources_and_reference_are_separate_evidence(self):
        (self.root / "main.js.map").write_bytes(source_map())
        (self.root / "main.js").write_text(
            "console.log(42);\n//# sourceMappingURL=main.js.map\n"
        )
        report = audit(self.root)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(
            {r["rule"] for r in report["findings"]},
            {"source-map", "embedded-source", "source-map-reference"},
        )
        self.assertEqual(exit_status(report, "high"), 1)

    def test_http_map_prefix_preserves_original_byte_positions_and_limits(self):
        path = self.root / "bundle.js.map"
        marker = b"-----BEGIN PRIVATE KEY-----"
        body = source_map().replace(b"export const", marker)
        for ending in (b"\r", b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                data = b")]}' extra" + ending + body
                path.write_bytes(data)
                report = audit(path, Limits(file_bytes=len(data)))
                self.assertEqual(exit_status(report, "critical"), 1)
                self.assertEqual(report["examined_bytes"], len(data))
                rows = {row["rule"]: row for row in report["findings"]}
                self.assertEqual(
                    set(rows), {"source-map", "embedded-source", "private-key"}
                )
                self.assertEqual(rows["private-key"]["byte_offset"], data.index(marker))
                truncated = audit(path, Limits(file_bytes=len(data) - 1))
                self.assertEqual(exit_status(truncated, "critical"), 2)
                self.assertNotIn(
                    "source-map", [r["rule"] for r in truncated["findings"]]
                )

    def test_json_syntax_positions_include_the_http_prefix_line(self):
        path = self.root / "bundle.js.map"
        for ending in (b"\r", b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                path.write_bytes(
                    b")]}' extra" + ending + b"{" + ending + b'  "version": !}'
                )
                report = audit(path)
                (row,) = report["findings"]
                self.assertEqual(row["json_location"], {"line": 3, "column": 14})
                (result,) = sarif(report)["runs"][0]["results"]
                self.assertEqual(
                    result["locations"][0]["physicalLocation"]["region"],
                    {"startLine": 3, "startColumn": 14, "endColumn": 14},
                )

    def test_sarif_json_point_counts_code_points_and_preserves_byte_offsets(self):
        path = self.root / "release.zip"
        text = '{"x":"-----BEGIN PRIVATE KEY-----",\r\n"🚀": !}'
        for encoding in ("utf-8-sig", "utf-16"):
            with self.subTest(encoding=encoding):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("app #1.js.map", text.encode(encoding))
                run = sarif(audit(path))["runs"][0]
                self.assertEqual(run["columnKind"], "unicodeCodePoints")
                locations = {
                    r["ruleId"]: r["locations"][0]["physicalLocation"]
                    for r in run["results"]
                }
                point = locations["unexamined"]
                self.assertEqual(
                    point["artifactLocation"]["uri"], "zip%5B0%5D/app%20%231.js.map"
                )
                self.assertEqual(
                    point["region"], {"startLine": 2, "startColumn": 6, "endColumn": 6}
                )
                self.assertEqual(
                    locations["private-key"]["region"],
                    {"byteOffset": len('{"x":"'.encode(encoding)), "byteLength": 1},
                )
                self.assertNotIn("BEGIN PRIVATE KEY", json.dumps(run))

    def test_sarif_json_point_at_eof_uses_last_physical_line(self):
        path = self.root / "app.map"
        for data, parser, physical in (
            (b"", (1, 1), (1, 1)),
            (b"{", (1, 2), (1, 2)),
            (b"{\n", (2, 1), (1, 3)),
            (b"{\r  \r", (3, 1), (2, 4)),
            (b"{\r\n\r\n", (3, 1), (2, 3)),
            (b")]}'\r\n", (2, 1), (1, 7)),
            (b"{\n!\n", (2, 1), (2, 1)),
        ):
            with self.subTest(data=data):
                path.write_bytes(data)
                (result,) = sarif(audit(path))["runs"][0]["results"]
                self.assertEqual(
                    result["properties"]["jsonLocation"],
                    {"line": parser[0], "column": parser[1]},
                )
                line, col = physical
                self.assertEqual(
                    result["locations"][0]["physicalLocation"]["region"],
                    {"startLine": line, "startColumn": col, "endColumn": col},
                )

    def test_partial_reads_and_non_syntax_errors_have_no_json_position(self):
        path = self.root / "bundle.js.map"
        data = source_map()
        path.write_bytes(data)
        report = audit(path, Limits(file_bytes=len(data) - 1))
        self.assertEqual(report["coverage"], "partial")
        for row in report["findings"]:
            self.assertNotIn("json_location", row)
            self.assertNotIn("Invalid JSON", row["message"])
        for result in sarif(report)["runs"][0]["results"]:
            self.assertNotIn("region", result["locations"][0]["physicalLocation"])
        for data in (b'{"version":2}', b'{"a":1,"a":2}', b"\xff"):
            with self.subTest(data=data):
                path.write_bytes(data)
                (row,) = audit(path)["findings"]
                self.assertEqual(row["rule"], "unexamined")
                self.assertNotIn("json_location", row)

    def test_http_map_prefix_requires_one_leading_line_and_a_separate_map(self):
        path = self.root / "bundle.map"
        body = source_map()
        for data in (
            b")]}'" + body,
            b" )]}'\n" + body,
            b")]}\n" + body,
            b")]}'\n)]}'\n" + body,
            b")]}'\v" + body,
            b")]}'" + ("\n" + body.decode()).encode("utf-16-le"),
        ):
            with self.subTest(prefix=data[:12]):
                path.write_bytes(data)
                report = audit(path)
                self.assertEqual(
                    [r["rule"] for r in report["findings"]], ["unexamined"]
                )
        bundle = self.root / "bundle.js"
        bundle.write_bytes(
            b"//# sourceMappingURL=data:application/json;base64,"
            + base64.b64encode(b")]}'\n" + body)
        )
        self.assertEqual(
            [r["rule"] for r in audit(bundle)["findings"]],
            ["source-map-reference", "unexamined"],
        )

    def test_inline_source_maps_report_embedded_sources_without_copying_them(self):
        path = self.root / "bundle.js"
        for inline in (
            b"data:application/json;charset=utf-8;base64,"
            + base64.b64encode(source_map()),
            b"data:application/json,"
            + quote_from_bytes(source_map(), safe="").encode(),
        ):
            path.write_bytes(b"console.log(42);\n//# sourceMappingURL=" + inline)
            report = audit(path)
            self.assertEqual(exit_status(report, "high"), 1)
            self.assertNotIn("algorithm", json.dumps(report))
            self.assertTrue(
                any(row["rule"] == "embedded-source" for row in report["findings"])
            )
        path.write_bytes(b"//# sourceMappingURL=data:application/json;base64,invalid")
        self.assertEqual(exit_status(audit(path), "high"), 2)

    def test_base64_maps_ignore_url_encoded_ascii_whitespace_only(self):
        path = self.root / "bundle.css"
        prefix = b"/*# sourceMappingURL=data:application/json;base64,"
        payload = base64.b64encode(source_map())
        for escape, accepted in (
            (b"%09%0A%0C%0D%20", True),
            (b"%0B", False),
            (b"%C2%A0", False),
            (b"!", False),
        ):
            with self.subTest(escape=escape):
                path.write_bytes(prefix + payload[:5] + escape + payload[5:] + b"*/")
                report = audit(path)
                self.assertEqual(exit_status(report, "high"), 1 if accepted else 2)
                self.assertEqual(report["severity_counts"]["high"], int(accepted))

    def test_base64_maps_reject_partial_excess_and_interior_padding(self):
        path = self.root / "bundle.js"
        prefix = b"//# sourceMappingURL=data:application/json;base64,"
        data = source_map()
        aligned = data + b" " * (-len(data) % 3)
        full = base64.b64encode(aligned)
        padded = base64.b64encode(aligned + b" ")
        self.assertTrue(padded.endswith(b"=="))
        for payload in (
            padded[:-1],
            full + b"=",
            full + b"====",
            full + b"A",
            full[:4] + b"=" + full[4:],
            full[:4] + b"====" + full[4:],
        ):
            with self.subTest(ending=payload[-8:]):
                path.write_bytes(prefix + payload)
                report = audit(path)
                self.assertEqual(exit_status(report, "high"), 2)
                self.assertEqual(
                    [r["rule"] for r in report["findings"]],
                    ["source-map-reference", "unexamined"],
                )

        # The inspected prefix can be a valid unpadded map even if the full
        # member has unread data. Its finding cannot make coverage complete.
        path.write_bytes(prefix + padded)
        limit = len(prefix) + len(padded) - 2
        report = audit(path, Limits(file_bytes=limit))
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["examined_bytes"], limit)
        self.assertIn("embedded-source", [r["rule"] for r in report["findings"]])

    def test_inline_source_markers_keep_first_location_and_prefer_raw_bytes(self):
        path = self.root / "bundle.js"
        header = b"-----BEGIN PRIVATE KEY-----"
        candidate = b"ghp_" + b"x" * 36

        def inline(*sources):
            data = {"version": 3, "mappings": "", "sourcesContent": sources}
            return (
                b"//# sourceMappingURL=data:application/json;base64,"
                + base64.b64encode(json.dumps(data).encode())
                + b"\n"
            )

        first = inline("normal source")
        second = inline(None, candidate.decode(), header.decode(), candidate.decode())
        bundle = first + second + inline(candidate.decode()) + b"// " + header
        path.write_bytes(bundle)
        report = audit(path)
        self.assertCountEqual(
            [(r["rule"], r["byte_offset"]) for r in report["findings"]],
            [
                ("source-map-reference", 2),
                ("source-map", 2),
                ("embedded-source", 2),
                ("credential-candidate", len(first) + 2),
                ("private-key", bundle.index(header)),
            ],
        )
        self.assertEqual(
            {
                r["rule"]: r["source_pointer"]
                for r in report["findings"]
                if "source_pointer" in r
            },
            {
                "embedded-source": "/sourcesContent/0",
                "credential-candidate": "/sourcesContent/1",
            },
        )
        embedded = next(r for r in report["findings"] if r["rule"] == "embedded-source")
        self.assertEqual(embedded["embedded_source_count"], 5)
        limited = audit(path, Limits(total_bytes=len(first)))
        self.assertEqual(exit_status(limited, "critical"), 2)
        self.assertEqual(limited["severity_counts"]["critical"], 0)
        self.assertEqual(limited["severity_counts"]["high"], 1)
        observed = next(
            r for r in limited["findings"] if r["rule"] == "embedded-source"
        )
        self.assertEqual(observed["embedded_source_count"], 1)

    def test_inline_sources_are_checked_separately_from_each_other_and_metadata(self):
        path = self.root / "bundle.js"
        data = {
            "version": 3,
            "mappings": "",
            "sources": ["-----BEGIN PRIVATE KEY-----", "two.js", "three.js"],
            "names": ["ghp_" + "z" * 36],
            "sourcesContent": ["-----BEGIN ", "PRIVATE KEY-----", None],
        }
        path.write_bytes(
            b"//# sourceMappingURL=data:application/json;base64,"
            + base64.b64encode(json.dumps(data).encode())
        )
        report = audit(path)
        self.assertEqual(exit_status(report, "critical"), 0)
        self.assertCountEqual(
            [r["rule"] for r in report["findings"]],
            ["source-map-reference", "source-map", "embedded-source"],
        )

    def test_indexed_inline_marker_preserves_unread_external_section(self):
        path = self.root / "app.css"
        data = {
            "version": 3,
            "sections": [
                {
                    "map": {
                        "version": 3,
                        "mappings": "",
                        "sourcesContent": [
                            None,
                            "\ud800",
                            "-----BEGIN EC PRIVATE KEY-----",
                        ],
                    }
                },
                {"url": "unread.map"},
            ],
        }
        url = quote_from_bytes(json.dumps(data).encode(), safe="").encode()
        path.write_bytes(b"/*# sourceMappingURL=data:application/json," + url + b"*/")
        report = audit(path)
        self.assertEqual(exit_status(report, "critical"), 2)
        self.assertEqual(report["errors"], [])
        rows = {r["rule"]: r for r in report["findings"]}
        self.assertEqual(rows["private-key"]["byte_offset"], 2)
        self.assertEqual(
            rows["private-key"]["source_pointer"], "/sections/0/map/sourcesContent/2"
        )
        self.assertIn("external sections", rows["unexamined"]["message"])

    def test_inline_pointer_selects_first_nested_match_in_document_order(self):
        leaf = {
            "version": 3,
            "mappings": "",
            "sourcesContent": ["-----BEGIN PRIVATE KEY-----"],
        }
        nested = {"version": 3, "sections": [{"map": leaf}]}
        data = {"version": 3, "sections": [{"map": nested}, {"map": leaf}]}
        raw = b"//# sourceMappingURL=data:application/json;base64," + base64.b64encode(
            json.dumps(data).encode()
        )
        rows = inspect(Member("app.js", len(raw), raw))
        self.assertEqual(
            [r["source_pointer"] for r in rows if r["rule"] == "private-key"],
            ["/sections/0/map/sections/0/map/sourcesContent/0"],
        )

    def test_decoded_map_markers_prefer_direct_bytes_and_keep_the_first_source(self):
        token = "ghp_" + "z" * 36
        header = "-----BEGIN PRIVATE KEY-----"
        data = json.dumps(
            {
                "version": 3,
                "mappings": "",
                "sourcesContent": ["\n" + token, "\n" + token, header, header],
            }
        ).replace("BEGIN", r"\u0042EGIN", 1)
        for encoding in ("utf-8", "utf-16-le"):
            with self.subTest(encoding=encoding):
                raw = ("\ufeff" + data).encode(encoding)
                rows = inspect(Member("app.js.map", len(raw), raw))
                markers = [
                    r
                    for r in rows
                    if r["rule"] in ("credential-candidate", "private-key")
                ]
                self.assertEqual(len(markers), 2)
                direct = next(r for r in markers if r["rule"] == "private-key")
                self.assertEqual(
                    direct["byte_offset"], raw.index(header.encode(encoding))
                )
                self.assertNotIn("source_pointer", direct)
                decoded = next(
                    r for r in markers if r["rule"] == "credential-candidate"
                )
                self.assertEqual(decoded["source_pointer"], "/sourcesContent/0")

    def test_indexed_map_source_pointer_keeps_section_indices_and_partial_coverage(
        self,
    ):
        path = self.root / "bundle.map"
        nested = {
            "version": 3,
            "mappings": "",
            "sourcesContent": [None, "\nghp_" + "x" * 36],
        }
        sections = [{"map": nested}, {"map": nested}]
        data = {
            "version": 3,
            "sections": [
                {"url": "external.map"},
                {"map": {"version": 3, "sections": sections}},
            ],
        }
        path.write_bytes(json.dumps(data).encode())
        report = audit(path)
        self.assertEqual(exit_status(report, "high"), 2)
        embedded = next(r for r in report["findings"] if r["rule"] == "embedded-source")
        self.assertEqual(embedded["embedded_source_count"], 2)
        self.assertEqual(
            embedded["source_pointer"],
            "/sections/1/map/sections/0/map/sourcesContent/1",
        )
        candidates = [
            r for r in report["findings"] if r["rule"] == "credential-candidate"
        ]
        self.assertEqual(
            [r["source_pointer"] for r in candidates],
            ["/sections/1/map/sections/0/map/sourcesContent/1"],
        )
        limited = audit(path, Limits(total_bytes=path.stat().st_size - 1))
        self.assertEqual(exit_status(limited, "high"), 2)
        self.assertNotIn(
            "credential-candidate", [r["rule"] for r in limited["findings"]]
        )

    def test_decoded_map_checks_do_not_join_sources_or_scan_decoded_metadata(self):
        data = json.dumps(
            {
                "version": 3,
                "mappings": "",
                "sources": ["\nghp_" + "z" * 36],
                "sourcesContent": ["-----BEGIN ", "PRIVATE KEY-----", None],
            }
        ).encode()
        rows = inspect(Member("app.js.map", len(data), data))
        self.assertCountEqual(
            [r["rule"] for r in rows], ["source-map", "embedded-source"]
        )

    def test_webpack_footer_does_not_hide_invalid_base64_or_unrelated_escapes(self):
        path = self.root / "bundle.js"
        prefix = b"//# sourceMappingURL=data:application/json;base64,"
        payload = base64.b64encode(source_map())
        for suffix in (
            rb"!\n//# sourceURL=webpack-internal:///./app.js",
            rb"\N//# sourceURL=webpack-internal:///./app.js",
            rb"\nnot-a-footer",
            rb"\n//# unrelated",
        ):
            with self.subTest(suffix=suffix):
                path.write_bytes(prefix + payload + suffix)
                report = audit(path)
                self.assertEqual(exit_status(report, "high"), 2)
                self.assertEqual(
                    [row["rule"] for row in report["findings"]],
                    ["source-map-reference", "unexamined"],
                )

    def test_indexed_source_maps_keep_external_sections_incomplete(self):
        indexed = json.dumps(
            {
                "version": 3,
                "sections": [
                    {
                        "offset": {"line": 0, "column": 0},
                        "map": json.loads(source_map()),
                    },
                    {"offset": {"line": 1, "column": 0}, "url": "external.map"},
                ],
            }
        ).encode()
        for name, data in (
            ("bundle.js.map", indexed),
            (
                "bundle.js",
                b"//# sourceMappingURL=data:application/json;base64,"
                + base64.b64encode(indexed),
            ),
        ):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(data)
                report = audit(path)
                self.assertEqual(exit_status(report, "high"), 2)
                findings = {row["rule"]: row for row in report["findings"]}
                self.assertIn("embedded-source", findings)
                self.assertIn(
                    "unread external sections", findings["unexamined"]["message"]
                )

    def test_sensitive_matches_never_enter_json_or_sarif(self):
        secret = "ghp_" + "a" * 36
        (self.root / "config").write_text(secret + "\n-----BEGIN PRIVATE KEY-----\n")
        report = audit(self.root)
        for encoded in [json.dumps(report), json.dumps(sarif(report))]:
            self.assertNotIn(secret, encoded)
            self.assertNotIn("BEGIN PRIVATE KEY", encoded)
        self.assertEqual(
            {r["rule"] for r in report["findings"]},
            {"credential-candidate", "private-key"},
        )

    def test_utf16_map_offsets_across_directives_and_short_reads(self):
        path = self.root / "bundle.css"
        first = "/*# sourceMappingURL=app.css.map*/"
        broken = "/*@ sourceMappingURL=data:application/json,invalid*/"
        prefix = "\ufeff" + first + broken + "🚀/*"
        url = "data:application/json," + quote_from_bytes(source_map())
        data = (prefix + "# sourceMappingURL=" + url + "*/").encode("utf-16-be")
        path.write_bytes(data)
        report = audit(path)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(
            [(r["rule"], r["byte_offset"]) for r in report["findings"]],
            [
                ("source-map-reference", 6),
                ("unexamined", 6 + 2 * len(first)),
                ("source-map", len(prefix.encode("utf-16-be"))),
                ("embedded-source", len(prefix.encode("utf-16-be"))),
            ],
        )
        partial = audit(path, Limits(file_bytes=2 * len(first) + 3))
        self.assertEqual(exit_status(partial, "high"), 2)
        self.assertEqual(
            [r["rule"] for r in partial["findings"]],
            ["unexamined", "source-map-reference"],
        )
        self.assertEqual(inspect(Member("no-bom.css", len(data) - 2, data[2:])), [])

    def test_utf16_checks_only_complete_code_units_within_the_budget(self):
        path = self.root / "export.txt"
        prefix = b"\xff\xfe\x00\xd8"  # BOM and an unpaired high surrogate
        data = prefix + "-----BEGIN PRIVATE KEY-----".encode("utf-16-le")
        path.write_bytes(data + b"\r\x00\n\x00")
        for limit, expected in ((len(data) - 1, []), (len(data) + 1, [len(prefix)])):
            with self.subTest(limit=limit):
                report = audit(path, replace(Limits(), file_bytes=limit))
                self.assertEqual(exit_status(report, "critical"), 2)
                self.assertEqual(report["examined_bytes"], limit)
                rows = [r for r in report["findings"] if r["rule"] == "private-key"]
                self.assertEqual([r["byte_offset"] for r in rows], expected)

    def test_utf16_checks_require_a_bom_and_preserve_ascii_token_boundaries(self):
        token = "ghp_" + "x" * 36
        for text in (
            token,
            "\ufeffX" + token,
            "\ufeff" + token + "_",
            "\ufeff\u0167" + token[1:],
        ):
            data = text.encode("utf-16-le")
            self.assertEqual(inspect(Member("config", len(data), data)), [])

    def test_utf16_token_after_an_initial_nul_and_non_ascii_letter(self):
        text = "\ufeff\0例ghp_" + "x" * 36
        data = text.encode("utf-16-le")
        rows = inspect(Member("config", len(data), data))
        self.assertEqual(
            [(r["rule"], r["byte_offset"]) for r in rows], [("credential-candidate", 6)]
        )

    def test_raw_match_takes_priority_over_utf16_for_the_same_rule(self):
        header = "-----BEGIN PRIVATE KEY-----"
        first = ("\ufeff" + header).encode("utf-16-be")
        data = first + header.encode()
        rows = inspect(Member("config", len(data), data))
        self.assertEqual(
            [(r["rule"], r["byte_offset"]) for r in rows], [("private-key", len(first))]
        )

    def test_nonstandard_or_duplicate_json_is_not_admitted_as_a_map(self):
        path = self.root / "bad.map"
        for data in [
            b'{"version":3,"mappings":"","extra":NaN}',
            b'{"version":3,"version":3,"mappings":""}',
        ]:
            path.write_bytes(data)
            report = audit(path)
            self.assertEqual(report["coverage"], "partial")
            self.assertNotIn("source-map", [row["rule"] for row in report["findings"]])

    def test_sarif_from_library_audit_does_not_invent_a_cli_exit_code(self):
        (self.root / "app.pdb").touch()
        report = audit(self.root)
        run = sarif(report)["runs"][0]
        invocation = run["invocations"][0]
        self.assertNotIn("exitCode", invocation)
        self.assertNotIn("failOn", invocation.get("properties", {}))
        props = run["results"][0]["properties"]
        self.assertEqual(props["severity"], "medium")
        self.assertNotIn("meetsThreshold", props)

    def test_sarif_carries_the_same_inventory_and_severity_summary_as_json(self):
        (self.root / ".env").write_text("HOST=localhost")
        (self.root / "more.txt").write_text("other")
        report = audit(self.root, replace(Limits(), total_bytes=15))
        props = sarif(report)["runs"][0]["properties"]
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(
            props["severityCounts"],
            {"note": 1, "low": 0, "medium": 0, "high": 1, "critical": 0},
        )
        self.assertEqual(props["limits"], report["limits"])
        self.assertEqual(props["members"], 2)
        self.assertEqual(props["examinedBytes"], 15)
        self.assertGreater(props["declaredBytes"], props["examinedBytes"])

    def test_partial_scan_cannot_pass_ci_even_without_findings(self):
        (self.root / "large").write_bytes(b"a" * 100)
        report = audit(self.root, replace(Limits(), file_bytes=3))
        self.assertEqual(report["examined_bytes"], 3)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(exit_status(report, "critical"), 2)

    def test_total_budget_is_shared_by_members(self):
        for name in ("a", "b", "c"):
            (self.root / name).write_bytes(b"x" * 20)
        report = audit(self.root, replace(Limits(), total_bytes=25))
        self.assertEqual(report["examined_bytes"], 25)
        self.assertEqual(report["coverage"], "partial")

    def test_short_read_below_both_limits_does_not_blame_a_budget(self):
        member = Member("short.js", 20, b"abc")
        (row,) = inspect(member, limits=Limits(file_bytes=5, total_bytes=8))
        self.assertEqual(row["examined_bytes"], 3)
        self.assertEqual(row["declared_bytes"], 20)
        self.assertNotIn("limited_by", row)
        self.assertNotIn("--max-", row["message"])
        self.assertEqual(inspect(member), [row])

    def test_zip_read_limits_apply_only_to_truncated_members(self):
        path = self.root / "app.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("full", b"123")
            archive.writestr(".env", b"4567")
            archive.writestr("empty", b"")
        report = audit(path, Limits(file_bytes=3, total_bytes=3))
        self.assertEqual(exit_status(report, "critical"), 2)
        truncated, environment = report["findings"]
        self.assertEqual(truncated["path"], "zip[1]/.env")
        self.assertEqual(truncated["limited_by"], ["total_bytes"])
        self.assertEqual(truncated["examined_bytes"], 0)
        self.assertEqual(truncated["declared_bytes"], 4)
        self.assertNotIn("limited_by", environment)
        self.assertEqual(environment["rule"], "environment-file")

    def test_read_limits_exclude_external_asar_and_map_interpretation_errors(self):
        path = self.root / "app.asar"
        files = {
            "outside": {"unpacked": True, "size": 100},
            "app.js.map": {"offset": "0", "size": 3},
        }
        path.write_bytes(asar({"files": files}, b"bad"))
        report = audit(path, Limits(file_bytes=0, total_bytes=0))
        external, truncated, invalid = report["findings"]
        self.assertEqual(truncated["limited_by"], ["file_bytes", "total_bytes"])
        for row in (external, invalid):
            self.assertNotIn("limited_by", row)
            self.assertNotIn("examined_bytes", row)
        report = audit(path, Limits(file_bytes=2, total_bytes=3))
        self.assertEqual(report["findings"][1]["limited_by"], ["file_bytes"])
        self.assertEqual(report["examined_bytes"], 2)

    def test_hidden_environment_file_is_not_ignored(self):
        (self.root / ".env").write_text("HOST=localhost\n")
        (self.root / ".env.example").write_text("HOST=localhost\n")
        rows = [
            r for r in audit(self.root)["findings"] if r["rule"] == "environment-file"
        ]
        self.assertEqual([r["path"] for r in rows], [".env"])

    def test_zip_based_release_packages_use_the_bounded_zip_reader(self):
        suffixes = (
            ".whl",
            ".jar",
            ".WAR",
            ".ear",
            ".apk",
            ".aab",
            ".AAR",
            ".vsix",
            ".nupkg",
            ".XPI",
            ".MSIX",
            ".appx",
            ".msixbundle",
            ".APPXBUNDLE",
        )
        for suffix in suffixes:
            with self.subTest(suffix=suffix):
                package = self.root / ("release" + suffix)
                with zipfile.ZipFile(
                    package, "w", compression=zipfile.ZIP_DEFLATED
                ) as archive:
                    archive.writestr("bundle.js.map", source_map())
                report = audit(package)
                self.assertEqual(report["coverage"], "complete")
                self.assertEqual(exit_status(report, "high"), 1)
                rows = [
                    row
                    for row in report["findings"]
                    if row["rule"] == "embedded-source"
                ]
                self.assertEqual(
                    [row["path"] for row in rows], ["zip[0]/bundle.js.map"]
                )
        report = audit(self.root)
        self.assertEqual(report["coverage"], "partial")
        self.assertCountEqual(
            [(row["rule"], row["path"]) for row in report["findings"]],
            [("nested-archive", "release" + suffix) for suffix in suffixes],
        )

    def test_java_deployment_archives_keep_zip_limits_and_reject_invalid_data(self):
        for name in ("portal.war", "suite.EAR"):
            with self.subTest(name=name):
                package = self.root / name
                with zipfile.ZipFile(package, "w") as archive:
                    archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                    archive.writestr("lib/dependency.jar", b"opaque")
                size = package.stat().st_size
                limited = audit(package, Limits(archive_bytes=size - 1))
                self.assertEqual(exit_status(limited, "high"), 2)
                self.assertEqual(limited["members"], 0)
                self.assertEqual(limited["exceeded_limits"], {"archive_bytes": size})

                package.write_bytes(b"not a ZIP")
                broken = audit(package)
                self.assertEqual(exit_status(broken, "high"), 2)
                self.assertEqual(broken["members"], 0)
                self.assertTrue(broken["errors"])

    def test_android_sources_jar_flags_java_and_kotlin_files_by_name(self):
        path = self.root / "widget-sources.jar"
        with zipfile.ZipFile(path, "w") as archive:
            for name in ("View.java", "Widget.KT", "Widget.class", "notes.kt.txt"):
                archive.writestr(f"demo/{name}", b"example")
        report = audit(path)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(exit_status(report, "high"), 0)
        self.assertEqual(exit_status(report, "low"), 1)
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("source-attachment", "zip[0]/demo/View.java"),
                ("source-attachment", "zip[1]/demo/Widget.KT"),
            ],
        )

    def test_nested_nuget_symbols_are_reported_without_opening_the_package(self):
        path = self.root / "dist.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Example.1.0.0.SNUPKG", b"opaque")
            archive.writestr("Example.snupkg.txt", b"notes")
        report = audit(path)
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["errors"], [])
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [("nested-archive", "zip[0]/Example.1.0.0.SNUPKG")],
        )

    def test_legacy_nuget_symbols_identify_dotnet_sources_by_filename(self):
        path = self.root / "Example.1.0.0.symbols.nupkg"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("lib/net472/Example.pdb", b"synthetic")
            for name in (
                "Counter.cs",
                "Types.FS",
                "Form.vb",
                "Example.csproj",
                "notes.cs.txt",
            ):
                archive.writestr(f"src/{name}", b"example")
        report = audit(path)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(exit_status(report, "high"), 0)
        self.assertEqual(
            [(r["rule"], r["path"]) for r in report["findings"]],
            [
                ("debug-sidecar", "zip[0]/lib/net472/Example.pdb"),
                ("source-attachment", "zip[1]/src/Counter.cs"),
                ("source-attachment", "zip[2]/src/Types.FS"),
                ("source-attachment", "zip[3]/src/Form.vb"),
            ],
        )

    def test_zipapps_respect_archive_limits_and_nested_coverage(self):
        app = self.root / "release.pyz"
        with zipfile.ZipFile(app, "w") as archive:
            archive.writestr("__main__.py", "print(1)")
        limited = audit(app, replace(Limits(), archive_bytes=1))
        self.assertEqual(exit_status(limited, "high"), 2)
        self.assertEqual(limited["members"], 0)
        self.assertTrue(limited["errors"])

        broken = self.root / "broken.pyzw"
        broken.write_bytes(b"not a ZIP")
        self.assertEqual(exit_status(audit(broken), "high"), 2)
        directory = audit(self.root)
        self.assertEqual(exit_status(directory, "high"), 2)
        self.assertCountEqual(
            [
                row["path"]
                for row in directory["findings"]
                if row["rule"] == "nested-archive"
            ],
            [app.name, broken.name],
        )

    def test_copied_zipapp_interpreter_and_directory_share_header_limit(self):
        path = self.root / "copy.pyz"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("__main__.py", b"print(1)")
        data = path.read_bytes()
        width = struct.unpack_from("<I", data, len(data) - 10)[0]
        line = b"#!/usr/bin/env python3\n"
        path.write_bytes(line + data)
        limits = Limits(header_bytes=width + len(line))
        self.assertEqual(audit(path, limits)["coverage"], "complete")
        for limited in (
            replace(limits, header_bytes=limits.header_bytes - 1),
            replace(limits, archive_bytes=path.stat().st_size - 1),
            replace(limits, files=0),
        ):
            with self.subTest(limits=limited):
                report = audit(path, limited)
                self.assertEqual(report["members"], 0)
                self.assertEqual(exit_status(report, "high"), 2)
                if limited.header_bytes < limits.header_bytes:
                    self.assertEqual(
                        report["exceeded_limits"], {"header_bytes": width + len(line)}
                    )
                    self.assertIn("prefix", report["errors"][0])

    def test_shortened_zipapp_checks_actual_prefix_and_every_local_offset(self):
        path = self.root / "copy.pyz"
        original = b"#!/usr/bin/env python3\n"
        with path.open("wb") as stream:
            stream.write(original)
            with zipfile.ZipFile(stream, "w") as z:
                z.writestr("__main__.py", b"print(1)")
                z.writestr("data", b"demo")
        body = path.read_bytes()[len(original) :]
        width = struct.unpack_from("<I", body, len(body) - 10)[0]
        line = b"#!/usr/bin/env python\n"
        path.write_bytes(line + body)
        limit = len(line) + width
        report = audit(path, Limits(header_bytes=limit))
        self.assertEqual(report["members"], 2)
        self.assertIn("1 byte earlier", report["errors"][0])
        self.assertEqual(exit_status(report, "high"), 2)
        with patch("rea_aegis.artifacts.zipfile.ZipFile") as expand:
            limited = audit(path, Limits(header_bytes=limit - 1))
            expand.assert_not_called()
        self.assertEqual(limited["exceeded_limits"], {"header_bytes": limit})

        underflow = bytearray(body)
        struct.pack_into(
            "<I", underflow, body.rindex(b"PK\x01\x02") + 42, len(original) - 1
        )
        oversized = bytearray(body)
        struct.pack_into("<I", oversized, len(body) - 10, len(body))
        for target, content in (
            (path, underflow),
            (path, oversized),
            (path, b"not a line\n" + body),
            (path, b"#!x\nextra\n" + body),
            (path, b"xxxx" + body[4:]),
            (path.with_suffix(".zip"), body),
        ):
            with self.subTest(target=target, prefix=content[:24]):
                target.write_bytes(content)
                with patch("rea_aegis.artifacts.zipfile.ZipFile") as expand:
                    report = audit(target)
                    expand.assert_not_called()
                self.assertEqual(report["members"], 0)
                self.assertEqual(exit_status(report, "high"), 2)

    def test_copied_zipapp_rejects_unexplained_offsets_and_other_prefixes(self):
        path = self.root / "copy.pyz"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("__main__.py", b"print(1)")
        data = path.read_bytes()
        line = b"#!/usr/bin/env python3\n"
        shifted = bytearray(data)
        struct.pack_into("<I", shifted, data.index(b"PK\x01\x02") + 42, 1)
        earlier = bytearray(data)
        struct.pack_into("<I", earlier, len(data) - 6, data.index(b"PK\x01\x02") + 1)
        impossible_line = bytearray(earlier)
        struct.pack_into("<I", impossible_line, data.index(b"PK\x01\x02") + 42, 1)
        for target, content in (
            (path, b"not a shebang\n" + data),
            (path, b"#!\n" + data),
            (path, b"#!bad\0line\n" + data),
            (path, line + b"extra\n" + data),
            (path, line + shifted),
            (path, earlier),
            (path, impossible_line),
            (path.with_suffix(".zip"), line + data),
        ):
            with self.subTest(target=target, prefix=content[:30]):
                target.write_bytes(content)
                report = audit(target)
                self.assertEqual(report["members"], 0)
                self.assertTrue(report["errors"])
                self.assertEqual(exit_status(report, "high"), 2)

    def test_duplicate_zip_names_keep_both_occurrences(self):
        path = self.root / "app.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("app.js.map", b"{}")
                z.writestr("app.js.map", source_map())
        report = audit(path)
        self.assertEqual(report["members"], 2)
        self.assertTrue(
            any(
                r["rule"] == "embedded-source" and r["path"].startswith("zip[1]")
                for r in report["findings"]
            )
        )
        self.assertEqual(report["coverage"], "partial")

    def test_windows_zip_paths_keep_distinct_entries_and_byte_limits(self):
        path = self.root / "mixed.zip"
        marker = b"-----BEGIN PRIVATE KEY-----"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            first = zipfile.ZipInfo()
            first.filename = r"config\.env"
            z.writestr(first, marker, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("config/.env", b"other")
        report = audit(path, Limits(total_bytes=len(marker)))
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["members"], 2)
        self.assertEqual(report["examined_bytes"], len(marker))
        self.assertEqual(report["declared_bytes"], len(marker) + 5)
        self.assertCountEqual(
            [(row["path"], row["rule"]) for row in report["findings"]],
            [
                ("zip[0]/config/.env", "private-key"),
                ("zip[0]/config/.env", "environment-file"),
                ("zip[1]/config/.env", "unexamined"),
                ("zip[1]/config/.env", "environment-file"),
            ],
        )

    def test_zip_explicit_folders_are_reflected_in_inventory_totals(self):
        path = self.root / "folders.zip"
        with zipfile.ZipFile(path, "w") as zipped:
            zipped.mkdir("folder")
            zipped.writestr("folder/main.txt", "a")
        report = audit(path, replace(Limits(), files=2))
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(report["members"], 2)
        self.assertEqual(report["examined_bytes"], 1)

    def test_zip_directory_is_admitted_before_library_expansion(self):
        path = self.root / "many.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("a", "")
            z.writestr("b", "")
        with patch("rea_aegis.artifacts.zipfile.ZipFile") as expand:
            report = audit(path, replace(Limits(), files=1))
            expand.assert_not_called()
        self.assertEqual(report["members"], 0)
        self.assertEqual(report["exceeded_limits"], {"files": 2})

    def test_appx_checks_zip64_limits_and_framing_before_expansion(self):
        path = self.root / "demo.appx"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("a", b"a")
            z.writestr("b", b"b")
        body = path.read_bytes()[:-22]
        offset = body.index(b"PK\x01\x02")
        width = len(body) - offset

        def package(*, count=2, start=offset, position=len(body), disks=1, comment=b""):
            end = struct.pack(
                "<4sQ2H2I4Q",
                b"PK\x06\x06",
                44,
                45,
                45,
                0,
                0,
                count,
                count,
                width,
                start,
            )
            locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, position, disks)
            classic = b"PK\x05\x06" + b"\xff" * 16 + struct.pack("<H", len(comment))
            return body + end + locator + classic + comment

        path.write_bytes(package(comment=b"x" * 65535))
        self.assertEqual(audit(path, Limits(files=2, header_bytes=width))["members"], 2)
        with patch("rea_aegis.artifacts.zipfile.ZipFile") as expand:
            limited = audit(path, Limits(files=1, header_bytes=width - 1))
            self.assertEqual(
                limited["exceeded_limits"], {"files": 2, "header_bytes": width}
            )
            for name, payload in (
                ("ordinary.zip", package()),
                ("short.msix", package()[-22:]),
                ("locator.appx", package(position=0)),
                ("split.appx", package(disks=2)),
                ("extent.appx", package(start=0)),
                ("count.appx", package(count=1)),
            ):
                with self.subTest(name=name):
                    target = self.root / name
                    target.write_bytes(payload)
                    report = audit(target)
                    self.assertEqual(report["members"], 0)
                    self.assertTrue(report["errors"])
                    self.assertEqual(exit_status(report, "high"), 2)
            expand.assert_not_called()

    def test_zip_carrier_limit_stops_before_directory_checks(self):
        path = self.root / "many.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("a", "")
        with patch("rea_aegis.artifacts._zip_preflight") as preflight:
            report = audit(path, Limits(archive_bytes=0, files=0, header_bytes=0))
            preflight.assert_not_called()
        self.assertEqual(
            report["exceeded_limits"], {"archive_bytes": path.stat().st_size}
        )
        self.assertNotIn("--max-entries", report["errors"][0])
        self.assertNotIn("--max-header-bytes", report["errors"][0])

    def test_zip_end_record_cannot_underdeclare_actual_member_count(self):
        path = self.root / "underdeclared.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("a", "")
            z.writestr("b", "")
        data = bytearray(path.read_bytes())
        struct.pack_into("<HH", data, len(data) - 22 + 8, 1, 1)
        path.write_bytes(data)
        report = audit(path)
        self.assertEqual(report["members"], 0)
        self.assertTrue(report["errors"])

    def test_compressed_tar_suffixes_mark_only_archive_files_incomplete(self):
        archives = {
            "app.tar.gz",
            "app.tgz",
            "app.tar.bz2",
            "app.tbz",
            "app.tbz2",
            "app.tar.xz",
            "app.txz",
            "app.TAR.ZST",
            "app.tzst",
        }
        for name in archives | {"app.tgz.sig", "app.tar.xz.txt"}:
            (self.root / name).touch()
        (self.root / "folder.tgz").mkdir()
        report = audit(self.root)
        self.assertEqual(report["coverage"], "partial")
        self.assertCountEqual(
            [r["path"] for r in report["findings"] if r["rule"] == "nested-archive"],
            archives,
        )

    def test_compressed_asset_names_in_zip_do_not_require_valid_streams(self):
        path = self.root / "dist.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name in ("app.js.BR", "main.css.ZsT", "main.css.gz", "vendor.tar.zst"):
                archive.writestr(name, b"invalid stream")
            archive.writestr("assets.br/", b"")
            archive.writestr("app.js.br.map.txt", b"")
            archive.writestr("main.css.zst.sig", b"")
        report = audit(path, Limits(total_bytes=0))
        self.assertEqual(report["examined_bytes"], 0)
        self.assertEqual(
            [
                row["path"]
                for row in report["findings"]
                if row["rule"] == "nested-archive"
            ],
            [
                "zip[0]/app.js.BR",
                "zip[1]/main.css.ZsT",
                "zip[2]/main.css.gz",
                "zip[3]/vendor.tar.zst",
            ],
        )

    def test_invalid_zip_and_nested_archive_are_explicitly_incomplete(self):
        path = self.root / "bad.zip"
        path.write_bytes(b"not a zip")
        self.assertEqual(exit_status(audit(path), "critical"), 2)
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("nested.zip", b"PK\x03\x04")
        report = audit(path)
        self.assertEqual(report["coverage"], "partial")
        self.assertTrue(any(r["rule"] == "nested-archive" for r in report["findings"]))

    def test_missing_zip_codec_preserves_budget_across_unread_members(self):
        path = self.root / "mixed.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("first", b"abc")
            z.writestr("one", b"unread", zipfile.ZIP_DEFLATED)
            z.writestr("two", b"unread", zipfile.ZIP_DEFLATED)
            z.writestr("last", b"def")
        with patch.object(zipfile, "zlib", None):
            report = audit(path, Limits(total_bytes=5))
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 4)
        self.assertEqual(report["declared_bytes"], 18)
        self.assertEqual(report["examined_bytes"], 5)
        first, second = report["errors"]
        self.assertIn("zip[1]/one", first)
        self.assertIn("zip[2]/two", second)
        last = report["findings"][-1]
        self.assertEqual(last["path"], "zip[3]/last")
        self.assertEqual(last["examined_bytes"], 2)
        self.assertEqual(last["limited_by"], ["total_bytes"])

    def test_zip_crc_failure_is_a_structured_incomplete_result(self):
        path = self.root / "broken.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("payload", "original")
            z.writestr(".env", "later")
        data = bytearray(path.read_bytes())
        payload = data.index(b"original")
        data[payload] = ord("X")
        path.write_bytes(data)
        report = audit(path)
        self.assertIn("zip[0]/payload", report["errors"][0])
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["members"], 2)
        self.assertEqual(report["declared_bytes"], 13)
        self.assertEqual(report["examined_bytes"], 5)
        damaged, later = report["findings"]
        self.assertEqual(damaged["rule"], "unexamined")
        self.assertEqual(damaged["examined_bytes"], 0)
        self.assertEqual(damaged["reserved_bytes"], 8)
        self.assertEqual(later["path"], "zip[1]/.env")
        self.assertEqual(later["rule"], "environment-file")

    def test_failed_zip_reads_charge_only_the_bounded_request(self):
        path = self.root / "limited.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("first", b"ab")
            z.writestr("broken", b"12345678")
            z.writestr("also-broken", b"xyz")
            z.writestr("last", b"abcdef")
        original = zipfile.ZipExtFile.read
        requests = []

        def read(stream, size):
            requests.append(size)
            if stream.name.endswith("broken"):
                raise zipfile.BadZipFile("CRC mismatch")
            return original(stream, size)

        for total, requested in ((12, [2, 5, 3, 2]), (9, [2, 5, 2, 0])):
            with (
                self.subTest(total=total),
                patch.object(zipfile.ZipExtFile, "read", read),
            ):
                requests.clear()
                report = audit(path, Limits(file_bytes=5, total_bytes=total))
                self.assertEqual(requests, requested)
                self.assertEqual(report["members"], 4)
                self.assertEqual(report["examined_bytes"], 2 + requested[-1])
                self.assertEqual(len(report["errors"]), 2)
                first, second, last = report["findings"]
                self.assertEqual(first["reserved_bytes"], 5)
                self.assertEqual(second["reserved_bytes"], requested[2])
                self.assertEqual(last["limited_by"], ["total_bytes"])
                self.assertEqual(last["examined_bytes"], requested[-1])

    def test_archive_io_and_local_header_errors_still_stop_the_scan(self):
        path = self.root / "broken.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("payload", b"data")
            z.writestr(".env", b"later")
        with patch.object(zipfile.ZipExtFile, "read", side_effect=OSError("I/O error")):
            report = audit(path)
            self.assertEqual(report["members"], 0)
            self.assertIn("I/O error", report["errors"][0])
        path.write_bytes(b"oops" + path.read_bytes()[4:])
        report = audit(path)
        self.assertEqual(report["members"], 0)
        self.assertEqual(report["coverage"], "partial")
        self.assertTrue(report["errors"])

    def test_zip_symlink_is_not_read(self):
        path = self.root / "link.zip"
        link = zipfile.ZipInfo("secret")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        with zipfile.ZipFile(path, "w") as z:
            z.writestr(link, "../../secret")
        report = audit(path)
        self.assertEqual(report["examined_bytes"], 0)
        self.assertEqual(report["coverage"], "partial")

    def test_asar_file_range_and_unpacked_coverage(self):
        data = source_map()
        path = self.root / "app.asar"
        path.write_bytes(
            asar(
                {
                    "files": {
                        "main.js.map": {"offset": "0", "size": len(data)},
                        "native.node": {"size": 4, "unpacked": True},
                    }
                },
                data,
            )
        )
        report = audit(path)
        self.assertEqual(report["members"], 2)
        self.assertEqual(report["coverage"], "partial")
        self.assertEqual(report["declared_bytes"], len(data) + 4)
        self.assertEqual(report["examined_bytes"], len(data))
        self.assertTrue(any(r["rule"] == "embedded-source" for r in report["findings"]))

    def test_asar_unpacked_sizes_do_not_consume_the_read_budget(self):
        path = self.root / "app.asar"
        files = {
            "data.bin": {"unpacked": True, "size": 1024},
            "empty.bin": {"unpacked": True, "size": 0},
            "alias": {"unpacked": True, "link": "data.bin"},
            "main.js": {"offset": "0", "size": 3},
        }
        path.write_bytes(asar({"files": files}, b"abc"))
        report = audit(path, replace(Limits(), total_bytes=3))
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["members"], 4)
        self.assertEqual(exit_status(report, "high"), 2)
        props = sarif(report)["runs"][0]["properties"]
        self.assertEqual(props["declaredBytes"], 1027)
        self.assertEqual(props["examinedBytes"], 3)
        self.assertCountEqual(
            [r["path"] for r in report["findings"] if r["rule"] == "unexamined"],
            ["data.bin", "empty.bin", "alias"],
        )

        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["audit", str(path), "--max-total-bytes", "3"]), 2)
        self.assertIn("examined_bytes=3/1027", output.getvalue())
        self.assertIn("declared size 1024 B", output.getvalue())

    def test_unread_archive_names_flag_unpacked_files_without_reading_sidecars(self):
        path = self.root / "app.asar"
        names = (
            ".env.production",
            ".env.example",
            "config.ts",
            "vendor.zip",
            "bundle.js.map",
        )
        external = {"unpacked": True, "size": 1}
        files = dict.fromkeys(names, external)
        files["app.dSYM"] = {"files": {"Contents": {"files": {"binary": external}}}}
        files[".env"] = {"link": "config.ts"}
        files["empty.pdb"] = {"files": {}}
        path.write_bytes(asar({"files": files}))
        report = audit(path)
        self.assertEqual(report["errors"], [])
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["examined_bytes"], 0)
        self.assertEqual(report["declared_bytes"], len(names) + 1)
        rows = report["findings"]
        self.assertCountEqual(
            [r["path"] for r in rows if r["rule"] == "unexamined"],
            [*names, "app.dSYM/Contents/binary", ".env"],
        )
        self.assertCountEqual(
            [(r["path"], r["rule"]) for r in rows if r["rule"] != "unexamined"],
            [
                (".env.production", "environment-file"),
                ("config.ts", "source-attachment"),
                ("app.dSYM/Contents/binary", "debug-sidecar"),
                ("vendor.zip", "nested-archive"),
            ],
        )
        self.assertTrue(all("byte_offset" not in r for r in rows))

    def test_invalid_asar_unpacked_sizes_do_not_enter_totals(self):
        path = self.root / "app.asar"
        for size in (None, True, -1, "12", 1.5, 2**64):
            with self.subTest(size=size):
                node = {"unpacked": True, "size": size}
                path.write_bytes(asar({"files": {"bad.bin": node}}))
                report = audit(path)
                self.assertEqual(report["coverage"], "partial")
                self.assertEqual(report["declared_bytes"], 0)
                self.assertTrue(report["errors"])

    def test_asar_header_limit_is_distinct_from_invalid_framing(self):
        path = self.root / "app.asar"
        data = asar({"files": {"app.js": {"offset": "0", "size": 0}}})
        path.write_bytes(data)
        width = struct.unpack_from("<I", data, 12)[0]
        self.assertEqual(
            audit(path, Limits(header_bytes=width))["coverage"], "complete"
        )
        with patch("rea_aegis.artifacts.parse_json") as parse:
            report = audit(path, Limits(header_bytes=width - 1))
            parse.assert_not_called()
        self.assertEqual(report["exceeded_limits"], {"header_bytes": width})
        self.assertEqual(exit_status(report, "critical"), 2)
        invocation = sarif(report)["runs"][0]["invocations"][0]
        self.assertEqual(
            invocation["properties"], {"exceededLimits": {"header_bytes": width}}
        )
        for bad in (data[:-1], bytes(4) + data[4:]):
            path.write_bytes(bad)
            report = audit(path, Limits(header_bytes=0))
            self.assertEqual(exit_status(report, "high"), 2)
            self.assertNotIn("exceeded_limits", report)
            self.assertIn("invalid", report["errors"][0])
            self.assertNotIn("--max-header-bytes", report["errors"][0])

    def test_asar_entry_budget_checks_children_before_traversal(self):
        path = self.root / "release.asar"
        path.write_bytes(
            asar(
                {
                    "files": {
                        "one": {"offset": "0", "size": 0},
                        "two": {"offset": "0", "size": 0},
                    }
                }
            )
        )
        report = audit(path, replace(Limits(), files=1))
        self.assertEqual(report["members"], 0)
        self.assertEqual(
            report["entry_limit"], {"directory": ".", "minimum_entries": 2}
        )
        self.assertIn("--max-entries", report["errors"][0])
        admitted = audit(path, replace(Limits(), files=2))
        self.assertEqual(admitted["members"], 2)
        self.assertEqual(admitted["coverage"], "complete")
        self.assertNotIn("entry_limit", admitted)
        path.write_bytes(
            asar({"files": {"dir": {"files": {"a": {"offset": "0", "size": 0}}}}})
        )
        self.assertEqual(audit(path, replace(Limits(), files=2))["members"], 2)

    def test_asar_entry_minimum_includes_pending_siblings_without_visiting_them(self):
        path = self.root / "app.asar"
        empty = {"offset": "0", "size": 0}
        tree = {
            "files": {
                "first.js": empty,
                "static": {"files": {"a": empty, "b": empty, "c": empty}},
                "pending": {"files": {"unvisited": empty}},
            }
        }
        path.write_bytes(asar(tree))
        report = audit(path, Limits(files=4))
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["members"], 1)
        self.assertEqual(
            report["entry_limit"], {"directory": "static", "minimum_entries": 6}
        )
        self.assertNotIn("unvisited", json.dumps(report))
        self.assertEqual(audit(path, Limits(files=7))["members"], 7)

    def test_asar_out_of_bounds_and_unsafe_name_are_rejected(self):
        path = self.root / "app.asar"
        for tree in [
            {"files": {"a": {"offset": "0", "size": 1}}},
            {"files": {"../a": {"offset": "0", "size": 0}}},
            {"size": 0, "offset": "0"},
            {"files": {}, "link": "elsewhere"},
        ]:
            path.write_bytes(asar(tree))
            report = audit(path)
            self.assertTrue(report["errors"])
            self.assertEqual(report["coverage"], "partial")

    @unittest.skipIf(os.name == "nt", "Requires POSIX symlink creation")
    def test_directory_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "private").write_text("-----BEGIN PRIVATE KEY-----")
            (self.root / "link").symlink_to(outside, target_is_directory=True)
            report = audit(self.root)
        self.assertEqual(report["examined_bytes"], 0)
        self.assertEqual(report["coverage"], "partial")

    def test_single_file_honors_zero_entry_budget(self):
        artifact = self.root / "release.js"
        artifact.write_bytes(b"content")
        report = audit(artifact, Limits(files=0))
        self.assertEqual(exit_status(report, "high"), 2)
        self.assertEqual(report["members"], 0)
        self.assertIn("configured limit", report["errors"][0])

    def test_sarif_reports_byte_offsets_only_for_byte_findings(self):
        (self.root / ".env").write_bytes(b"abc-----BEGIN PRIVATE KEY-----")
        results = sarif(audit(self.root))["runs"][0]["results"]
        locations = {
            result["ruleId"]: result["locations"][0]["physicalLocation"]
            for result in results
        }
        self.assertEqual(
            locations["private-key"]["region"], {"byteOffset": 3, "byteLength": 1}
        )
        self.assertNotIn("region", locations["environment-file"])

    def test_sarif_keeps_byte_positions_of_sensitive_findings(self):
        path = self.root / "fixture.txt"
        path.write_bytes(b"prefix\n-----BEGIN PRIVATE KEY-----\n")
        location = sarif(audit(path))["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(location["region"], {"byteOffset": 7, "byteLength": 1})
        self.assertNotIn("BEGIN PRIVATE KEY", json.dumps(location))

    def test_sarif_preserves_undecodable_filesystem_bytes(self):
        (self.root / "entry.ts").write_bytes(b"")
        report = audit(self.root)
        report["findings"][0]["path"] = "dir/\udcff #.ts"
        result = sarif(report)["runs"][0]["results"][0]
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "dir/%FF%20%23.ts")

    def test_asar_lone_surrogates_report_incomplete_coverage(self):
        path = self.root / "app.asar"
        for name in ("\ud800.ts", "\udcff.ts"):
            entry = {"offset": "0", "size": 0}
            path.write_bytes(asar({"files": {name: entry}}))
            report = audit(path)
            self.assertEqual(exit_status(report, "high"), 2)
            run = sarif(report)["runs"][0]
            self.assertFalse(run["invocations"][0]["executionSuccessful"])

    def test_sarif_escapes_artifact_names(self):
        (self.root / "a #.ts").write_text("const n = 1;")
        report = sarif(audit(self.root))
        uri = report["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        self.assertEqual(uri, "a%20%23.ts")


if __name__ == "__main__":
    unittest.main()
