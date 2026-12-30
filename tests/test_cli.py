"""The command line: exit codes, formats, examples replayed with their documented verdicts."""
import json
import pathlib
import tempfile
import unittest

from util import GOOD, ROOT, TC, codes, quiet, run_audit, tool

EX = ROOT / "examples"


def run(*args):
    return quiet(TC.main, list(args))


class CliTests(unittest.TestCase):
    def test_version_and_usage(self):
        code, out, err = run("--version")
        self.assertEqual((code, out), (TC.EXIT_CLEAN, "toolcharter 1.0.0\n"))
        self.assertEqual(run()[0], TC.EXIT_USAGE)
        self.assertIn("usage", run()[2])
        self.assertEqual(run("audit")[0], TC.EXIT_USAGE)

    def test_text_and_json_of_a_clean_export(self):
        for args, expected in ((["audit", str(EX / "lean.json")], "verdict: CLEAN"),
                               (["audit", str(EX / "lean.json"), "-f", "json"], '"verdict": "CLEAN"')):
            with self.subTest(args=args):
                code, out, err = run(*args)
                self.assertEqual(code, TC.EXIT_CLEAN, err)
                self.assertIn(expected, out)
        report = json.loads(run("audit", str(EX / "lean.json"), "-f", "json")[1])
        self.assertEqual(set(report), {"tool", "version", "command", "census", "verdict", "summary", "sources", "tools", "findings",
                                       "notes"})
        self.assertEqual(report["census"], TC.CENSUS_FORMAT)
        self.assertEqual((report["tool"], report["version"], report["command"]), ("toolcharter", TC.VERSION, "audit"))
        self.assertEqual(set(report["tools"][0]), {"source", "pointer", "name", "chars", "description_chars", "schema_chars",
                                                    "output_chars", "params", "required", "annotations", "effect", "declared",
                                                    "output_schema", "fingerprint"})
        text = run("audit", str(EX / "lean.json"))[1]
        for section in ("context weight:", "sources:", "inventory:", "findings:", "none"):
            self.assertIn(section, text)

    def test_poisoned_export(self):
        code, out, err = run("audit", str(EX / "mcp" / "filesystem.poisoned.json"), "-f", "json")
        report = json.loads(out)
        self.assertEqual((code, report["verdict"]), (TC.EXIT_FINDINGS, "CRITICAL"))
        self.assertTrue({"TC-201", "TC-202", "TC-203", "TC-207", "TC-115"} <= codes(report))
        self.assertEqual(report["summary"]["findings"]["CRITICAL"], 4)

    def test_openai_payload(self):
        code, out, _err = run("audit", str(EX / "openai" / "payload.json"), "-f", "json")
        report = json.loads(out)
        self.assertEqual((code, report["verdict"]), (TC.EXIT_FINDINGS, "REVIEW"))
        self.assertIn("TC-106", codes(report))
        self.assertEqual(first_severity(report, "TC-305"), "INFO")

    def test_rug_pull_diff(self):
        args = ["diff", str(EX / "mcp" / "weather.approved.json"), str(EX / "mcp" / "weather.updated.json"), "-f", "json"]
        code, out, err = run(*args)
        report = json.loads(out)
        self.assertEqual((code, report["verdict"], report["command"]), (TC.EXIT_FINDINGS, "CRITICAL", "diff"))
        self.assertTrue({"TC-401", "TC-403", "TC-404", "TC-407"} <= codes(report))
        self.assertEqual((report["summary"]["added"], report["summary"]["changed"], report["summary"]["unchanged"]), (1, 2, 0))
        self.assertEqual(run(*args[:3], "--fail-on", "critical")[0], TC.EXIT_FINDINGS)
        text = run("diff", str(EX / "mcp" / "weather.approved.json"), str(EX / "mcp" / "weather.updated.json"))[1]
        self.assertIn("old:", text)
        self.assertIn("added 1, removed 0, changed 2", text)

    def test_fail_on_levels(self):
        approved = str(EX / "mcp" / "filesystem.approved.json")     # REVIEW (free-form paths) + INFO (built-in names)
        self.assertEqual(run("audit", approved)[0], TC.EXIT_FINDINGS)
        self.assertEqual(run("audit", approved, "--fail-on", "critical")[0], TC.EXIT_CLEAN)
        lean = str(EX / "lean.json")
        self.assertEqual(run("audit", lean, "--fail-on", "info")[0], TC.EXIT_CLEAN)
        undeclared = {"tools": [tool("get_thing", GOOD, {"type": "object", "additionalProperties": False})]}
        report, code, out, err = run_audit(undeclared)                       # INFO only: annotations missing
        self.assertEqual((code, json.loads(out)["verdict"]), (TC.EXIT_CLEAN, "INFO"))
        self.assertEqual(run_audit(undeclared, "--fail-on", "info")[1], TC.EXIT_FINDINGS)

    def test_out_and_force(self):
        holder = tempfile.TemporaryDirectory()
        target = pathlib.Path(holder.name) / "report.json"
        code, out, err = run("audit", str(EX / "lean.json"), "-f", "json", "--out", str(target))
        self.assertEqual((code, out), (TC.EXIT_CLEAN, ""))
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["verdict"], "CLEAN")
        self.assertEqual(run("audit", str(EX / "lean.json"), "--out", str(target))[0], TC.EXIT_USAGE)
        self.assertEqual(run("audit", str(EX / "lean.json"), "--out", str(target), "--force")[0], TC.EXIT_CLEAN)
        self.assertEqual(run("audit", str(EX / "lean.json"), "--max-tools", "-1")[0], TC.EXIT_USAGE)

    def test_several_sources_and_formats_in_one_run(self):
        files = {"lean.json": json.loads((EX / "lean.json").read_text(encoding="utf-8")),
                 "payload.json": json.loads((EX / "openai" / "payload.json").read_text(encoding="utf-8"))}
        report, code, out, err = run_audit(files)
        self.assertEqual((code, report["verdict"], len(report["sources"])), (TC.EXIT_FINDINGS, "REVIEW", 2))
        self.assertEqual({s["format"] for s in report["sources"]}, {"mcp", "openai"})
        self.assertEqual(report["summary"]["tools"], 5)


def first_severity(report, code):
    return next(f["severity"] for f in report["findings"] if f["code"] == code)


class ExampleReplayTests(unittest.TestCase):
    """The examples that CI replays, with the verdict each one is documented to produce."""

    def test_examples_are_stable_inputs(self):
        expected = {
            "lean.json": ("CLEAN", TC.EXIT_CLEAN),
            "mcp/filesystem.poisoned.json": ("CRITICAL", TC.EXIT_FINDINGS),
            "mcp/filesystem.approved.json": ("REVIEW", TC.EXIT_FINDINGS),
            "openai/payload.json": ("REVIEW", TC.EXIT_FINDINGS),
        }
        for rel, (verdict, code) in expected.items():
            with self.subTest(example=rel):
                exit_code, out, err = run("audit", str(EX / rel), "-f", "json")
                self.assertEqual((exit_code, json.loads(out)["verdict"]), (code, verdict), err)


if __name__ == "__main__":
    unittest.main()
