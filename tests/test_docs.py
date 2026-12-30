"""Documentation against code: metadata, references, README commands run as documented."""
import json
import re
import shlex
import tempfile
import unittest
from pathlib import Path

from util import ROOT, TC, quiet

EX = ROOT / "examples"


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def frontmatter(text):
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    values = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        values[key.strip()] = value.strip()
    return values


class SkillTests(unittest.TestCase):
    def test_frontmatter(self):
        meta = frontmatter(read("SKILL.md"))
        if (ROOT / ".git").exists():   # the folder name is the skill name once it is a checkout
            self.assertEqual(meta["name"], ROOT.name)
        self.assertTrue(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", meta["name"]))
        self.assertEqual(meta["version"], TC.VERSION)
        self.assertTrue(50 <= len(meta["description"]) <= 1024, len(meta["description"]))
        self.assertIn(str(len(TC.CODES)) + " finding codes", meta["description"])
        self.assertIn("never connects to a server", meta["description"])


class ReferenceTests(unittest.TestCase):
    def test_every_code_is_documented_once(self):
        text = read("references/finding-codes.md")
        documented = re.findall(r"^\| (TC-\d{3}) \| (CRITICAL|REVIEW|INFO) \| (.+?) \|$", text, re.M)
        self.assertEqual([c for c, _s, _t in documented], list(TC.CODES))
        for code, severity, title in documented:
            self.assertEqual((severity, title), TC.CODES[code], code)

    def test_rules_reference_carries_the_date_the_sources_and_the_quotes(self):
        text = read("references/tool-contract-rules.md")
        self.assertIn("2026-12-30", text)
        for url in ("https://modelcontextprotocol.io/specification/2026-07-28/server/tools",
                    "https://modelcontextprotocol.io/specification/2026-07-28/schema",
                    "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks"):
            self.assertIn(url, text)
        for phrase in ("consider tool annotations to be", "untrusted", "deterministic order",
                       "required at the", "oneOf", "pin the version of the MCP server", "heuristic"):
            self.assertIn(phrase, text)
        for code in TC.CODES:
            self.assertIn(code, text)   # every code is tied to its rule and source
        self.assertIn("(TC-108, TC-111, TC-115): heuristics", text)
        self.assertIn("(TC-114) is a heuristic", text)


class ReadmeTests(unittest.TestCase):
    def commands(self):
        blocks = re.findall(r"```(?:bash|sh)\n(.*?)```", read("README.md"), re.S)
        commands = []
        for block in blocks:
            joined = block.replace("\\\n", " ")
            for line in joined.splitlines():
                line = line.strip().split(" #")[0].strip()     # a trailing comment is prose, not an argument
                if line.startswith("python3") and "toolcharter.py" in line:
                    tokens = shlex.split(line)[1:]
                    if tokens and tokens[0] == "-I":
                        tokens = tokens[1:]
                    commands.append(tokens)
        return commands

    def test_sections_and_numbers(self):
        text = read("README.md")
        for section in ("## Usage", "## Known limitations", "## Security model", "## Installation",
                        "## Testing instructions", "## What makes it different", "## Architecture", "## Configuration"):
            self.assertIn(section, text)
        self.assertIn(TC.VERSION, text)
        self.assertIn(f"{len(TC.CODES)} codes", text)
        for option in ("--fail-on", "--max-tool-chars", "--max-total-chars", "--max-desc-chars", "--max-tools",
                       "-f", "--out", "--force", "--version"):
            self.assertIn(option, text)
        for doc in ("docs/RESEARCH.md", "docs/DESIGN.md", "docs/SECURITY_TEST_REPORT.md", "docs/RELEASE_GATES.md",
                    "docs/REVIEW.md", "references/tool-contract-rules.md", "references/finding-codes.md"):
            self.assertIn(f"]({doc})", text)
            self.assertTrue((ROOT / doc).exists(), doc)

    def test_test_count_matches_the_suite(self):
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests"))
        self.assertIn(f"# {suite.countTestCases()} tests", read("README.md"))
        self.assertIn(f"{suite.countTestCases()} tests", read("CHANGELOG.md"))

    def test_transcript_is_the_real_output(self):
        transcript = read("README.md").split("```\n$ python3 -I toolcharter.py audit examples/mcp/filesystem.poisoned.json\n")[1]
        shown = [line for line in transcript.split("```")[0].splitlines() if not line.startswith("...") and "..." not in line][:3]
        code, out, err = quiet(TC.main, ["audit", str(EX / "mcp" / "filesystem.poisoned.json")])
        self.assertEqual(code, TC.EXIT_FINDINGS, err)
        self.assertEqual(shown, out.splitlines()[:3])
        self.assertIn("TC-203 invisible character in tool text", transcript)

    def test_every_readme_command_runs_as_documented(self):
        with tempfile.TemporaryDirectory() as home:
            census = Path(home) / "approved.census.json"
            swaps = {"examples/mcp/filesystem.poisoned.json": str(EX / "mcp" / "filesystem.poisoned.json"),
                     "examples/lean.json": str(EX / "lean.json"),
                     "examples/mcp/weather.approved.json": str(EX / "mcp" / "weather.approved.json"),
                     "examples/mcp/weather.updated.json": str(EX / "mcp" / "weather.updated.json"),
                     "examples/mcp/filesystem.approved.json": str(EX / "mcp" / "filesystem.approved.json"),
                     "approved.census.json": str(census), "tools.json": str(EX / "mcp" / "weather.updated.json"),
                     "diff.json": str(Path(home) / "diff.json")}
            commands = [c for c in self.commands() if "grep" not in c]
            self.assertGreaterEqual(len(commands), 6)
            pinned = 0
            for args in commands:
                replaced = [swaps.get(token, token) for token in args[1:]]
                with self.subTest(command=" ".join(replaced)):
                    with tempfile.TemporaryDirectory() as cwd:
                        import os
                        previous = os.getcwd()
                        os.chdir(cwd)
                        try:
                            code, out, err = quiet(TC.main, replaced)
                        finally:
                            os.chdir(previous)
                self.assertNotIn(code, (TC.EXIT_USAGE, TC.EXIT_INTERNAL), err or out)
                if replaced[0] == "diff" and replaced[1] == str(census) \
                        and Path(replaced[2]).name == "weather.approved.json":
                    # the pin workflow in the case it is written for: the server serves what was pinned
                    pinned += 1
                    self.assertEqual(code, TC.EXIT_CLEAN, err or out)
                    if "-f" in replaced:
                        self.assertEqual(json.loads(out)["verdict"], "CLEAN")
                    else:
                        self.assertIn("verdict: CLEAN", out)
                    self.assertEqual(json.loads(census.read_text(encoding="utf-8"))["census"], TC.CENSUS_FORMAT)
                elif replaced[0] == "diff":
                    self.assertEqual(code, TC.EXIT_FINDINGS, err)
                    if "--out" in replaced:
                        written = Path(replaced[replaced.index("--out") + 1])
                        self.assertTrue(written.exists())
                        self.assertIn('"verdict": "CRITICAL"', written.read_text(encoding="utf-8"))
                    elif "-f" in replaced:
                        self.assertEqual(json.loads(out)["verdict"], "CRITICAL")
                    else:
                        self.assertIn("verdict: CRITICAL", out)
                elif "--out" in replaced:
                    self.assertEqual(code, TC.EXIT_CLEAN, err)
                    self.assertEqual(json.loads(census.read_text(encoding="utf-8"))["verdict"], "CLEAN")
                elif "lean" in " ".join(replaced) or "--fail-on" in replaced:
                    self.assertEqual(code, TC.EXIT_CLEAN, err)
                else:
                    self.assertEqual((code, "verdict: CRITICAL" in out), (TC.EXIT_FINDINGS, True))
            self.assertGreaterEqual(pinned, 1, "the README must show the pin diff that is expected to be clean")


class PolicyTests(unittest.TestCase):
    def test_changelog(self):
        text = read("CHANGELOG.md")
        self.assertIn("Keep a Changelog", text)
        self.assertIn(f"## [{TC.VERSION}]", text)
        self.assertIn(f"{len(TC.CODES)} finding codes", text)

    def test_security_and_contributing(self):
        security = read("SECURITY.md")
        self.assertIn("## Threat model", security)
        self.assertIn("does not prove a tool is safe", security)
        for phrase in ("Standard library only", "Never call a tool or contact a server", "NOT RUN, never PASS",
                       "Static analysis is not proof"):
            self.assertIn(phrase, read("CONTRIBUTING.md"))

    def test_design_lists_every_code(self):
        design = read("docs/DESIGN.md")
        numbers = {code.split("-")[1] for code in TC.CODES}
        for number in sorted(numbers):
            self.assertRegex(design, rf"\b{number}\b", number)

    def test_workflow_names_are_plain_yaml_scalars(self):
        # the workflow is read by a YAML parser: an unquoted step name with a colon inside is a
        # mapping, and GitHub starts no job at all (the first published run failed that way)
        workflow = read(".github/workflows/ci.yml")
        self.assertNotIn("\t", workflow)
        names = re.findall(r"^\s*(?:- )?name: (.+)$", workflow, re.M)
        self.assertGreaterEqual(len(names), 9)
        for name in names:
            if name[0] in "\"'":
                continue
            with self.subTest(name=name):
                self.assertNotIn(": ", name)
                self.assertFalse(name.endswith(":"))
                self.assertNotIn(name[0], "@[]{}*&!|>%`")

    def test_license_pins_and_examples(self):
        self.assertIn("MIT License", read("LICENSE"))
        workflow = read(".github/workflows/ci.yml")
        for pin in ("actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
                    "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"):
            self.assertIn(pin, workflow)
        for version in ("3.10", "3.11", "3.12", "3.13"):
            self.assertIn(f'"{version}"', workflow)
        for name in ("examples/lean.json", "examples/mcp/filesystem.poisoned.json", "examples/mcp/weather.approved.json",
                    "examples/mcp/weather.updated.json", "examples/openai/payload.json"):
            self.assertIn(name, workflow)


if __name__ == "__main__":
    unittest.main()
