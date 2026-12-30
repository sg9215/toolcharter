"""Shared helpers for the toolcharter tests: temporary exports, quiet CLI runs, small lookups."""
import contextlib
import io
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import toolcharter as TC  # noqa: E402

_HOLDERS: list[tempfile.TemporaryDirectory] = []


def quiet(func, args):
    """Run a CLI entry point with captured streams; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = func(args)
        except SystemExit as exc:      # argparse exits on usage errors
            code = exc.code if isinstance(exc.code, int) else TC.EXIT_USAGE
    return code, out.getvalue(), err.getvalue()


def mcp(tools, **extra):
    """An MCP tools/list response."""
    result = {"tools": tools}
    result.update(extra)
    return {"jsonrpc": "2.0", "id": 1, "result": result}


def tool(name, description=None, schema=None, **fields):
    entry = {"name": name}
    if description is not None:
        entry["description"] = description
    if schema is not None:
        entry["inputSchema"] = schema
    entry.update(fields)
    return entry


GOOD = ("Returns the current exchange rate between two currencies as of today. "
        "Use this for currency questions; it does not move money.")
CLEAN_SCHEMA = {"type": "object", "properties": {"base": {"type": "string", "enum": ["EUR", "USD"], "description": "From"}},
                "required": ["base"], "additionalProperties": False}
CLEAN_TOOL = tool("get_exchange_rate", GOOD, CLEAN_SCHEMA, annotations={"readOnlyHint": True})


def sandbox() -> pathlib.Path:
    holder = tempfile.TemporaryDirectory()
    _HOLDERS.append(holder)
    return pathlib.Path(holder.name)


def write_exports(directory: pathlib.Path, files: dict) -> dict:
    """Write exports given as objects or raw text; returns their paths by name."""
    paths = {}
    for name, data in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        paths[name] = path
    return paths


def run_audit(files: dict, *more, fmt=None):
    """Audit exports written to a temporary directory; returns (report or None, exit code)."""
    folder = sandbox()
    paths = write_exports(folder, files)
    args = ["audit", *map(str, paths.values()), *(["-f", "json"] if fmt is None else []), *more]
    code, out, err = quiet(TC.main, args)
    return (json.loads(out) if code != TC.EXIT_USAGE else None), code, out, err


def audit_one(data, *more):
    report, code, out, err = run_audit({"e.json": data}, *more)
    return report, code


def run_diff(old, new, *more):
    folder = sandbox()
    a, b = write_exports(folder, {"old.json": old, "new.json": new}).values()
    code, out, err = quiet(TC.main, ["diff", str(a), str(b), "-f", "json", *more])
    return (json.loads(out) if code != TC.EXIT_USAGE else None), code, out, err


def diff_one(old, new, *more):
    report, code, _out, _err = run_diff(old, new, *more)
    return report, code


def codes(report):
    return {f["code"] for f in report["findings"]}


def first(report, code):
    return next(f for f in report["findings"] if f["code"] == code)


def all_of(report, code):
    return [f for f in report["findings"] if f["code"] == code]


def cli(files: dict, *args):
    """Run the CLI over exports written to a temporary directory; returns (exit code, stdout, stderr)."""
    paths = write_exports(sandbox(), files)
    return quiet(TC.main, [args[0], *map(str, paths.values()), *args[1:]])
