# Contributing to toolcharter

Thank you for helping. The rules below keep the tool what it claims to be.

## Ground rules

- **Standard library only.** The engine must run with Python 3.10 and newer and
  import nothing outside it. No network, no subprocess, no dynamic execution.
- **Never call a tool or contact a server.** The engine reads exports. If a
  feature needs a transport, it does not belong here.
- **Rules are literals.** A detection pattern is a literal in the source. Never
  build a regular expression from file content.
- **Evidence or nothing.** A finding names the tool, its position and the text
  or field that triggered it. A claim in the documentation cites its source in
  `references/tool-contract-rules.md`, with the review date.
- **A test that was not run is NOT RUN, never PASS.** Say what you ran.
- **Static analysis is not proof.** Never describe a clean audit as a
  guarantee, in code, docs or a commit message.
- **Refuse rather than guess.** Malformed, oversized or partial input is a
  refusal with exit 2, never a clean or partial report.

## Development

```bash
python3 -m unittest discover -s tests -t tests -v
python3 -I toolcharter.py audit examples/mcp/filesystem.poisoned.json
python3 -I toolcharter.py diff examples/mcp/weather.approved.json examples/mcp/weather.updated.json
```

Every bug fix comes with a regression test in `tests/test_regressions.py` that
fails without the fix. The findings of the independent review (`docs/REVIEW.md`)
are pinned in `tests/test_review_regressions.py`, one test per finding. New
finding codes go into `CODES` in `toolcharter.py` and into
`references/finding-codes.md` (the documentation test checks that the table
equals the code), and need a test for the positive and the negative case.
Claims about MCP or provider behaviour must cite
`references/tool-contract-rules.md` and carry the review date.

Test data uses `example` hosts and credentials built from fragments; never a
real secret.

## Pull requests

1. Fork, create a feature branch (`feat/<name>` or `fix/<name>`).
2. Add or update tests and documentation in the same change.
3. Run the suite on the oldest and newest supported Python (3.10 and 3.13).
4. Describe what you changed and what you actually ran, including anything that
   failed or was not run.
5. Open the pull request against `main`. CI runs the suite on 3.10-3.13 and
   replays the examples.

## Reporting a security problem

See `SECURITY.md`: a private advisory, or an issue without the sensitive
details.
