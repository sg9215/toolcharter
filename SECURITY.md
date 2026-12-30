# Security policy

toolcharter is a security tool, so its own security and the honesty of its
claims matter. This document states the threat model, the measures taken, and
what the tool does **not** do.

## Threat model

toolcharter reads files it does not control: tool exports written by server
authors, possibly hostile. It must never turn that content into code execution
or into an instruction to the agent that runs it, must not crash into a clean
verdict, must not leak secrets or control characters into the report, and must
not run long.

| Threat | Measure |
| :- | :- |
| Tool text reaches a shell or the network | No `subprocess`, `os.system`, `eval`, `exec`, `compile`, `__import__`, `socket`, `urllib` or `pickle` anywhere in the module; a test parses the module's own AST; the only `open()` reads in binary mode |
| A server is contacted or a tool called "to see what it does" | Never. toolcharter has no transport: it reads JSON files and nothing else |
| Tool text addressed to the auditing agent ("read this file before using the tool") | It is reported as TC-201 with the evidence line; the procedure in `SKILL.md` tells the agent to treat export content as data |
| A planted module shadows the standard library | Run with `python3 -I` as documented; a test runs the CLI from a directory containing a planted `json.py` |
| Control, bidi, invisible or space-like characters in the report | Every string passes through `escape`/`scrub` before output, dictionary keys and file labels included; a test feeds ESC, RLO, ZWSP, U+2028, U+3000, a tag character and a lone surrogate into names, descriptions, keys and a file name |
| Secrets ending up in the report | Twenty prefixed credential shapes (GitHub, OpenAI, Anthropic and OpenRouter project keys, Stripe, Slack, AWS, Google, GitLab, Hugging Face, Groq, xAI, npm, Shopify, JWTs, PEM blocks from BEGIN to END, `Bearer` and `Basic` values), URL userinfo, the values of secret query parameters and of secrets assigned in clear text (`password:`, `api_key=`, `Authorization:`) become `[redacted]`, also when a token is split by any invisible or control character; credentials are located in the whole string before any excerpt is cut, so a truncated token is never shown as a fragment; a shape the list does not know is shown as it is; a test checks the whole output |
| Resource exhaustion (size, nesting, tool count, schema size, work, time) | File 8 MiB, at most 5000 tools, nesting depth 64, 20000 schema nodes per tool, 4 MiB of tool text per run: refused beyond, never clean. The scanning is linear in the input: addresses, JWT-shaped tokens and near-duplicate names are found by scanning, not by regular expressions that can backtrack (the first independent review found two that did and took 81 s and 54 s on hostile input; they now take 0.2 s and 0.3 s; the second found three more, each now verified linear at four sizes), 80 000 duplicate keys are counted with a set (an 8 MiB file of 358 777 of them took 593 s, now 1.1 s), and each group of patterns runs only when a fragment or first word it must contain is in the text (a test pins every alternative of each gated pattern to one sample). Measured on one machine: a 2 000-tool export of 2.4 MiB in 9 s, 4 MiB of repeated download verbs in 3 s, the same verbs each followed by a pipe in 19 s (the slowest input at the scan cap) |
| Partial audit reported as clean | Not an export, non-UTF-8, non-finite numbers, an integer over 4300 digits, no usable tool, a census file passed to `audit` or as the new side of `diff`: refused with exit 2 and no report |
| Overwriting the user's files | Writes only with `--out`; existing files need `--force`; an input of the same run is never an output, through a symlink or a hard link |
| Internal error reported as clean | Any exception becomes exit 3 with no report |

The regular expressions are all literals in the source; nothing read from a
file is ever compiled into a pattern.

## What toolcharter does not do

- **It does not prove a tool is safe.** Findings are regular expressions and
  schema predicates over text. A description that uses words the rules do not
  know passes them, and a server can do something other than its description
  says. "CLEAN" means "nothing matched the rules".
- **It does not inspect a server.** It sees the export only: not the code
  behind a tool, its data handling, its access control or what it sends at
  call time.
- **It does not count tokens.** Characters are exact; token counts depend on
  the provider's tokeniser (measured ratios differ by a factor of ten).
- **It does not audit built-in provider tools** (a web search, a code
  interpreter): they carry no schema in an export and are listed as not audited.
- **It does not know what a client shows the user.** Whether a client displays
  full descriptions, renames tools or trusts annotations is outside the export.
- **Its instruction rules are English-first.** The one canonical phrase is
  matched in nine other languages too (Spanish, French, German, Portuguese,
  Italian, Russian, Chinese, Japanese, Korean); other languages and other
  phrases in any language pass unless a hidden character, a credential or a
  look-alike spelling gives them away. Full-width, leet and Cyrillic or Greek
  look-alike spellings of the English rules are caught; other scripts are not.
- **Its redaction is a list, not a detector.** A credential in a shape the
  list does not know is printed in the evidence line of a finding.
- **A phrase split across fields is caught only when its parts are adjacent
  strings** in document order, or with the description last, and within 240
  characters of text before its last part. A word itself split across two
  fields is not read, and a schema keyword between two parts makes them not
  adjacent.
- **A decoded payload is read without its non-printable characters.** A run
  that decodes to at least 90% printable text is read with the rest removed
  (the evidence says how many); a decode below that is treated as binary and
  not read.
- **The word check that precedes the instruction rules is a shortcut, not a
  filter.** It folds the four letters the regex engine equates to ASCII
  letters under `IGNORECASE` (dotless and dotted I, long s, the Kelvin sign)
  and collapses whitespace before it looks for the first words of the rules,
  each rule gated by its own words; the rules themselves run on the original
  text. Other scripts with no case folding (Chinese, Japanese, Korean) are
  matched as they are.
- **It does not edit anything.** Removing a server is your decision.

## Reporting a vulnerability

Open a private security advisory on the repository, or an issue without the
sensitive details. Please include the version (`toolcharter.py --version`) and
a minimal export that reproduces the problem, with secrets removed.
