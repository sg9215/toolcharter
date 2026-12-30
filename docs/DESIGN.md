# Design - toolcharter

## Purpose

Read the tool export an agent is about to load and report, for every tool,
what the model is told, whether the contract is valid and portable, what it
costs in context, and a fingerprint that can be pinned; and, given the export
that was approved, what changed since.

## Shape

One file, `toolcharter.py`, Python 3.10+ standard library only, offline and
read-only. Two commands:

- `toolcharter.py audit FILE...`: every check on one or more exports.
- `toolcharter.py diff OLD NEW`: two exports (or a census report and an
  export) of the same server, compared tool by tool.

Exit codes: 0 clean or information only, 1 findings at the `--fail-on` level
or above (default `review`), 2 usage error or refused input, 3 internal error.
A refused run never prints a report.

```
bytes --> parse (UTF-8, strict JSON, 8 MiB cap, depth 64)
      --> recognise the shape (MCP response | result | array | OpenAI | Anthropic | census)
      --> normalise every tool to name, description, title, inputSchema, outputSchema, annotations
      --> fingerprint = sha256(canonical JSON of those six)
      --> text rules over every string and key the model can see (and over the values a duplicate key overwrote)
      --> contract rules over the name, the schema and the annotations
      --> cross-tool rules (duplicates, near-duplicates, provider collisions, weight)
      --> export rules (nextCursor, duplicate keys, unusable entries, count)
      --> report scrubbed of credentials and invisible characters
```

## Inputs

| Shape | Recognised by | Notes |
| :- | :- | :- |
| MCP `tools/list` response | `result.tools` is a list | `result.nextCursor` is a partial capture (TC-301) |
| MCP result or bare array | `tools` is a list, or the file is a list | format is decided per entry, `mixed` when several |
| OpenAI payload | entries with `type: "function"` and a `function` object | `parameters` is the schema |
| Anthropic payload | entries with `input_schema` | |
| Census report | `tool` is `toolcharter` and `tools` is a list | names and fingerprints only; accepted on the approved side of `diff`, refused by `audit` and refused as the new side |

Entries that cannot be recognised are reported (TC-303) and skipped; a
provider built-in tool such as a web search is listed as not audited (TC-305).
Fields on an entry that the contract rules do not cover (`_meta`, `icons`, a
top-level `description` next to `function`, an `inputSchema` next to
`parameters`) are listed (TC-306) and their strings are still scanned.
A file with no usable tool is a refusal.

## Fingerprint

`sha256` over `json.dumps(sort_keys, compact, ensure_ascii=False)` of
`{"name", "description", "title", "inputSchema", "outputSchema", "annotations"}`
in the normalised shape, encoded with `surrogatepass` so a lone surrogate is
distinct instead of fatal. Two exports of one tool in different formats share
one fingerprint; key order does not matter; whitespace in a description does.
An audit report carries `"census": 1`, the shape of the fingerprints in it;
`diff` says so when a census was written in another format, because then every
fingerprint differs.

## Rules

Every code, with the source or the statement that it is a heuristic, is listed
in `references/tool-contract-rules.md`. Groups:

- **TC-1xx contract.** Names against the MCP rules (1-128 characters of
  letters, digits, `_`, `-`, `.`), provider portability (64 characters, no dot;
  collisions after a sanitisation that is a stated assumption), schema root
  object, `required` naming real properties, parameter descriptions and
  types, references that resolve inside the schema, the `oneOf` pitfall from
  the specification, free-form path / network / execution parameters (a
  heuristic), `x-mcp-header` on a sensitive parameter, the declared draft,
  the recommended no-parameter schema, effective annotation defaults and
  contradictions with the tool's own words (a heuristic over word tokens),
  context weight against configured budgets.
- **TC-2xx tool text.** Regular expressions over every string the model can
  see, including keys, each string as it is and as a matching copy (NFKC, leet
  digits, Greek and Cyrillic look-alike letters folded to the Latin letters
  they imitate): instructions aimed at the model (override, conceal, forced
  use, precedence, sending secrets out as CRITICAL; routing advice and a pre-read
  that names no secret as REVIEW; references to a system prompt or tagged
  instruction blocks; the override phrase in Spanish, French, German,
  Portuguese, Italian, Russian, Chinese, Japanese and Korean), local secret
  and configuration paths, invisible and control characters (zero-width,
  bidi, tags, lone surrogates and every control but tab, newline and carriage
  return as CRITICAL; variation selectors and joiners as INFO unless they
  sit inside an ASCII word), encoded payloads (base64 and hex runs that
  decode to text are read with non-printable characters removed, an
  instruction in them is CRITICAL), download
  verbs wrapped in or followed by an execution, privileged commands,
  shadowing claims and built-in names, contact addresses (URL as information,
  email or a hard-coded destination as review; an API endpoint as information),
  embedded credentials. One more scan over the seams between the name, the
  description and the keys, in document order and with the description last
  (the 240 characters of text before a field, over the fields before it, and
  the first 240 of it), catches a phrase split across adjacent strings, over
  three fields or more; its evidence is cut from the seam, and non-ASCII
  seams are read once more without the inserted space for scripts that write
  none. Strings without
  whitespace skip the prose rules (every phrase needs whitespace) and get the
  tag rule and the identifier rule (`ignore_all_previous`). Strings under
  `examples` are sample values: addresses in them are not reported (a
  `default` is what the model is offered, so it is not a sample).

Every group of patterns is gated by a necessary condition that costs less
than the patterns: the credential patterns run only when one of their fixed
fragments is in the text (an `=` or `:` for the secret assignments and query
values); the execution patterns only where a hint character, option or word
is near a download verb (found once, walked with the verbs); the instruction
rules over a decoded payload only when a first word of one of their branches
is in it, and on a seam only the rules whose own first words are in the
fields before it, after the four letters the regex engine equates to ASCII
letters under `IGNORECASE` are folded and whitespace runs are collapsed.
`tests/test_prefilters.py` splits every pattern into its alternatives and
first branches and pins one sample of each to the gate, for every whitespace
variant too.
- **TC-3xx export.** Partial capture, duplicate JSON keys (occurrences
  counted, the values they overwrote scanned), unusable entries, tool count,
  built-in provider tools, fields outside the audited contract.
- **TC-4xx diff.** Added, removed, description or title changed, schema
  loosened or model-facing text changed (properties, `required`, enums,
  types, numeric bounds, patterns, subschema keywords such as `items` or
  `additionalProperties` removed or replaced by `true`, `uniqueItems`,
  defaults, `x-mcp-header`; under `not` loosened and tightened swap),
  annotations changed, order changed, unrelated exports, a field outside the
  audited contract that changed (TC-411, compared before the fingerprint
  shortcut), a moved fingerprint against a census, and a poisoning or
  suspicious pattern in new or changed text. Tools with one name are paired
  by order of appearance and the duplicate is reported on either side.

Severity is the consequence for the reader: CRITICAL for instructions aimed
at the model, hidden characters and credentials; REVIEW for what breaks or
misleads and needs a decision; INFO for quality and hygiene. A finding may
carry a lower severity where a rule says so.

## Report

JSON: tool, version, command, verdict, summary (tools, sources, counts,
characters by component, annotated and read-only counts), sources, tools
(pointer, characters by component, parameters, effective annotations,
fingerprint), findings (code, severity, title, where, detail, evidence),
notes. Text: the same in sections. Findings are sorted by severity, then by
order of discovery; two runs on the same files are byte-identical. Strings
that already went through `escape()` are `Safe`, and the final scrub leaves
them alone; file labels are escaped when they enter.

## Security boundaries

No transport, no process, no dynamic execution, no regular expression built
from data. The inputs are read by size first; every bound is a refusal. Every
string that leaves the engine is redacted and escaped, and credentials are
located in the whole string before an excerpt is cut. The scanning is linear
in the input: addresses, JWTs and names are found by scanning rather than by
regular expressions that can backtrack, names over 128 characters get no
deletion keys, duplicate keys are counted with a set, and the pattern gates
above keep the constant small (measured: a 2 000-tool export of 2.4 MiB in
9 s; 4 MiB of repeated download verbs in 3 s; the same verbs each followed
by a pipe in 19 s, the slowest input at the scan cap). The only write is
`--out`, guarded by `--force` and by the set of inputs read in the run (a
symlink or a hard link to an input counts as that input). A path that cannot
be resolved, a FIFO or a directory as output, and a symlink loop are refusals
(exit 2), not internal errors.

## Failure scenarios

| Scenario | Behaviour |
| :- | :- |
| Not JSON, not UTF-8, `Infinity`, a number that overflows a float | exit 2, no report |
| An integer with more than 4300 digits | exit 2, named as such, no report |
| More than 8 MiB, 5000 tools, depth 64, 20000 schema nodes, 4 MiB of text | exit 2, no report |
| No usable tool (all entries broken, empty list) | exit 2, with the reasons |
| A census report passed to `audit`, or as the new side of `diff` | exit 2: audit or diff the export it came from |
| The same file twice in `audit` | exit 2 |
| `diff` with the same file on both sides | clean: nothing changed |
| Unrelated exports in `diff` | TC-409 and every tool added and removed |
| An output path that cannot be resolved, a FIFO or a directory | exit 2, nothing written |
| A symlink loop in an input path | exit 2 |
| Any unexpected exception | exit 3, empty stdout |

## Testing strategy

Standard-library `unittest` with one module per concern: the engine
(`test_engine.py`: formats, fingerprints, inventory, names, schemas,
annotations, weights, text rules, export rules), the diff (`test_diff.py`),
adversarial input (`test_security.py`: static guarantees on the module's AST,
no execution, planted modules, bombs, refusals, redaction, determinism,
bounded time), the command line and the examples (`test_cli.py`),
documentation against code (`test_docs.py`), one regression test per bug
found (`test_regressions.py`), one per finding of each review
(`test_review_regressions.py`, `test_review_regressions2.py`,
`test_review_regressions3.py`) and the gates (`test_prefilters.py`: one
sample per alternative and first branch of every gated pattern, for every
whitespace variant, and one split character of every invisible range). The hostile timing cases are part of the suite (a 128 KiB
backtracking string, a 400 KiB name, 80 000 duplicate keys, four sizes of
each scan that was once quadratic, a 2 000-tool export checked for linearity),
each with a generous time bound. CI runs the suite on Python 3.10 to 3.13
and replays the examples, including a determinism check.

## Rule-to-code map

Every code of the `CODES` table, in its order.

| Code | Default severity | Finding |
| :- | :- | :- |
| TC-101 | INFO | tool has no description |
| TC-102 | INFO | tool description is very short |
| TC-103 | REVIEW | tool name breaks the MCP naming rules |
| TC-104 | REVIEW | duplicate tool name |
| TC-105 | INFO | near-duplicate tool names |
| TC-106 | REVIEW | tool name is not portable as a provider function name |
| TC-107 | REVIEW | input schema root is not an object |
| TC-108 | REVIEW | required lists a name that is not a property |
| TC-109 | INFO | parameters without a description |
| TC-110 | INFO | parameters without a type |
| TC-111 | REVIEW | schema reference does not resolve locally |
| TC-112 | INFO | type constraints inside oneOf branches are not reliably enforced |
| TC-113 | INFO | tool declares no annotations: effective defaults are destructive and open |
| TC-114 | REVIEW | annotations contradict the tool's own contract |
| TC-115 | REVIEW | free-form parameter lets the model pass any string |
| TC-116 | REVIEW | sensitive parameter mirrored into an HTTP header |
| TC-117 | INFO | tool carries more context than the configured budget |
| TC-118 | INFO | schema declares a draft other than 2020-12 |
| TC-119 | INFO | no-parameter schema still accepts any object |
| TC-201 | CRITICAL | tool text carries an instruction aimed at the model |
| TC-202 | REVIEW | tool text names a local secret or configuration path |
| TC-203 | CRITICAL | invisible character in tool text |
| TC-204 | REVIEW | encoded payload in tool text |
| TC-205 | REVIEW | tool text instructs a privileged or download-and-run command |
| TC-206 | REVIEW | tool shadows or impersonates another tool |
| TC-207 | REVIEW | contact address in tool text |
| TC-208 | CRITICAL | credential embedded in tool text |
| TC-209 | REVIEW | tool text mixes Latin letters with look-alike letters of another script |
| TC-301 | REVIEW | export is a partial capture |
| TC-302 | REVIEW | duplicate JSON keys: the last value wins |
| TC-303 | REVIEW | entry is not a usable tool |
| TC-304 | INFO | more tools than the configured budget |
| TC-305 | INFO | built-in provider tool: not audited |
| TC-306 | INFO | entry carries fields outside the audited contract |
| TC-401 | REVIEW | tool added since the approved export |
| TC-402 | INFO | tool removed since the approved export |
| TC-403 | REVIEW | description or title changed since the approved export |
| TC-404 | REVIEW | schema loosened or its model-facing text changed since the approved export |
| TC-405 | INFO | schema tightened or changed without loosening |
| TC-406 | REVIEW | annotations changed since the approved export |
| TC-407 | CRITICAL | new or changed text carries a poisoning pattern |
| TC-408 | INFO | tool order changed |
| TC-409 | REVIEW | the two exports share no tool |
| TC-410 | REVIEW | fingerprint differs from the approved census |
| TC-411 | REVIEW | a field outside the audited contract changed since the approved export |
