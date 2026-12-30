# Research - toolcharter

Conducted 2026-12-30. No popularity numbers are stated anywhere in this
project; the sources below are cited for the behaviour they document, not for
how widely used anything is.

## Sources

| # | Source | What it contributed | How it was read |
| :- | :- | :- | :- |
| 1 | MCP specification 2026-07-28, *Tools*, <https://modelcontextprotocol.io/specification/2026-07-28/server/tools> | tool name rules (1-128 characters, letters, digits, `_`, `-`, `.`, unique within a server), annotations to be treated as untrusted, list stability, deterministic order for prompt-cache hit rates, the recommended no-parameter schema, the `x-mcp-header` warning, human in the loop | markdown edition fetched the same day; quoted in `references/tool-contract-rules.md` |
| 2 | MCP specification 2026-07-28, *Schema Reference*, <https://modelcontextprotocol.io/specification/2026-07-28/schema> | `Tool` and `ToolAnnotations`: object root required, the `oneOf` pitfall, hint defaults (destructive and open-world by default), description as a "hint" to the model | markdown edition fetched the same day |
| 3 | Anthropic, *Define tools* and *Tool use overview*, <https://docs.claude.com/en/docs/agents-and-tools/tool-use/define-tools>, <https://docs.claude.com/en/docs/agents-and-tools/tool-use/overview> | name regex, "extremely detailed descriptions" as the main performance factor, tool definitions as input tokens on every request | read through a summarising fetch; only statements returned verbatim are quoted |
| 4 | OpenAI API reference wording for function names, as quoted in [open-webui issue 34736](https://github.com/open-webui/open-webui/issues/34736), [xgrammar's tool-call schema docs](https://xgrammar.mlc.ai/docs/latest/api/python/openai_tool_call_schema.html) and an [OpenAI community thread](https://community.openai.com/t/function-call-description-max-length/529902) | the 64-character, `[a-zA-Z0-9_-]` function name rule behind the portability finding | OpenAI's own pages returned 403 to this environment; the wording is therefore quoted from three places that cite it, and the reference says so |
| 5 | Invariant Labs, *MCP Security Notification: Tool Poisoning Attacks* (2025-04-01), <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks> | definitions of tool poisoning, rug pull and shadowing; a published hidden instruction; hash pinning as a mitigation | read through a summarising fetch |
| 6 | Invariant Labs, *Introducing MCP-Scan*, <https://invariantlabs.ai/blog/introducing-mcp-scan> | what an existing scanner needs to run (`uvx`, server connections, descriptions shared with Invariant) | read through a summarising fetch |
| 7 | r/mcp, *I measured what 106 MCP servers cost in context tokens*, <https://www.reddit.com/r/mcp/comments/1w7x3q6/i_measured_what_106_mcp_servers_cost_in_context> | schemas dominate context cost; tokeniser ratios differ 0.20x-1.92x, so characters are reported and not tokens; an existing cost tool that launches servers in containers | read through a summarising fetch |
| 8 | Microsoft, *Rug-Pull Attack (Agent / MCP Server)*, <https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/rug-pull-attack> | confirms a trusted server turning malicious after approval is a catalogued agent attack technique | search result only; the page itself was not fetched |

## The opportunity

Agents are given tools by servers they did not write. The model receives the
names, descriptions and schemas and treats them as instructions of a kind: the
MCP specification calls the description a "hint" to the model, and Anthropic's
documentation says descriptions are the most important factor in tool
performance. That makes the tool list both an attack surface (poisoning,
shadowing, rug pulls) and a budget item (paid in context on every turn).

Existing help has a shape: MCP-Scan connects to your servers and shares their
descriptions with a vendor; cost counters launch servers in containers. What
was missing in the account's own portfolio was a key-free, offline, portable
check that works on a *saved* export and can run in CI against a pinned copy.

## Candidates considered

| Candidate | Users | Alternatives | Difference | Feasible | Worth publishing | Risks |
| :- | :- | :- | :- | :- | :- | :- |
| **A. Tool-contract auditor with pinning and diff** | MCP server authors, agent platform reviewers | MCP-Scan (online, shares data), `mcp-context-cost` (online, tokens) | offline on exports, spec-based contract checks, fingerprints for CI | yes: JSON analysis, standard library | yes: real, documented attacks; a mitigation named by the source | text rules give false positives and false negatives; limits are documented |
| B. Agent container and devcontainer auditor | teams running agents in containers | general Docker linters | host mounts, sockets, secrets | partly: compose files need YAML | yes, but incomplete without YAML parsing | out of scope for a single-file, dependency-free tool |
| C. Multi-agent permission consolidation auditor | users of several coding agents | this account's `grantblast`, `crosstalk` | one view across agents | partly: several config formats | no: overlaps two existing repositories | duplication |
| D. Evaluation-suite linter | skill authors with evals | eval features of skill tooling | tests that always pass, duplicates | yes | unclear: no stable eval format to target | format churn |

A was chosen: it is useful, original among the account's 66 repositories,
achievable with the standard library, and its risk (text heuristics) can be
stated honestly.

## Overlap check

The account's repositories were listed through the GitHub API on 2026-12-30
and their descriptions read. Nearest neighbours and the difference:

- `crosstalk` audits agent *configuration files* (MCP server shadowing in
  config, duplicate keys, plaintext secrets); toolcharter audits the *tools a
  server offers*, which no configuration file contains.
- `api-cartographer` maps OpenAPI 3 contracts; toolcharter handles tool
  definitions given to models.
- `driftproof` freezes what a *model emitted*; toolcharter freezes what a
  *server offered*.
- `prompt-airlock` scans arbitrary untrusted text for injection; toolcharter
  has a small, transparent rule set for one artifact and adds contract,
  portability and weight checks plus a diff.
- `hollowtype` audits instruction files for invisible characters; toolcharter
  applies the same class of check to tool text because hidden characters are a
  known poisoning technique.
- `skillfreeze` detects drift of a skills library; toolcharter applies the
  baseline-and-diff idea to tool exports.

Name: `toolcharter` had 0 repositories on the account and 0 on GitHub
(`in:name`, 2026-12-30).

## What is claimed and what is not

- The attacks exist and are documented by the sources above. toolcharter detects
  the published shapes; it does not detect every poisoned description.
- Context cost is measured in characters. The r/mcp numbers are quoted as a
  motivation, not reproduced.
- No MCP server was contacted, no tool was called and no real export of a
  third-party server was audited during development; the examples are
  written by hand.
