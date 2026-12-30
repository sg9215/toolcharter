# toolcharter

The pre-flight charter of what a model is offered: an offline, read-only,
standard-library-only auditor of saved tool exports (an MCP `tools/list`
response, an OpenAI or Anthropic tool payload, a bare tool array) with a
SHA-256 fingerprint per tool and a `diff` that reports what a server changed
after approval (a rug pull). 45 finding codes with evidence lines and exit
codes for CI; never connects to a server and never calls a tool.

The complete skill arrives on the `feat/toolcharter` branch; the pull request
lists the research sources, security measures, tests run and limitations.
