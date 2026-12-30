# Agent Config Audit

[![tests](https://github.com/Ifamtsm132/agent-config-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/Ifamtsm132/agent-config-audit/actions/workflows/tests.yml)

A zero-dependency static security scanner for the configuration files
that AI coding agents actually execute: **MCP server configs**,
**agent instruction files** (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`,
Cursor rules), and **GitHub Actions workflows**.

Agents run whatever these files say. A single `curl | bash` in a skill
file, an unpinned `npx` MCP server, or a hardcoded API key in
`mcp.json` is remote code execution / credential theft waiting for the
next person who clones the repo. This tool finds those before an agent
does. It only reads files - it never executes scanned content - and
findings redact secret values.

## What it checks

| Rule | Severity | Finds |
|---|---|---|
| ACA001 | high | MCP server launched through a shell (`bash -c ...`) |
| ACA002 | medium | Unpinned MCP package (`npx -y some-server`, no `@version`) |
| ACA003 | critical | Hardcoded secret in MCP server `env` |
| ACA004 | high | MCP server granted broad filesystem access (`/`, `~`, `--allow-all`) |
| ACA005 | medium | Remote MCP server over plain HTTP |
| ACA101 | critical | `curl ... \| bash` in an instruction/skill file |
| ACA102 | high | Prompt-injection phrasing ("ignore previous instructions...") |
| ACA103 | critical | Instructions to send/upload `.env`, keys, or credentials |
| ACA104 | high | Destructive / security-weakening commands (`rm -rf /`, `chmod 777`, `--no-sandbox`) |
| ACA105 | high | Base64/eval execution of obfuscated content |
| ACA201/202 | critical | Committed private keys and live-looking API tokens (redacted in output) |
| ACA203 | high | Committed `.env` file |
| ACA301 | high | `pull_request_target` workflow checking out PR head code |
| ACA302 | medium | GitHub Action pinned to a moving branch (`@main`) |
| ACA303 | high | Workflow `permissions: write-all` |
| ACA304 | critical | `curl ... \| sh` inside a workflow |

## Usage

```bash
pip install .
agent-config-audit .                    # scan current repo, text report
agent-config-audit . --format json      # machine-readable
agent-config-audit . --format sarif     # GitHub code scanning upload
agent-config-audit . --fail-on medium   # stricter CI gate
```

Exit code is `1` when any finding is at or above `--fail-on`
(default `high`), so it drops straight into CI or a pre-commit hook.

Try it on the bundled fixtures:

```bash
agent-config-audit examples/vulnerable   # findings, exit 1
agent-config-audit examples/safe         # clean, exit 0
```

## GitHub Action

```yaml
- uses: Ifamtsm132/agent-config-audit@v0.1.0
  with:
    path: .
    fail-on: high
```

## Library use

```python
from agent_config_audit import scan_path

for finding in scan_path("."):
    print(finding.severity, finding.rule_id, finding.path, finding.line)
```

## Why

MCP servers and agent skills are the new supply chain: config files
that silently become code execution. Existing secret scanners check
for leaked keys; linters check code. Almost nothing checks the agent
configuration layer itself - the layer with shell access, filesystem
access, and your credentials. Agent Config Audit is a small, auditable,
dependency-free scanner for exactly that layer, designed to run in CI
on every pull request that touches agent configuration.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Roadmap

- [ ] TOML/YAML MCP config formats (Codex `config.toml`, etc.)
- [ ] Allowlist file with per-rule suppressions and expiry dates
- [ ] `--fix` for safe auto-fixes (pin action refs, scope permissions)
- [ ] Pre-commit hook definition

## License

MIT - see [LICENSE](LICENSE).
