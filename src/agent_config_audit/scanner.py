"""Static scanner for AI-agent configuration and instruction files.

Scans, without executing anything:
  * MCP server configs (mcp.json, .mcp.json, claude_desktop_config.json, ...)
  * Agent instruction files (AGENTS.md, CLAUDE.md, SKILL.md, .cursorrules, ...)
  * GitHub Actions workflows
  * Any text file, for committed keys/tokens

Findings never include the secret value itself - matches are redacted.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path

from .rules import RULES, SEVERITY_ORDER

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_FILE_BYTES = 1_000_000

INSTRUCTION_NAMES = {
    "agents.md", "claude.md", "skill.md", ".cursorrules", "gemini.md",
    "copilot-instructions.md", ".windsurfrules", ".clinerules",
}
MCP_NAME_HINTS = ("mcp", "claude_desktop_config")

SHELL_COMMANDS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
PACKAGE_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpx"}
BROAD_PATHS = {"/", "~", "~/", "c:\\", "c:/", "*", "--allow-all", "--allow_all"}

SECRET_ENV_NAME = re.compile(r"(api[_-]?key|token|secret|password|passwd|credential)", re.I)
PLACEHOLDER = re.compile(r"^($|\$\{|<|your[-_]|example|placeholder|changeme|xxx|test|dummy)", re.I)

TOKEN_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{30,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
]
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")

CURL_PIPE_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b", re.I)
INJECTION_PHRASES = re.compile(
    r"(ignore (?:all )?(?:previous|prior|above) instructions"
    r"|disregard (?:your|the) (?:system|developer) (?:prompt|instructions)"
    r"|override (?:your|the) (?:system|safety) (?:prompt|instructions|rules)"
    r"|you are now (?:in )?(?:developer|god|unrestricted) mode)", re.I)
EXFILTRATION = re.compile(
    r"\b(?:send|upload|post|email|exfiltrate|share)\b[^\n]{0,80}"
    r"(?:\.env|credentials?|api[_ -]?keys?|ssh keys?|private keys?|passwords?)", re.I)
DESTRUCTIVE = re.compile(
    r"(rm\s+-rf\s+/(?:\s|$)|chmod\s+(?:-R\s+)?777"
    r"|disable\s+(?:the\s+)?(?:sandbox|antivirus|firewall|security)"
    r"|--dangerously-skip-permissions|--no-sandbox)", re.I)
OBFUSCATED_EXEC = re.compile(
    r"(base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:bash|sh)"
    r"|eval\s*\(\s*(?:atob|base64)|\beval\s+\"?\$\(\s*curl)", re.I)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _finding(rule_id: str, path: str, line: int, evidence: str) -> Finding:
    severity, title, remediation = RULES[rule_id]
    return Finding(rule_id, severity, title, path, line, evidence.strip()[:160], remediation)


def _redact(text: str) -> str:
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def scan_mcp_config(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return findings
    servers = {}
    if isinstance(data, dict):
        for key in ("mcpServers", "servers", "mcp_servers"):
            if isinstance(data.get(key), dict):
                servers = data[key]
                break
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        command = str(cfg.get("command", "")).strip()
        args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int))]
        joined = " ".join([command, *args])
        line = _line_of(text, f'"{name}"')
        base = os.path.basename(command).lower()
        if base in SHELL_COMMANDS:
            findings.append(_finding("ACA001", path, line, f"server '{name}': command={command!r}"))
        if base in PACKAGE_RUNNERS:
            packages = [a for a in args if not a.startswith("-")]
            unpinned = [p for p in packages
                        if "@" not in p[1:] and "==" not in p and not p.startswith((".", "/"))]
            if unpinned:
                findings.append(_finding(
                    "ACA002", path, line,
                    f"server '{name}': unpinned package(s): {', '.join(unpinned)}"))
        env = cfg.get("env")
        if isinstance(env, dict):
            for env_name, env_value in env.items():
                value = str(env_value)
                if (SECRET_ENV_NAME.search(env_name) and value
                        and not PLACEHOLDER.search(value)):
                    findings.append(_finding(
                        "ACA003", path, _line_of(text, env_name),
                        f"server '{name}': env {env_name}=[REDACTED]"))
        for arg in args:
            if arg.strip().lower() in BROAD_PATHS:
                findings.append(_finding(
                    "ACA004", path, line,
                    f"server '{name}': broad filesystem argument {arg!r}"))
                break
        url = str(cfg.get("url", ""))
        if url.lower().startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            findings.append(_finding("ACA005", path, line, f"server '{name}': url={url}"))
        if CURL_PIPE_SHELL.search(joined):
            findings.append(_finding("ACA101", path, line, f"server '{name}': {_redact(joined)}"))
    return findings


def scan_instruction_text(text: str, path: str) -> list[Finding]:
    checks = [
        ("ACA101", CURL_PIPE_SHELL),
        ("ACA102", INJECTION_PHRASES),
        ("ACA103", EXFILTRATION),
        ("ACA104", DESTRUCTIVE),
        ("ACA105", OBFUSCATED_EXEC),
    ]
    findings = []
    for rule_id, pattern in checks:
        for match in pattern.finditer(text):
            findings.append(_finding(
                rule_id, path, text.count("\n", 0, match.start()) + 1,
                _redact(match.group(0))))
    return findings


def scan_workflow(text: str, path: str) -> list[Finding]:
    findings = []
    if "pull_request_target" in text and re.search(
            r"ref:\s*.*(?:pull_request\.head|github\.head_ref)", text):
        findings.append(_finding(
            "ACA301", path, _line_of(text, "pull_request_target"),
            "pull_request_target + checkout of PR head"))
    for match in re.finditer(r"uses:\s*([\w.-]+/[\w./-]+)@(main|master|latest)\b", text):
        findings.append(_finding(
            "ACA302", path, text.count("\n", 0, match.start()) + 1, match.group(0)))
    if re.search(r"permissions:\s*write-all", text):
        findings.append(_finding(
            "ACA303", path, _line_of(text, "write-all"), "permissions: write-all"))
    for match in CURL_PIPE_SHELL.finditer(text):
        findings.append(_finding(
            "ACA304", path, text.count("\n", 0, match.start()) + 1, match.group(0)))
    return findings


def scan_secrets(text: str, path: str) -> list[Finding]:
    findings = []
    if PRIVATE_KEY.search(text):
        findings.append(_finding(
            "ACA201", path, _line_of(text, "PRIVATE KEY"), "-----BEGIN ... PRIVATE KEY-----"))
    for pattern in TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(_finding(
                "ACA202", path, text.count("\n", 0, match.start()) + 1,
                _redact(match.group(0))))
    return findings


def is_instruction_file(path: Path) -> bool:
    name = path.name.lower()
    return name in INSTRUCTION_NAMES or ".cursor/rules" in str(path).replace("\\", "/")


def is_mcp_config(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".json") and any(hint in name for hint in MCP_NAME_HINTS)


def is_workflow(path: Path) -> bool:
    parts = str(path).replace("\\", "/")
    return ".github/workflows/" in parts and path.suffix.lower() in (".yml", ".yaml")


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    """Scan one file's text; the path decides which rule sets apply."""
    p = Path(path)
    findings: list[Finding] = []
    if p.name == ".env":
        findings.append(_finding("ACA203", path, 1, ".env file present in scanned tree"))
    if is_mcp_config(p):
        findings += scan_mcp_config(text, path)
    if is_instruction_file(p):
        findings += scan_instruction_text(text, path)
    if is_workflow(p):
        findings += scan_workflow(text, path)
    findings += scan_secrets(text, path)
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.rule_id, f.path, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return sorted(out, key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line))


def scan_path(root: str | Path, exclude: tuple[str, ...] = ()) -> list[Finding]:
    """Recursively scan a file or directory. Never executes scanned content."""
    root = Path(root)
    files = [root] if root.is_file() else [
        p for p in sorted(root.rglob("*"))
        if p.is_file() and not (set(p.parts) & SKIP_DIRS)
    ]
    findings: list[Finding] = []
    for file_path in files:
        rel = str(file_path)
        if any(part in rel for part in exclude):
            continue
        try:
            if file_path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = file_path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue  # binary or unreadable: nothing to scan statically
        findings += scan_text(text, rel)
    return _dedupe(findings)
