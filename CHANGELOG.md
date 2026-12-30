# Changelog

## 0.1.0

- MCP config rules: shell launch, unpinned packages, hardcoded env
  secrets, broad filesystem access, plain-HTTP remote servers
- Agent instruction rules: curl|bash, prompt-injection phrasing,
  credential exfiltration, destructive commands, obfuscated execution
- Committed private-key / API-token / .env detection with redaction
- GitHub Actions rules: pull_request_target checkout, unpinned
  actions, write-all permissions, curl|sh in workflows
- Text, JSON and SARIF output; CI exit codes; composite GitHub Action
