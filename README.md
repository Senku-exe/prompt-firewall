# prompt-firewall

[![CI](https://github.com/Senku-exe/prompt-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/Senku-exe/prompt-firewall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=flat-square)](LICENSE)
[![Zero Dependency](https://img.shields.io/badge/Dependencies-Zero-34d399?style=flat-square)](pyproject.toml)

Offline prompt-injection, Unicode smuggling, and jailbreak static analyzer with SARIF/JSON output for LLM pipelines and CI.

Part of the [**Senku.exe**](https://github.com/Senku-exe) open-source scientific & agentic software engineering lab.

## Features

- Detects instruction overrides, role-hijacking, delimiter escapes, and system-prompt extraction attempts.
- Flags invisible zero-width Unicode characters, bidirectional control overrides, and suspicious Base64 blobs.
- Computes deterministic 0–100 risk score with line/column spans and severity levels.
- Emits human-readable text, JSON, or SARIF-compatible findings with CI exit-code gating (`--fail-score`).
- Includes non-destructive sanitizer stripping invisible control chars and neutralizing common delimiter escapes.

## Quick Start

```bash
git clone https://github.com/Senku-exe/prompt-firewall.git
cd prompt-firewall
PYTHONPATH=src python -m prompt_firewall --help
```

### Example

```bash
PYTHONPATH=src python -m prompt_firewall scan prompt.txt --fail-score 40
```

## Run Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
