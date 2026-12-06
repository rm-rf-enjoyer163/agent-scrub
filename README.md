# agent-scrub

[![CI](https://github.com/rm-rf-enjoyer163/agent-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/rm-rf-enjoyer163/agent-scrub/actions/workflows/ci.yml)
[![Browser Scanner](https://img.shields.io/badge/Browser_Scanner-100%25_Offline-111111.svg)](https://rm-rf-enjoyer163.github.io/agent-scrub/)
[![Release](https://img.shields.io/github/v/release/rm-rf-enjoyer163/agent-scrub?color=111111&label=release)](https://github.com/rm-rf-enjoyer163/agent-scrub/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-111111.svg)](LICENSE)

**Your AI coding agents quietly store every `.env`, API key, database password, and SSH key you ever showed them in plaintext `.jsonl` transcripts on disk.**

`agent-scrub` is a **~1 MB offline Rust CLI + Browser Scanner + Agent Skill** that sweeps all major local AI coding agent caches in milliseconds, reports every leaked secret safely masked, and atomically redacts them in-place with automatic backups — without breaking JSONL syntax.

**[Try the 100% Offline Browser Scanner (zero install, zero uploads) →](https://rm-rf-enjoyer163.github.io/agent-scrub/)**

![agent-scrub offline browser scanner](docs/preview.png)

## Why This Exists

Every time Claude Code, Codex CLI, Cursor, Antigravity, Windsurf, OpenCode, or Aider reads a `.env` file, runs `env`, or prints an error containing a token, that secret gets written permanently into local session transcripts (`~/.claude/projects/`, `~/.codex/sessions/`, `~/.gemini/antigravity/brain/`, `~/.cursor/`, etc.) — often hundreds of megabytes of unencrypted logs sitting on disk, synced into backups, or exposed to infostealers.

## Features

- **Auto-Discovers 8+ AI Coding Agents** (Windows, macOS, Linux):
  - **Claude Code** (`~/.claude/projects`, `history.jsonl`, `settings.json`, `.claude.json`)
  - **OpenAI Codex CLI** (`~/.codex/sessions`, `history.jsonl`, `config.toml`, `auth.json`)
  - **Antigravity / Gemini CLI** (`~/.gemini/antigravity/brain`, `mcp_config.json`, `~/.gemini/tmp`)
  - **Cursor** (`~/.cursor`, `globalStorage`, `workspaceStorage`)
  - **Windsurf** (`~/.codeium/windsurf`, `globalStorage`)
  - **OpenCode** (`~/.local/share/opencode`, `~/.config/opencode`)
  - **Aider** (`~/.aider.chat.history.md`, `~/.aider.input.history`, `~/.aider.conf.yml`)
  - **Cline / Roo Code / Continue / Claude Desktop** + opt-in **Shell History** (`--include-shell`: bash, zsh, fish, PowerShell PSReadLine)
- **27 High-Precision Rules + Shannon Entropy & Placeholder Filtering** — catches Anthropic, OpenAI, xAI/Grok, OpenRouter, Google/Gemini, AWS, GitHub, GitLab, Stripe Live, Slack, Discord, npm, PyPI, Hugging Face, Groq, Perplexity, Replicate, Linear, Resend, DB URI passwords, PEM private keys, JWTs, and high-entropy env assignments.
- **Single-Pass `RegexSet` + Multi-Core `rayon`** — scans hundreds of MB of JSONL transcripts in milliseconds across all CPU cores.
- **Zero-Leak Guarantee** — 100% offline (zero network code), never prints raw credentials (always masked as `xai-9K...7iO4`), skips binary files automatically.
- **Safe Atomic Redaction** — `agent-scrub redact` defaults to **dry-run**. Passing `--apply` writes via temp-file + atomic rename, preserves valid JSON/JSONL formatting (`[REDACTED:agent-scrub:<RULE_ID>]`), and saves timestamped backups to `~/.agent-scrub/backups/`.
- **Agent Skill Included** — install directly into Claude Code, Cursor, Codex, or Antigravity via `npx skills add rm-rf-enjoyer163/agent-scrub`.

## Quick Start

### Option A — Download Prebuilt Binary (~1 MB, Zero Dependencies)

Grab the standalone executable from **[GitHub Releases](https://github.com/rm-rf-enjoyer163/agent-scrub/releases)** (`agent-scrub-windows-x86_64.exe`, `agent-scrub-macos-aarch64.tar.gz`, `agent-scrub-linux-x86_64.tar.gz`).

### Option B — Install via Cargo

```bash
cargo install --git https://github.com/rm-rf-enjoyer163/agent-scrub
```

### Option C — Install as an AI Agent Skill

```bash
npx skills add rm-rf-enjoyer163/agent-scrub
```

## Usage

```bash
# See which AI coding agent caches exist on your machine + disk usage
agent-scrub agents

# Read-only audit across all installed AI coding agents (safe masked output)
agent-scrub scan

# Also include local shell histories (bash/zsh/fish/PowerShell)
agent-scrub scan --include-shell

# Scan a specific folder or file (with CI exit code 2 on findings)
agent-scrub scan ./logs --min-severity high --exit-code

# Preview what would be redacted (safe dry-run by default)
agent-scrub redact

# Atomically redact secrets in-place (auto-backs up originals to ~/.agent-scrub/backups/)
agent-scrub redact --apply

# Machine-readable JSON report (secrets remain masked)
agent-scrub scan --json

# Benchmark multi-core scan speed on synthetic JSONL logs
agent-scrub benchmark --mb 64
```

## Measured Throughput (CI Runners)

Single-pass `RegexSet` + multi-core `rayon` scanning across all 27 secret detection rules (`agent-scrub benchmark --mb 64`):

| Runner | Threads | Throughput | 64 MB JSONL Time |
| --- | --- | --- | --- |
| Linux (`x86_64`) | 4 | **1,827.1 MB/s** | 35 ms |
| Windows (`x86_64`) | 4 | **1,361.2 MB/s** | 47 ms |
| macOS (`aarch64` Apple Silicon) | 3 | **657.5 MB/s** | 97 ms |

## Development & Tests

```bash
cargo test
cargo build --release
```

## License

MIT
