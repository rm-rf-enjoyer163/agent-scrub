---
name: agent-scrub
description: Audit and safely redact leaked API keys, tokens, database URLs, and private keys stored in local AI coding agent session caches (Claude Code, Codex CLI, Cursor, Antigravity, Windsurf, OpenCode, Aider) or any project directory using the 1 MB offline Rust agent-scrub CLI. Use whenever the user asks to check for leaked secrets in AI logs, scrub transcripts, or verify workspace secret hygiene.
license: MIT
compatibility: Requires Node.js 18+ (for auto-fetching the ~1 MB native Rust binary) or a preinstalled agent-scrub binary.
metadata:
  version: "1.0.0"
  author: "rm-rf-enjoyer163"
  repository: "https://github.com/rm-rf-enjoyer163/agent-scrub"
---

# agent-scrub — Offline AI Agent Secret Scrubber

Scan and safely redact leaked credentials across local AI coding agent transcripts, caches, MCP configs, and shell history using a **1 MB offline Rust binary**. Raw secrets are **never** printed to stdout or JSON output.

## Step 1 — Resolve the Native Binary

```bash
node skills/agent-scrub/scripts/ensure-binary.mjs
```

This prints the resolved executable path (`agent-scrub` or `~/.agent-scrub/bin/agent-scrub[.exe]`).

## Step 2 — Run a Read-Only Audit

Discover which AI agent caches exist on the user's machine:

```bash
agent-scrub agents
```

Scan all discovered AI agent logs (masked output, safe for agent context windows):

```bash
agent-scrub scan --json
```

Optional flags:
- `--include-shell` — also audit `.bash_history`, `.zsh_history`, and PowerShell `ConsoleHost_history.txt`
- `--min-severity high` — focus on `high` and `critical` provider keys / DB credentials / private keys
- `<PATH>` — scan any specific project directory or file instead of global agent caches
- `--exit-code` — exit with code `2` when secrets are detected (CI / git hook mode)

## Step 3 — Redact Safely (Always Confirm with User First)

1. Show a dry-run preview first:
   ```bash
   agent-scrub redact
   ```
2. Ask the user for confirmation before modifying files on disk.
3. Once approved, apply atomic in-place redactions with automatic backups in `~/.agent-scrub/backups/<timestamp>/`:
   ```bash
   agent-scrub redact --apply
   ```
4. Re-run `agent-scrub scan` to verify `0 leaked secrets detected`.
