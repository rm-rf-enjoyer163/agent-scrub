use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AgentTarget {
    pub id: &'static str,
    pub name: &'static str,
    pub paths: Vec<PathBuf>,
}

/// Returns all known local cache, transcript, and config paths for major AI coding agents
/// across Windows, macOS, and Linux.
pub fn discover_agent_targets(include_shell: bool) -> Vec<AgentTarget> {
    let home = dirs::home_dir();
    let config = dirs::config_dir();
    let data_local = dirs::data_local_dir();

    let mut targets: Vec<AgentTarget> = Vec::new();

    if let Some(ref h) = home {
        targets.push(AgentTarget {
            id: "claude-code",
            name: "Claude Code",
            paths: dedup_paths(vec![
                h.join(".claude").join("projects"),
                h.join(".claude").join("history.jsonl"),
                h.join(".claude").join("settings.json"),
                h.join(".claude").join("settings.local.json"),
                h.join(".claude.json"),
            ]),
        });

        targets.push(AgentTarget {
            id: "codex-cli",
            name: "OpenAI Codex CLI",
            paths: dedup_paths(vec![
                h.join(".codex").join("sessions"),
                h.join(".codex").join("archived_sessions"),
                h.join(".codex").join("history.jsonl"),
                h.join(".codex").join("config.toml"),
                h.join(".codex").join("auth.json"),
            ]),
        });

        targets.push(AgentTarget {
            id: "antigravity-gemini",
            name: "Antigravity / Gemini CLI",
            paths: dedup_paths(vec![
                h.join(".gemini").join("antigravity").join("brain"),
                h.join(".gemini").join("antigravity").join("mcp_config.json"),
                h.join(".gemini").join("tmp"),
                h.join(".gemini").join("settings.json"),
            ]),
        });

        let mut cursor_paths = vec![h.join(".cursor")];
        if let Some(ref c) = config {
            cursor_paths.push(c.join("Cursor").join("User").join("globalStorage"));
            cursor_paths.push(c.join("Cursor").join("User").join("workspaceStorage"));
        }
        targets.push(AgentTarget {
            id: "cursor",
            name: "Cursor",
            paths: dedup_paths(cursor_paths),
        });

        let mut windsurf_paths = vec![h.join(".codeium").join("windsurf")];
        if let Some(ref c) = config {
            windsurf_paths.push(c.join("Windsurf").join("User").join("globalStorage"));
        }
        targets.push(AgentTarget {
            id: "windsurf",
            name: "Windsurf",
            paths: dedup_paths(windsurf_paths),
        });

        let mut opencode_paths = vec![
            h.join(".local").join("share").join("opencode"),
            h.join(".config").join("opencode"),
        ];
        if let Some(ref d) = data_local {
            opencode_paths.push(d.join("opencode"));
        }
        if let Some(ref c) = config {
            opencode_paths.push(c.join("opencode"));
        }
        targets.push(AgentTarget {
            id: "opencode",
            name: "OpenCode",
            paths: dedup_paths(opencode_paths),
        });

        targets.push(AgentTarget {
            id: "aider",
            name: "Aider",
            paths: dedup_paths(vec![
                h.join(".aider.chat.history.md"),
                h.join(".aider.input.history"),
                h.join(".aider.conf.yml"),
            ]),
        });

        let mut vscode_ext_paths = vec![
            h.join(".continue").join("sessions"),
            h.join(".continue").join("config.json"),
            h.join(".continue").join("config.yaml"),
            h.join(".config").join("goose"),
        ];
        if let Some(ref c) = config {
            vscode_ext_paths.push(
                c.join("Code")
                    .join("User")
                    .join("globalStorage")
                    .join("saoudrizwan.claude-dev"),
            );
            vscode_ext_paths.push(
                c.join("Code")
                    .join("User")
                    .join("globalStorage")
                    .join("rooveterinaryinc.roo-cline"),
            );
            vscode_ext_paths.push(c.join("Claude").join("claude_desktop_config.json"));
        }
        targets.push(AgentTarget {
            id: "cline-continue-desktop",
            name: "Cline / Roo / Continue / Claude Desktop",
            paths: dedup_paths(vscode_ext_paths),
        });

        if include_shell {
            let mut shell_paths = vec![
                h.join(".bash_history"),
                h.join(".zsh_history"),
                h.join(".local").join("share").join("fish").join("fish_history"),
            ];
            if let Some(ref c) = config {
                shell_paths.push(
                    c.join("Microsoft")
                        .join("Windows")
                        .join("PowerShell")
                        .join("PSReadLine")
                        .join("ConsoleHost_history.txt"),
                );
            }
            targets.push(AgentTarget {
                id: "shell-history",
                name: "Shell History",
                paths: dedup_paths(shell_paths),
            });
        }
    }

    targets
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

/// Only scan text/log/config/transcript files and skip huge binaries, media, git packs, and backups.
pub fn is_scannable_file(path: &Path) -> bool {
    // Never rescan our own backup folder
    if path.components().any(|c| c.as_os_str() == ".agent-scrub") {
        return false;
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name == ".bash_history"
        || file_name == ".zsh_history"
        || file_name == "fish_history"
        || file_name.ends_with("_history.txt")
        || file_name == ".aider.input.history"
    {
        return true;
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    matches!(
        ext.as_str(),
        "jsonl"
            | "json"
            | "log"
            | "txt"
            | "md"
            | "toml"
            | "yaml"
            | "yml"
            | "env"
            | "cfg"
            | "conf"
            | "ini"
            | "xml"
            | "csv"
            | "sh"
            | "ps1"
            | "zsh"
            | "bash"
    )
}
