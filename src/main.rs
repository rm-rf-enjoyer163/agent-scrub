mod rules;
mod scanner;
mod targets;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use rayon::prelude::*;
use serde::Serialize;

use crate::rules::{engine, Severity};
use crate::scanner::{apply_redactions, dir_disk_usage, find_matches_in_text, run_scan, ScanReport};
use crate::targets::discover_agent_targets;

#[derive(Parser)]
#[command(
    name = "agent-scrub",
    version,
    about = "Fast offline Rust CLI to scan and safely redact leaked API keys from local AI coding agent logs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan local AI coding agent caches & transcripts for leaked secrets (read-only)
    Scan {
        /// Optional custom file(s) or directory(ies) to scan instead of auto-discovered AI agents
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,

        /// Also scan local shell histories (.bash_history, .zsh_history, PowerShell PSReadLine)
        #[arg(long)]
        include_shell: bool,

        /// Minimum severity to report
        #[arg(long, value_enum, default_value_t = Severity::Medium)]
        min_severity: Severity,

        /// Skip individual files larger than this limit (MB)
        #[arg(long, default_value_t = 64)]
        max_size_mb: u64,

        /// Output machine-readable JSON (secrets are always masked)
        #[arg(long)]
        json: bool,

        /// Return exit code 2 if any secrets are found (useful for CI/hooks)
        #[arg(long)]
        exit_code: bool,
    },

    /// Safely redact leaked secrets in-place (defaults to dry-run unless --apply is passed)
    Redact {
        /// Optional custom file(s) or directory(ies) to redact instead of auto-discovered AI agents
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,

        /// Actually write atomic in-place redactions (omit for safe dry-run preview)
        #[arg(long)]
        apply: bool,

        /// Skip creating timestamped backups under ~/.agent-scrub/backups/
        #[arg(long)]
        no_backup: bool,

        /// Also include local shell histories
        #[arg(long)]
        include_shell: bool,

        /// Minimum severity to redact
        #[arg(long, value_enum, default_value_t = Severity::Medium)]
        min_severity: Severity,

        /// Skip individual files larger than this limit (MB)
        #[arg(long, default_value_t = 64)]
        max_size_mb: u64,

        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// List supported AI coding agents and discovered local cache sizes on this machine
    Agents {
        /// Include shell histories
        #[arg(long)]
        include_shell: bool,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Benchmark multi-core secret-scanning throughput on synthetic JSONL transcripts
    Benchmark {
        /// Total synthetic corpus size in megabytes
        #[arg(long, default_value_t = 64)]
        mb: usize,
    },
}

#[derive(Serialize)]
struct AgentStatus {
    id: &'static str,
    name: &'static str,
    found: bool,
    scannable_files: usize,
    bytes: u64,
    existing_paths: Vec<String>,
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn print_scan_report(report: &ScanReport) {
    println!(
        "agent-scrub v{} — scanned {} files ({}) in {} ms across {} threads",
        env!("CARGO_PKG_VERSION"),
        report.files_scanned,
        format_bytes(report.bytes_scanned),
        report.elapsed_ms,
        report.threads
    );

    if report.total_findings == 0 {
        println!("\n  Clean: 0 leaked secrets detected.");
        return;
    }

    println!(
        "\n  FOUND {} SECRET(S) across {} file(s)  [CRITICAL: {} | HIGH: {} | MEDIUM: {}]\n",
        report.total_findings,
        report.files_with_findings,
        report.critical_count,
        report.high_count,
        report.medium_count
    );

    // Group findings by agent for clean readability
    let mut by_agent: BTreeMap<&str, Vec<&scanner::Finding>> = BTreeMap::new();
    for f in &report.findings {
        by_agent.entry(f.agent.as_str()).or_default().push(f);
    }

    for (agent, items) in by_agent {
        println!("  [{agent}] ({} match(es))", items.len());
        for f in items {
            println!(
                "    {:8} {:24} {:22} {}:{}",
                f.severity.label(),
                f.rule_id,
                f.masked,
                f.file,
                f.line
            );
        }
        println!();
    }

    println!("  Tip: run `agent-scrub redact` for a dry-run preview, or `agent-scrub redact --apply` to scrub with automatic backups.");
}

fn run_benchmark(total_mb: usize) {
    let _ = engine();
    let chunk_count = total_mb.max(4);
    let base_line = r#"{"type":"assistant","ts":1765000000,"text":"Checking workspace files and running cargo test across modules without any credentials present in this normal log payload."}"#;
    let mut chunk = String::with_capacity(1024 * 1024);
    while chunk.len() < 1024 * 1024 {
        chunk.push_str(base_line);
        chunk.push('\n');
    }
    // Inject one synthetic key in every 8th chunk so both fast-path and capture-path are exercised
    let injected_key = format!("xai-{}", "9Km2pQ7xL4vR8nW1yT6zB3cF5hJ0dG9sA2eU7iO4mN");
    let mut dirty_chunk = chunk.clone();
    dirty_chunk.push_str(&format!("{{\"env\":\"XAI_API_KEY={injected_key}\"}}\n"));

    let chunks: Vec<&str> = (0..chunk_count)
        .map(|i| {
            if i % 8 == 0 {
                dirty_chunk.as_str()
            } else {
                chunk.as_str()
            }
        })
        .collect();

    let total_bytes: usize = chunks.iter().map(|c| c.len()).sum();
    let started = Instant::now();
    let total_hits: usize = chunks
        .par_iter()
        .map(|c| find_matches_in_text(c, Severity::Medium).len())
        .sum();
    let elapsed = started.elapsed().as_secs_f64().max(0.0001);
    let mb_scanned = (total_bytes as f64) / (1024.0 * 1024.0);
    let mb_per_sec = mb_scanned / elapsed;

    println!(
        "agent-scrub benchmark: {:.1} MB scanned in {:.3}s ({:.1} MB/s across {} threads, {} synthetic hits)",
        mb_scanned,
        elapsed,
        mb_per_sec,
        rayon::current_num_threads(),
        total_hits
    );
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            paths,
            include_shell,
            min_severity,
            max_size_mb,
            json,
            exit_code,
        } => {
            let targets = discover_agent_targets(include_shell);
            let report = run_scan(&targets, &paths, min_severity, max_size_mb);

            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("JSON serialization error: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                print_scan_report(&report);
            }

            if exit_code && report.total_findings > 0 {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::Redact {
            paths,
            apply,
            no_backup,
            include_shell,
            min_severity,
            max_size_mb,
            json,
        } => {
            let targets = discover_agent_targets(include_shell);
            let report = run_scan(&targets, &paths, min_severity, max_size_mb);
            match apply_redactions(&report, min_severity, apply, !no_backup) {
                Ok(summary) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).unwrap_or_default()
                        );
                    } else {
                        print_scan_report(&report);
                        if summary.dry_run {
                            println!(
                                "\n  [DRY-RUN] Would redact {} secret(s) across {} file(s). Re-run with `--apply` to execute.",
                                summary.secrets_redacted, summary.files_modified
                            );
                        } else {
                            println!(
                                "\n  [APPLIED] Redacted {} secret(s) across {} file(s).",
                                summary.secrets_redacted, summary.files_modified
                            );
                            if let Some(ref b) = summary.backup_dir {
                                println!("  Backups saved to: {b}");
                            }
                            if !summary.skipped_files.is_empty() {
                                println!(
                                    "  Skipped {} locked/unreadable file(s):",
                                    summary.skipped_files.len()
                                );
                                for s in &summary.skipped_files {
                                    println!("    - {s}");
                                }
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Agents {
            include_shell,
            json,
        } => {
            let targets = discover_agent_targets(include_shell);
            let statuses: Vec<AgentStatus> = targets
                .iter()
                .map(|t| {
                    let existing: Vec<String> = t
                        .paths
                        .iter()
                        .filter(|p| p.exists())
                        .map(|p| p.display().to_string())
                        .collect();
                    let (files, bytes) = dir_disk_usage(&t.paths);
                    AgentStatus {
                        id: t.id,
                        name: t.name,
                        found: !existing.is_empty(),
                        scannable_files: files,
                        bytes,
                        existing_paths: existing,
                    }
                })
                .collect();

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&statuses).unwrap_or_default()
                );
            } else {
                println!("Discovered AI Coding Agent Local Caches:\n");
                for st in &statuses {
                    let badge = if st.found { "FOUND" } else { "  -  " };
                    println!(
                        "  [{}] {:38} {:6} files  {:>10}",
                        badge,
                        st.name,
                        st.scannable_files,
                        format_bytes(st.bytes)
                    );
                }
            }
            ExitCode::SUCCESS
        }

        Commands::Benchmark { mb } => {
            run_benchmark(mb);
            ExitCode::SUCCESS
        }
    }
}
