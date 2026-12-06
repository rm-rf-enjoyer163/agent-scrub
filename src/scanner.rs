use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde::Serialize;
use walkdir::WalkDir;

use crate::rules::{engine, is_likely_placeholder, mask_secret, shannon_entropy, Severity};
use crate::targets::{is_scannable_file, AgentTarget};

#[derive(Debug, Clone)]
pub struct RawMatch {
    pub rule_id: &'static str,
    pub rule_label: &'static str,
    pub severity: Severity,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub masked: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub agent: String,
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub rule_label: String,
    pub severity: Severity,
    pub masked: String,
}

#[derive(Debug, Clone)]
struct FileScanResult {
    path: PathBuf,
    bytes: u64,
    findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub elapsed_ms: u128,
    pub threads: usize,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub files_with_findings: usize,
    pub findings: Vec<Finding>,
    #[serde(skip)]
    pub affected_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactSummary {
    pub dry_run: bool,
    pub files_modified: usize,
    pub secrets_redacted: usize,
    pub backup_dir: Option<String>,
    pub skipped_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct CandidateFile {
    agent: String,
    path: PathBuf,
    bytes: u64,
}

pub fn find_matches_in_text(text: &str, min_severity: Severity) -> Vec<RawMatch> {
    let eng = engine();
    let matched_set = eng.prefilter.matches(text);
    if !matched_set.matched_any() {
        return Vec::new();
    }

    let mut candidates: Vec<RawMatch> = Vec::new();
    for rule_idx in matched_set.iter() {
        let rule = &eng.rules[rule_idx];
        if rule.severity < min_severity {
            continue;
        }
        for caps in rule.regex.captures_iter(text) {
            let Some(m) = caps.get(rule.secret_group) else {
                continue;
            };
            let secret = m.as_str();
            if rule.max_len > 0 && secret.len() > rule.max_len {
                continue;
            }
            if is_likely_placeholder(secret) {
                continue;
            }
            if rule.min_entropy > 0.0 && shannon_entropy(secret) < rule.min_entropy {
                continue;
            }
            candidates.push(RawMatch {
                rule_id: rule.id,
                rule_label: rule.label,
                severity: rule.severity,
                start: m.start(),
                end: m.end(),
                line: 1,
                masked: mask_secret(rule.id, secret),
            });
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    // Resolve overlaps deterministically: earliest start, then highest severity, then longest span.
    candidates.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
    });

    let mut resolved: Vec<RawMatch> = Vec::with_capacity(candidates.len());
    for item in candidates {
        if let Some(prev) = resolved.last_mut() {
            if item.start < prev.end {
                // Keep the higher-severity rule if a more specific rule sits inside a broader match
                if item.severity > prev.severity {
                    *prev = item;
                }
                continue;
            }
        }
        resolved.push(item);
    }

    // Compute 1-based line numbers using binary search over newline offsets
    let newline_offsets: Vec<usize> = text
        .bytes()
        .enumerate()
        .filter_map(|(idx, b)| if b == b'\n' { Some(idx) } else { None })
        .collect();

    for m in &mut resolved {
        m.line = newline_offsets.partition_point(|&nl| nl < m.start) + 1;
    }

    resolved
}

fn collect_files(
    targets: &[AgentTarget],
    custom_paths: &[PathBuf],
    max_file_bytes: u64,
) -> Vec<CandidateFile> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut files: Vec<CandidateFile> = Vec::new();

    let mut add_root = |agent_name: &str, root: &Path, custom: bool| {
        if !root.exists() {
            return;
        }
        if root.is_file() {
            if let Ok(meta) = fs::metadata(root) {
                if meta.len() > 0
                    && meta.len() <= max_file_bytes
                    && (custom || is_scannable_file(root))
                    && seen.insert(root.to_path_buf())
                {
                    files.push(CandidateFile {
                        agent: agent_name.to_string(),
                        path: root.to_path_buf(),
                        bytes: meta.len(),
                    });
                }
            }
            return;
        }

        for entry in WalkDir::new(root)
            .follow_links(false)
            .max_depth(8)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_str().unwrap_or("");
                !matches!(
                    name,
                    ".git" | "node_modules" | "target" | ".agent-scrub" | "__pycache__" | "Cache" | "Code Cache" | "GPUCache"
                )
            })
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if !is_scannable_file(p) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.len() == 0 || meta.len() > max_file_bytes {
                    continue;
                }
                if seen.insert(p.to_path_buf()) {
                    files.push(CandidateFile {
                        agent: agent_name.to_string(),
                        path: p.to_path_buf(),
                        bytes: meta.len(),
                    });
                }
            }
        }
    };

    if custom_paths.is_empty() {
        for target in targets {
            for p in &target.paths {
                add_root(target.name, p, false);
            }
        }
    } else {
        for p in custom_paths {
            add_root("Custom Path", p, true);
        }
    }

    files
}

fn scan_candidate(candidate: &CandidateFile, min_severity: Severity) -> Option<FileScanResult> {
    let raw = fs::read(&candidate.path).ok()?;
    // Quick binary sniff (first 1024 bytes)
    let probe_len = raw.len().min(1024);
    if raw[..probe_len].contains(&0) {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let raw_matches = find_matches_in_text(&text, min_severity);

    let file_str = candidate.path.display().to_string();
    let findings: Vec<Finding> = raw_matches
        .iter()
        .map(|m| Finding {
            agent: candidate.agent.clone(),
            file: file_str.clone(),
            line: m.line,
            rule_id: m.rule_id.to_string(),
            rule_label: m.rule_label.to_string(),
            severity: m.severity,
            masked: m.masked.clone(),
        })
        .collect();

    Some(FileScanResult {
        path: candidate.path.clone(),
        bytes: candidate.bytes,
        findings,
    })
}

pub fn run_scan(
    targets: &[AgentTarget],
    custom_paths: &[PathBuf],
    min_severity: Severity,
    max_size_mb: u64,
) -> ScanReport {
    let started = Instant::now();
    // Ensure RegexSet is compiled before parallel scan starts
    let _ = engine();

    let max_bytes = max_size_mb.saturating_mul(1024 * 1024);
    let candidates = collect_files(targets, custom_paths, max_bytes);

    let results: Vec<FileScanResult> = candidates
        .par_iter()
        .filter_map(|c| scan_candidate(c, min_severity))
        .collect();

    let files_scanned = results.len();
    let bytes_scanned: u64 = results.iter().map(|r| r.bytes).sum();

    let mut files_with_findings = 0usize;
    let mut findings: Vec<Finding> = Vec::new();
    let mut affected_files: Vec<PathBuf> = Vec::new();

    for res in results {
        if !res.findings.is_empty() {
            files_with_findings += 1;
            findings.extend(res.findings);
            affected_files.push(res.path);
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.agent.cmp(&b.agent))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    ScanReport {
        files_scanned,
        bytes_scanned,
        elapsed_ms: started.elapsed().as_millis(),
        threads: rayon::current_num_threads(),
        total_findings: findings.len(),
        critical_count,
        high_count,
        medium_count,
        files_with_findings,
        findings,
        affected_files,
    }
}

pub fn redact_text(text: &str, matches: &[RawMatch]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for m in matches {
        if m.start < cursor || m.end > text.len() {
            continue;
        }
        out.push_str(&text[cursor..m.start]);
        out.push_str("[REDACTED:agent-scrub:");
        out.push_str(m.rule_id);
        out.push(']');
        cursor = m.end;
    }
    out.push_str(&text[cursor..]);
    out
}

pub fn apply_redactions(
    report: &ScanReport,
    min_severity: Severity,
    apply: bool,
    create_backup: bool,
) -> Result<RedactSummary, String> {
    if !apply {
        return Ok(RedactSummary {
            dry_run: true,
            files_modified: report.affected_files.len(),
            secrets_redacted: report.total_findings,
            backup_dir: None,
            skipped_files: Vec::new(),
        });
    }

    let backup_root = if create_backup && !report.affected_files.is_empty() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let base = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".agent-scrub")
            .join("backups")
            .join(ts.to_string());
        fs::create_dir_all(&base).map_err(|e| format!("Failed to create backup dir: {e}"))?;
        Some(base)
    } else {
        None
    };

    let mut files_modified = 0usize;
    let mut secrets_redacted = 0usize;
    let mut skipped_files: Vec<String> = Vec::new();

    for (idx, file_path) in report.affected_files.iter().enumerate() {
        let Ok(content) = fs::read_to_string(file_path) else {
            skipped_files.push(file_path.display().to_string());
            continue;
        };

        // Re-scan current contents right before writing so stale offsets are impossible
        let matches = find_matches_in_text(&content, min_severity);
        if matches.is_empty() {
            continue;
        }

        if let Some(ref bdir) = backup_root {
            let fname = file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file.txt");
            let backup_path = bdir.join(format!("{idx:04}_{fname}"));
            fs::write(&backup_path, &content)
                .map_err(|e| format!("Failed to write backup {}: {e}", backup_path.display()))?;
        }

        let cleaned = redact_text(&content, &matches);
        let tmp_name = format!(
            ".{}.agent-scrub.tmp",
            file_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("target")
        );
        let tmp_path = file_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);

        if let Err(e) = fs::write(&tmp_path, &cleaned) {
            skipped_files.push(format!("{} ({e})", file_path.display()));
            continue;
        }
        if let Err(e) = fs::rename(&tmp_path, file_path) {
            let _ = fs::remove_file(&tmp_path);
            skipped_files.push(format!("{} ({e})", file_path.display()));
            continue;
        }

        files_modified += 1;
        secrets_redacted += matches.len();
    }

    Ok(RedactSummary {
        dry_run: false,
        files_modified,
        secrets_redacted,
        backup_dir: backup_root.map(|p| p.display().to_string()),
        skipped_files,
    })
}

pub fn dir_disk_usage(paths: &[PathBuf]) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for root in paths {
        if !root.exists() {
            continue;
        }
        if root.is_file() {
            if seen.insert(root.clone()) {
                if let Ok(m) = fs::metadata(root) {
                    count += 1;
                    bytes += m.len();
                }
            }
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .max_depth(8)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && is_scannable_file(entry.path())
                && seen.insert(entry.path().to_path_buf())
            {
                if let Ok(m) = entry.metadata() {
                    count += 1;
                    bytes += m.len();
                }
            }
        }
    }
    (count, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_jsonl_preserves_valid_json_and_zero_remnants() {
        let tmp_dir = std::env::temp_dir().join("agent_scrub_test_jsonl");
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let fake_gh = format!("ghp_{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4");
        let fake_stripe = format!("sk_live_{}", "9Km2pQ7xL4vR8nW1yT6zB3cF5hJ0dG");
        let fake_db = format!(
            "postgresql://admin:{}@prod.db.internal:5432/main",
            "S3cr3tP4ssW0rd99"
        );

        let line1 = serde_json::json!({
            "role": "user",
            "content": format!("Here is my token {fake_gh} and db {fake_db}")
        });
        let line2 = serde_json::json!({
            "role": "assistant",
            "tool_output": format!("STRIPE_KEY={fake_stripe}")
        });
        let sample = format!("{line1}\n{line2}\n");

        let file_path = tmp_dir.join("session.jsonl");
        fs::write(&file_path, &sample).unwrap();

        let report = run_scan(&[], &[file_path.clone()], Severity::Medium, 64);
        assert_eq!(report.total_findings, 3);
        assert_eq!(report.critical_count, 3);

        // Verify dry-run does not modify the file
        let dry = apply_redactions(&report, Severity::Medium, false, false).unwrap();
        assert!(dry.dry_run);
        assert_eq!(fs::read_to_string(&file_path).unwrap(), sample);

        // Apply atomic redaction
        let res = apply_redactions(&report, Severity::Medium, true, false).unwrap();
        assert!(!res.dry_run);
        assert_eq!(res.files_modified, 1);
        assert_eq!(res.secrets_redacted, 3);

        let cleaned = fs::read_to_string(&file_path).unwrap();
        assert!(!cleaned.contains(&fake_gh));
        assert!(!cleaned.contains(&fake_stripe));
        assert!(!cleaned.contains("S3cr3tP4ssW0rd99"));
        assert!(cleaned.contains("[REDACTED:agent-scrub:GITHUB_TOKEN]"));
        assert!(cleaned.contains("[REDACTED:agent-scrub:STRIPE_LIVE_KEY]"));
        assert!(cleaned.contains("[REDACTED:agent-scrub:DB_URI_CREDENTIAL]"));

        // Every line must still parse as valid JSON!
        for line in cleaned.lines() {
            let parsed: serde_json::Value = serde_json::from_str(line).expect("valid jsonl line");
            assert!(parsed.is_object());
        }

        // Re-scanning cleaned file must yield zero findings
        let rescan = run_scan(&[], &[file_path], Severity::Medium, 64);
        assert_eq!(rescan.total_findings, 0);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
