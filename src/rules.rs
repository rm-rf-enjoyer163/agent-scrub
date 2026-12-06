use std::sync::OnceLock;

use clap::ValueEnum;
use regex::{Regex, RegexSet};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    pub label: &'static str,
    pub severity: Severity,
    pub regex: Regex,
    /// Capture group containing the secret value to mask/redact (0 = full match).
    pub secret_group: usize,
    /// Minimum Shannon entropy required on the captured secret (0.0 = disabled).
    pub min_entropy: f64,
}

pub struct RuleEngine {
    pub set: RegexSet,
    pub rules: Vec<Rule>,
}

struct RuleDef {
    id: &'static str,
    label: &'static str,
    severity: Severity,
    pattern: &'static str,
    secret_group: usize,
    min_entropy: f64,
}

const RULE_DEFS: &[RuleDef] = &[
    RuleDef {
        id: "ANTHROPIC_API_KEY",
        label: "Anthropic API Key",
        severity: Severity::Critical,
        pattern: r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{32,120}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "OPENAI_API_KEY",
        label: "OpenAI API Key",
        severity: Severity::Critical,
        pattern: r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,160}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "OPENAI_LEGACY_KEY",
        label: "OpenAI Legacy API Key",
        severity: Severity::Critical,
        pattern: r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "XAI_API_KEY",
        label: "xAI / Grok API Key",
        severity: Severity::Critical,
        pattern: r"\bxai-[A-Za-z0-9]{40,120}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "OPENROUTER_API_KEY",
        label: "OpenRouter API Key",
        severity: Severity::Critical,
        pattern: r"\bsk-or-v1-[a-fA-F0-9]{64}\b",
        secret_group: 0,
        min_entropy: 3.0,
    },
    RuleDef {
        id: "GOOGLE_API_KEY",
        label: "Google / Gemini API Key",
        severity: Severity::High,
        pattern: r"\bAIza[0-9A-Za-z_\-]{35}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "AWS_ACCESS_KEY_ID",
        label: "AWS Access Key ID",
        severity: Severity::Critical,
        pattern: r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        secret_group: 0,
        min_entropy: 2.8,
    },
    RuleDef {
        id: "AWS_SECRET_ACCESS_KEY",
        label: "AWS Secret Access Key",
        severity: Severity::Critical,
        pattern: r#"(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"#,
        secret_group: 1,
        min_entropy: 3.8,
    },
    RuleDef {
        id: "GITHUB_TOKEN",
        label: "GitHub Token",
        severity: Severity::Critical,
        pattern: r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "GITHUB_FINE_GRAINED_PAT",
        label: "GitHub Fine-Grained PAT",
        severity: Severity::Critical,
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "GITLAB_PAT",
        label: "GitLab Personal Access Token",
        severity: Severity::Critical,
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,64}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "STRIPE_LIVE_KEY",
        label: "Stripe Live Secret Key",
        severity: Severity::Critical,
        pattern: r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,120}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "SLACK_TOKEN",
        label: "Slack API Token",
        severity: Severity::High,
        pattern: r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,40}\b",
        secret_group: 0,
        min_entropy: 3.0,
    },
    RuleDef {
        id: "SLACK_WEBHOOK",
        label: "Slack Webhook URL",
        severity: Severity::High,
        pattern: r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "DISCORD_WEBHOOK",
        label: "Discord Webhook URL",
        severity: Severity::High,
        pattern: r"https://discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{50,80}",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "NPM_TOKEN",
        label: "npm Access Token",
        severity: Severity::Critical,
        pattern: r"\bnpm_[A-Za-z0-9]{36}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "PYPI_TOKEN",
        label: "PyPI Upload Token",
        severity: Severity::Critical,
        pattern: r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{40,200}\b",
        secret_group: 0,
        min_entropy: 3.2,
    },
    RuleDef {
        id: "HUGGINGFACE_TOKEN",
        label: "Hugging Face Token",
        severity: Severity::High,
        pattern: r"\bhf_[A-Za-z0-9]{30,60}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "GROQ_API_KEY",
        label: "Groq API Key",
        severity: Severity::High,
        pattern: r"\bgsk_[A-Za-z0-9]{40,80}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "PERPLEXITY_API_KEY",
        label: "Perplexity API Key",
        severity: Severity::High,
        pattern: r"\bpplx-[A-Za-z0-9]{40,80}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "REPLICATE_TOKEN",
        label: "Replicate API Token",
        severity: Severity::High,
        pattern: r"\br8_[A-Za-z0-9]{32,64}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "LINEAR_API_KEY",
        label: "Linear API Key",
        severity: Severity::High,
        pattern: r"\blin_api_[A-Za-z0-9]{35,64}\b",
        secret_group: 0,
        min_entropy: 3.3,
    },
    RuleDef {
        id: "RESEND_API_KEY",
        label: "Resend API Key",
        severity: Severity::High,
        pattern: r"\bre_[A-Za-z0-9_]{28,64}\b",
        secret_group: 0,
        min_entropy: 3.4,
    },
    RuleDef {
        id: "DB_URI_CREDENTIAL",
        label: "Database URL with Embedded Password",
        severity: Severity::Critical,
        pattern: r#"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[A-Za-z0-9._%+\-]{1,64}:([^@\s"'`\\<>]{8,128})@[A-Za-z0-9.\-]{2,}"#,
        secret_group: 1,
        min_entropy: 2.8,
    },
    RuleDef {
        id: "PEM_PRIVATE_KEY",
        label: "PEM Private Key Block",
        severity: Severity::Critical,
        pattern: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----[A-Za-z0-9+/=\r\n\\n -]{32,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----",
        secret_group: 0,
        min_entropy: 3.0,
    },
    RuleDef {
        id: "JWT_TOKEN",
        label: "JSON Web Token (JWT)",
        severity: Severity::Medium,
        pattern: r"\beyJ[A-Za-z0-9_\-]{12,}\.eyJ[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{20,}\b",
        secret_group: 0,
        min_entropy: 3.6,
    },
    RuleDef {
        id: "GENERIC_SECRET_ENV",
        label: "High-Entropy Secret Assignment",
        severity: Severity::Medium,
        pattern: r#"(?i)\b(?:API_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_TOKEN|SUPABASE_SERVICE_ROLE_KEY|ELEVENLABS_API_KEY|STRIPE_SECRET_KEY)\s*[:=]\s*["']?([A-Za-z0-9_\-/+=]{24,140})["']?"#,
        secret_group: 1,
        min_entropy: 3.9,
    },
];

static ENGINE: OnceLock<RuleEngine> = OnceLock::new();

pub fn engine() -> &'static RuleEngine {
    ENGINE.get_or_init(|| {
        let patterns: Vec<&str> = RULE_DEFS.iter().map(|d| d.pattern).collect();
        let set = RegexSet::new(&patterns).expect("all rule regexes must compile");
        let rules = RULE_DEFS
            .iter()
            .map(|d| Rule {
                id: d.id,
                label: d.label,
                severity: d.severity,
                regex: Regex::new(d.pattern).expect("rule regex must compile"),
                secret_group: d.secret_group,
                min_entropy: d.min_entropy,
            })
            .collect();
        RuleEngine { set, rules }
    })
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn is_likely_placeholder(secret: &str) -> bool {
    let upper = secret.to_ascii_uppercase();
    const IGNORE_TOKENS: &[&str] = &[
        "REDACTED",
        "YOUR_API_KEY",
        "YOUR_KEY",
        "YOUR_TOKEN",
        "YOUR_SECRET",
        "PLACEHOLDER",
        "EXAMPLE",
        "DUMMY",
        "FAKE_KEY",
        "TEST_KEY",
        "CHANGEME",
        "CHANGE_ME",
        "INSERT_HERE",
        "REPLACE_ME",
        "AGENT-SCRUB",
        "XXXXXXXX",
        "00000000",
        "11111111",
        "AAAAAAAA",
        "ABCDEFGH",
        "12345678",
    ];
    if IGNORE_TOKENS.iter().any(|tok| upper.contains(tok)) {
        return true;
    }
    // Reject strings dominated by a single repeated character (e.g. aaaaaaaa...)
    if secret.len() >= 12 {
        let mut counts = [0usize; 256];
        for &b in secret.as_bytes() {
            counts[b as usize] += 1;
        }
        let max_freq = counts.into_iter().max().unwrap_or(0);
        if (max_freq as f64) / (secret.len() as f64) > 0.55 {
            return true;
        }
    }
    false
}

/// Safely masks a detected secret so raw credentials are NEVER printed to stdout or JSON logs.
pub fn mask_secret(rule_id: &str, secret: &str) -> String {
    if rule_id == "PEM_PRIVATE_KEY" {
        return "-----BEGIN PRIVATE KEY-----...-----END PRIVATE KEY-----".to_string();
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let prefix_len = if chars.len() >= 20 { 6 } else { 4 };
    let suffix_len = 4;
    let prefix: String = chars[..prefix_len].iter().collect();
    let suffix: String = chars[chars.len() - suffix_len..].iter().collect();
    format!("{prefix}...{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_provider_keys_without_false_positives() {
        let eng = engine();
        // Construct realistic synthetic keys dynamically so source files contain zero literal secrets
        let fake_anthropic = format!(
            "sk-ant-api03-{}",
            "9Km2pQ7xL4vR8nW1yT6zB3cF5hJ0dG9sA2eU7iO4mN8qW"
        );
        let fake_xai = format!(
            "xai-{}",
            "7hK2mP9qR4vT8wX1zB6cD3fG5jL0nS9uV2yA4eI8oM"
        );
        let fake_db = format!(
            "postgres://prod_admin:{}@db.internal.example:5432/app",
            "K9mP2xQ7vL4nW8rT"
        );
        let placeholder = format!("sk-ant-api03-YOUR_API_KEY_{}", "X".repeat(32));

        let sample = format!(
            "ANTHROPIC={fake_anthropic}\nXAI={fake_xai}\nDB={fake_db}\nDOC={placeholder}\n"
        );

        let matched: Vec<&str> = eng
            .set
            .matches(&sample)
            .iter()
            .map(|idx| eng.rules[idx].id)
            .collect();

        assert!(matched.contains(&"ANTHROPIC_API_KEY"));
        assert!(matched.contains(&"XAI_API_KEY"));
        assert!(matched.contains(&"DB_URI_CREDENTIAL"));
        assert!(is_likely_placeholder(&placeholder));
        assert!(!is_likely_placeholder(&fake_anthropic));
    }

    #[test]
    fn mask_never_leaks_middle() {
        let secret = "xai-9Km2pQ7xL4vR8nW1yT6zB3cF5hJ0dG9sA2eU7iO4";
        let masked = mask_secret("XAI_API_KEY", secret);
        assert_eq!(masked, "xai-9K...7iO4");
        assert!(!masked.contains("L4vR8nW1"));
    }
}
