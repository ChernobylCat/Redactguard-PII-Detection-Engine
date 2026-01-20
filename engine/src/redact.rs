//! Redaction logic - applying masks, hashes, and drops to PII
//!
//! This module handles the actual transformation of detected PII
//! according to the configured action.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::config::{Action, HashConfig, MaskConfig};
use crate::scanner::PIIMatch;

/// Result of a redaction operation
#[derive(Debug, Clone)]
pub struct RedactionResult {
    /// The redacted value
    pub redacted: String,
    /// Original length (for reporting)
    pub original_length: usize,
}

/// Apply redaction to a matched value
pub fn apply_redaction(original: &str, pii_match: &PIIMatch) -> RedactionResult {
    let default_mask_config = MaskConfig::default();
    let default_hash_config = HashConfig::default();
    
    let redacted = match pii_match.action {
        Action::Mask => {
            let config = pii_match.mask_config.as_ref().unwrap_or(&default_mask_config);
            mask_value(original, config)
        }
        Action::Hash => {
            let config = pii_match.hash_config.as_ref().unwrap_or(&default_hash_config);
            hash_value(original, config)
        }
        Action::Drop => "[REDACTED]".to_string(),
        Action::DropField => String::new(), // Field will be removed
        Action::Preserve => original.to_string(),
    };

    RedactionResult {
        redacted,
        original_length: original.len(),
    }
}

/// Mask a value according to configuration
///
/// Examples:
/// - `john.doe@example.com` -> `j***@example.com` (preserve_domain=true)
/// - `4532015112830366` -> `4532****0366` (show_first=4, show_last=4)
fn mask_value(value: &str, config: &MaskConfig) -> String {
    // Handle email specially if preserve_domain is set
    if config.preserve_domain {
        if let Some(at_pos) = value.rfind('@') {
            let local = &value[..at_pos];
            let domain = &value[at_pos..];

            let masked_local = mask_string(local, config.show_first, config.show_last, config.mask_char);
            return format!("{}{}", masked_local, domain);
        }
    }

    mask_string(value, config.show_first, config.show_last, config.mask_char)
}

/// Mask a string, showing first N and last M characters
fn mask_string(value: &str, show_first: usize, show_last: usize, mask_char: char) -> String {
    let chars: Vec<char> = value.chars().collect();
    let len = chars.len();

    if len <= show_first + show_last {
        // Too short to mask effectively, mask everything
        return mask_char.to_string().repeat(len);
    }

    let mut result = String::with_capacity(len);

    // First N characters
    for c in chars.iter().take(show_first) {
        result.push(*c);
    }

    // Masked middle
    for _ in show_first..(len - show_last) {
        result.push(mask_char);
    }

    // Last M characters
    for c in chars.iter().skip(len - show_last) {
        result.push(*c);
    }

    result
}

/// Hash a value according to configuration
///
/// Returns format: `sha256:truncated_hash`
fn hash_value(value: &str, config: &HashConfig) -> String {
    // Get salt from environment if configured
    let salt = config
        .salt_from_env
        .as_ref()
        .and_then(|env_var| std::env::var(env_var).ok())
        .unwrap_or_default();

    // Compute hash
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(value.as_bytes());
    let hash = hasher.finalize();

    // Convert to hex and truncate
    let hex_hash = hex::encode(hash);
    let truncated = if config.truncate > 0 && config.truncate < hex_hash.len() {
        &hex_hash[..config.truncate]
    } else {
        &hex_hash
    };

    // Clear sensitive data
    let mut salt_copy = salt;
    salt_copy.zeroize();

    format!("sha256:{}", truncated)
}

/// Apply all redactions to a JSON string
///
/// This function takes the original JSON and a list of matches,
/// and returns the redacted JSON.
pub fn redact_json(original: &str, matches: &[PIIMatch]) -> String {
    if matches.is_empty() {
        return original.to_string();
    }

    // Sort matches by start position (descending) to replace from end to start
    let mut sorted_matches: Vec<_> = matches.iter().collect();
    sorted_matches.sort_by(|a, b| b.start.cmp(&a.start));

    let mut result = original.to_string();

    for m in sorted_matches {
        if m.action == Action::DropField {
            // TODO: Implement field dropping (requires JSON structure awareness)
            continue;
        }

        if m.start < result.len() && m.end <= result.len() {
            let matched_value = &result[m.start..m.end];
            let redaction = apply_redaction(matched_value, m);
            result.replace_range(m.start..m.end, &redaction.redacted);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleType;

    #[test]
    fn test_mask_email_preserve_domain() {
        let config = MaskConfig {
            show_first: 1,
            show_last: 0,
            mask_char: '*',
            preserve_domain: true,
        };

        let masked = mask_value("john.doe@example.com", &config);
        assert_eq!(masked, "j*******@example.com");
    }

    #[test]
    fn test_mask_credit_card() {
        let config = MaskConfig {
            show_first: 4,
            show_last: 4,
            mask_char: '*',
            preserve_domain: false,
        };

        let masked = mask_value("4532015112830366", &config);
        assert_eq!(masked, "4532********0366");
    }

    #[test]
    fn test_mask_short_string() {
        let config = MaskConfig {
            show_first: 4,
            show_last: 4,
            mask_char: '*',
            preserve_domain: false,
        };

        // String shorter than show_first + show_last
        let masked = mask_value("short", &config);
        assert_eq!(masked, "*****");
    }

    #[test]
    fn test_hash_value() {
        let config = HashConfig {
            algorithm: "SHA256".to_string(),
            salt_from_env: None,
            truncate: 12,
        };

        let hashed = hash_value("test@example.com", &config);
        assert!(hashed.starts_with("sha256:"));
        assert_eq!(hashed.len(), 7 + 12); // "sha256:" + 12 chars
    }

    #[test]
    fn test_apply_redaction_drop() {
        let pii_match = PIIMatch {
            start: 0,
            end: 16,
            rule_type: RuleType::PhoneId,
            rule_id: "phone".to_string(),
            confidence: 1.0,
            action: Action::Drop,
            mask_config: None,
            hash_config: None,
        };

        let result = apply_redaction("+6281234567890", &pii_match);
        assert_eq!(result.redacted, "[REDACTED]");
    }

    #[test]
    fn test_redact_json() {
        let json = r#"{"email": "john@example.com", "name": "John"}"#;

        let matches = vec![PIIMatch {
            start: 11,
            end: 27,
            rule_type: RuleType::Email,
            rule_id: "email".to_string(),
            confidence: 1.0,
            action: Action::Mask,
            mask_config: Some(MaskConfig {
                show_first: 1,
                show_last: 0,
                mask_char: '*',
                preserve_domain: true,
            }),
            hash_config: None,
        }];

        let redacted = redact_json(json, &matches);
        assert!(redacted.contains("j***@example.com"));
    }
}
