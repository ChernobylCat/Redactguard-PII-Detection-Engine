//! Main engine - thread-safe with hot-swappable configuration
//!
//! The RedactEngine is the primary interface for the scanner.
//! It uses arc-swap for lock-free atomic configuration updates.

use arc_swap::ArcSwap;
use std::sync::Arc;

use crate::config::ScannerConfig;
use crate::redact::redact_json;
use crate::scanner::PIIScanner;
use crate::{EngineError, Result};

/// Result of a scrub operation
#[derive(Debug, Clone)]
pub struct ScrubResult {
    /// The scrubbed JSON payload
    pub payload: String,
    /// Number of redactions applied
    pub redaction_count: usize,
    /// Details of each redaction
    pub redactions: Vec<RedactionInfo>,
    /// Whether any changes were made
    pub modified: bool,
}

/// Information about a single redaction
#[derive(Debug, Clone)]
pub struct RedactionInfo {
    /// JSONPath to the redacted field
    pub path: String,
    /// Rule that triggered the redaction
    pub rule: String,
    /// Action that was applied
    pub action: String,
    /// Original length of the value
    pub original_length: usize,
}

impl ScrubResult {
    /// Create an unchanged result
    pub fn unchanged(payload: String) -> Self {
        Self {
            payload,
            redaction_count: 0,
            redactions: Vec::new(),
            modified: false,
        }
    }
}

/// Thread-safe redaction engine with atomic config swap
///
/// This engine is designed for high-concurrency use cases:
/// - Lock-free reads using arc-swap
/// - Zero-downtime configuration updates
/// - Pre-compiled patterns for minimal latency
pub struct RedactEngine {
    /// Current scanner (swapped atomically)
    scanner: ArcSwap<PIIScanner>,
    /// Current config for reference
    config: ArcSwap<ScannerConfig>,
}

impl RedactEngine {
    /// Create a new engine with the given configuration
    pub fn new(config: ScannerConfig) -> Result<Self> {
        config.validate()?;
        let scanner = PIIScanner::from_config(&config)?;

        Ok(Self {
            scanner: ArcSwap::from_pointee(scanner),
            config: ArcSwap::from_pointee(config),
        })
    }

    /// Create an engine from a JSON configuration string
    pub fn from_json(config_json: &str) -> Result<Self> {
        let config: ScannerConfig =
            serde_json::from_str(config_json).map_err(|e| EngineError::InvalidConfig(e.to_string()))?;
        Self::new(config)
    }

    /// Hot-swap configuration
    ///
    /// Builds a new scanner in the background, then atomically swaps it in.
    /// Existing requests complete with the old scanner.
    pub fn reload_config(&self, new_config: ScannerConfig) -> Result<()> {
        new_config.validate()?;

        // Build new scanner (this is the expensive part)
        let new_scanner = PIIScanner::from_config(&new_config)?;

        // Atomic swap - zero downtime
        self.scanner.store(Arc::new(new_scanner));
        self.config.store(Arc::new(new_config));

        Ok(())
    }

    /// Reload configuration from JSON
    pub fn reload_config_json(&self, config_json: &str) -> Result<()> {
        let config: ScannerConfig =
            serde_json::from_str(config_json).map_err(|e| EngineError::InvalidConfig(e.to_string()))?;
        self.reload_config(config)
    }

    /// Get current configuration
    pub fn config(&self) -> Arc<ScannerConfig> {
        self.config.load_full()
    }

    /// Scrub PII from a JSON payload
    ///
    /// This is the main entry point for redaction.
    #[inline]
    pub fn scrub(&self, input: &str) -> ScrubResult {
        let scanner = self.scanner.load();

        // Fast path: check for potential PII using literal anchors
        if scanner.fast_reject(input.as_bytes()) {
            return ScrubResult::unchanged(input.to_string());
        }

        // Full scan
        let matches = scanner.scan(input.as_bytes());

        if matches.is_empty() {
            return ScrubResult::unchanged(input.to_string());
        }

        // Build redaction info
        let redactions: Vec<RedactionInfo> = matches
            .iter()
            .map(|m| RedactionInfo {
                path: format!("$.offset[{}:{}]", m.start, m.end), // TODO: use actual JSONPath
                rule: m.rule_id.clone(),
                action: format!("{:?}", m.action),
                original_length: m.end - m.start,
            })
            .collect();

        // Apply redactions
        let payload = redact_json(input, &matches);

        ScrubResult {
            redaction_count: matches.len(),
            redactions,
            modified: true,
            payload,
        }
    }

    /// Scrub bytes directly (for FFI)
    pub fn scrub_bytes(&self, input: &[u8]) -> Result<ScrubResult> {
        let input_str = std::str::from_utf8(input).map_err(|_| EngineError::JsonParse("invalid UTF-8".to_string()))?;
        Ok(self.scrub(input_str))
    }
}

// Thread-safety: RedactEngine can be safely shared across threads
unsafe impl Send for RedactEngine {}
unsafe impl Sync for RedactEngine {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Action, HashConfig, MaskConfig, Rule, RuleType, ScannerSettings};

    fn test_config() -> ScannerConfig {
        ScannerConfig {
            version: "1.0".to_string(),
            scanner: ScannerSettings::default(),
            rules: vec![
                Rule {
                    id: "email".to_string(),
                    rule_type: RuleType::Email,
                    enabled: true,
                    action: Action::Mask,
                    mask_config: Some(MaskConfig {
                        show_first: 1,
                        show_last: 0,
                        mask_char: '*',
                        preserve_domain: true,
                    }),
                    hash_config: None,
                },
                Rule {
                    id: "credit_card".to_string(),
                    rule_type: RuleType::CreditCard,
                    enabled: true,
                    action: Action::Hash,
                    mask_config: None,
                    hash_config: Some(HashConfig::default()),
                },
            ],
            field_overrides: Default::default(),
        }
    }

    #[test]
    fn test_engine_new() {
        let config = test_config();
        let engine = RedactEngine::new(config).unwrap();
        assert_eq!(engine.config().version, "1.0");
    }

    #[test]
    fn test_scrub_no_pii() {
        let engine = RedactEngine::new(test_config()).unwrap();

        let result = engine.scrub(r#"{"name": "John", "age": 30}"#);
        assert!(!result.modified);
        assert_eq!(result.redaction_count, 0);
    }

    #[test]
    fn test_scrub_with_email() {
        let engine = RedactEngine::new(test_config()).unwrap();

        let result = engine.scrub(r#"{"email": "john@example.com"}"#);
        assert!(result.modified);
        assert!(result.redaction_count > 0);
        assert!(result.payload.contains("*"));
    }

    #[test]
    fn test_hot_reload() {
        let engine = RedactEngine::new(test_config()).unwrap();

        // Initial config has 2 rules
        assert_eq!(engine.config().rules.len(), 2);

        // Reload with a config that has only 1 rule
        let new_config = ScannerConfig {
            version: "2.0".to_string(),
            scanner: ScannerSettings::default(),
            rules: vec![Rule {
                id: "email".to_string(),
                rule_type: RuleType::Email,
                enabled: true,
                action: Action::Drop,
                mask_config: None,
                hash_config: None,
            }],
            field_overrides: Default::default(),
        };

        engine.reload_config(new_config).unwrap();

        assert_eq!(engine.config().version, "2.0");
        assert_eq!(engine.config().rules.len(), 1);
    }

    #[test]
    fn test_from_json() {
        let json = r#"{
            "version": "1.0",
            "scanner": {},
            "rules": [
                {
                    "id": "email",
                    "type": "EMAIL",
                    "action": "DROP"
                }
            ]
        }"#;

        let engine = RedactEngine::from_json(json).unwrap();
        assert_eq!(engine.config().rules.len(), 1);
    }
}
