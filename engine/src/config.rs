//! Configuration types for the PII scanner

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Scanner configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    pub version: String,
    pub scanner: ScannerSettings,
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub field_overrides: std::collections::HashMap<String, Override>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerSettings {
    #[serde(default = "default_max_size")]
    pub max_input_size_bytes: usize,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_parallel_threshold")]
    pub parallel_threshold_bytes: usize,
}

fn default_max_size() -> usize {
    1_048_576 // 1MB
}

fn default_timeout() -> u64 {
    50
}

fn default_parallel_threshold() -> usize {
    10_240 // 10KB
}

impl Default for ScannerSettings {
    fn default() -> Self {
        Self {
            max_input_size_bytes: default_max_size(),
            timeout_ms: default_timeout(),
            parallel_threshold_bytes: default_parallel_threshold(),
        }
    }
}

/// A single detection rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    #[serde(rename = "type")]
    pub rule_type: RuleType,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: Action,
    #[serde(default)]
    pub mask_config: Option<MaskConfig>,
    #[serde(default)]
    pub hash_config: Option<HashConfig>,
}

fn default_true() -> bool {
    true
}

impl Rule {
    /// Get literal anchors for Aho-Corasick fast-reject
    pub fn literal_anchors(&self) -> Vec<&'static str> {
        match self.rule_type {
            RuleType::Email => vec!["@"],
            RuleType::CreditCard => vec!["4", "5", "3", "6"], // Visa, MC, Amex, Discover prefixes
            RuleType::IdCardId => vec![],                     // No reliable anchor
            RuleType::PhoneId => vec!["+62", "62", "08"],
            RuleType::IpAddress => vec!["."],
            RuleType::Jwt => vec!["eyJ"],
            RuleType::AwsKey => vec!["AKIA", "ASIA"],
        }
    }

    /// Convert rule type to regex pattern
    pub fn to_regex_pattern(&self) -> &'static str {
        match self.rule_type {
            RuleType::Email => r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            RuleType::CreditCard => r"\b[3-6]\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
            RuleType::IdCardId => r"\b\d{16}\b", // NIK is 16 digits
            RuleType::PhoneId => r"(?:\+62|62|0)8\d{8,11}",
            RuleType::IpAddress => r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
            RuleType::Jwt => r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
            RuleType::AwsKey => r"(?:AKIA|ASIA)[A-Z0-9]{16}",
        }
    }

    /// Get validator function for this rule type
    pub fn validator_fn(&self) -> Option<fn(&str) -> bool> {
        match self.rule_type {
            RuleType::CreditCard => Some(crate::validators::luhn_check),
            RuleType::IdCardId => Some(crate::validators::validate_nik),
            RuleType::Email => Some(crate::validators::validate_email_domain),
            RuleType::IpAddress => Some(crate::validators::validate_ip_range),
            _ => None,
        }
    }
}

/// Types of PII that can be detected
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[repr(u8)]
pub enum RuleType {
    Email = 0,
    CreditCard = 1,
    IdCardId = 2,
    PhoneId = 3,
    IpAddress = 4,
    Jwt = 5,
    AwsKey = 6,
}

/// Action to take when PII is detected
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    Mask,
    Hash,
    Drop,
    DropField,
    Preserve,
}

/// Configuration for masking
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskConfig {
    #[serde(default)]
    pub show_first: usize,
    #[serde(default)]
    pub show_last: usize,
    #[serde(default = "default_mask_char")]
    pub mask_char: char,
    #[serde(default)]
    pub preserve_domain: bool,
}

fn default_mask_char() -> char {
    '*'
}

impl Default for MaskConfig {
    fn default() -> Self {
        Self {
            show_first: 1,
            show_last: 0,
            mask_char: '*',
            preserve_domain: false,
        }
    }
}

/// Configuration for hashing
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct HashConfig {
    #[serde(default = "default_algorithm")]
    pub algorithm: String,
    #[serde(default)]
    pub salt_from_env: Option<String>,
    #[serde(default = "default_truncate")]
    pub truncate: usize,
}

fn default_algorithm() -> String {
    "SHA256".to_string()
}

fn default_truncate() -> usize {
    12
}

impl Default for HashConfig {
    fn default() -> Self {
        Self {
            algorithm: default_algorithm(),
            salt_from_env: None,
            truncate: default_truncate(),
        }
    }
}

/// Field-level override
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Override {
    pub action: Action,
}

impl ScannerConfig {
    /// Validate configuration
    pub fn validate(&self) -> crate::Result<()> {
        if self.rules.is_empty() {
            return Err(crate::EngineError::InvalidConfig(
                "at least one rule is required".to_string(),
            ));
        }

        for rule in &self.rules {
            if rule.action == Action::Mask && rule.mask_config.is_none() {
                return Err(crate::EngineError::InvalidConfig(format!(
                    "rule '{}' has MASK action but no mask_config",
                    rule.id
                )));
            }
            if rule.action == Action::Hash && rule.hash_config.is_none() {
                return Err(crate::EngineError::InvalidConfig(format!(
                    "rule '{}' has HASH action but no hash_config",
                    rule.id
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_config() {
        let json = r#"{
            "version": "1.0",
            "scanner": {
                "max_input_size_bytes": 1048576,
                "timeout_ms": 50
            },
            "rules": [
                {
                    "id": "email",
                    "type": "EMAIL",
                    "action": "MASK",
                    "mask_config": {
                        "show_first": 1,
                        "preserve_domain": true
                    }
                }
            ]
        }"#;

        let config: ScannerConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.version, "1.0");
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].rule_type, RuleType::Email);
    }
}
