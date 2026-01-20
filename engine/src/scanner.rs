//! Multi-pattern PII scanner using Aho-Corasick + regex-automata DFA
//!
//! This module provides the core scanning logic:
//! 1. Fast-reject using Aho-Corasick literal matching
//! 2. DFA-based regex matching (no backtracking)
//! 3. Context validation for confirmed matches

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex_automata::{
    dfa::{dense::DFA, Automaton},
    Input,
};
use std::sync::Arc;

use crate::config::{Rule, RuleType, ScannerConfig};
use crate::{EngineError, Result};

/// Pre-compiled scanner with hot-swappable rules
pub struct PIIScanner {
    /// Fast literal pre-filter using Aho-Corasick
    ac_prefilter: Option<AhoCorasick>,
    /// Pattern DFAs indexed by rule
    patterns: Vec<CompiledPattern>,
}

/// A compiled pattern with its DFA and validator
#[derive(Clone)]
pub struct CompiledPattern {
    pub rule_id: String,
    pub rule_type: RuleType,
    pub dfa: Arc<DFA<Vec<u32>>>,
    pub validator: Option<fn(&str) -> bool>,
    pub action: crate::config::Action,
    pub mask_config: Option<crate::config::MaskConfig>,
    pub hash_config: Option<crate::config::HashConfig>,
}

/// A detected PII match
#[derive(Debug, Clone)]
pub struct PIIMatch {
    /// Byte offset where match starts
    pub start: usize,
    /// Byte offset where match ends (exclusive)
    pub end: usize,
    /// Rule that matched
    pub rule_type: RuleType,
    /// Rule ID for reporting
    pub rule_id: String,
    /// Confidence: 0.0 = pattern only, 1.0 = validated
    pub confidence: f32,
    /// Action to take
    pub action: crate::config::Action,
    /// Mask configuration (if action is MASK)
    pub mask_config: Option<crate::config::MaskConfig>,
    /// Hash configuration (if action is HASH)
    pub hash_config: Option<crate::config::HashConfig>,
}

impl PIIScanner {
    /// Build scanner from configuration
    ///
    /// This is an expensive operation (~10ms) - build once, reuse forever.
    pub fn from_config(config: &ScannerConfig) -> Result<Self> {
        // Collect all literal anchors for Aho-Corasick
        let literals: Vec<&str> = config
            .rules
            .iter()
            .filter(|r| r.enabled)
            .flat_map(|r| r.literal_anchors())
            .collect();

        let ac_prefilter = if literals.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostFirst)
                    .build(&literals)
                    .map_err(|e| EngineError::ScannerBuild(e.to_string()))?,
            )
        };

        // Build DFAs for each enabled rule
        let mut patterns = Vec::with_capacity(config.rules.len());

        for rule in config.rules.iter().filter(|r| r.enabled) {
            let pattern = rule.to_regex_pattern();

            let dfa = DFA::builder()
                .configure(
                    DFA::config()
                        .minimize(true)    // Smaller automaton
                        .accelerate(true), // SIMD acceleration
                )
                .build(pattern)
                .map_err(|e| EngineError::Regex(e.to_string()))?;

            patterns.push(CompiledPattern {
                rule_id: rule.id.clone(),
                rule_type: rule.rule_type,
                dfa: Arc::new(dfa),
                validator: rule.validator_fn(),
                action: rule.action,
                mask_config: rule.mask_config.clone(),
                hash_config: rule.hash_config.clone(),
            });
        }

        Ok(Self {
            ac_prefilter,
            patterns,
        })
    }

    /// Quick check - does this input potentially contain PII?
    ///
    /// Uses Aho-Corasick to scan for literal anchors.
    /// If none found, we can skip expensive regex matching.
    #[inline(always)]
    pub fn fast_reject(&self, input: &[u8]) -> bool {
        match &self.ac_prefilter {
            Some(ac) => ac.find(input).is_none(),
            None => false, // No prefilter = must do full scan
        }
    }

    /// Scan input for all PII matches
    ///
    /// Returns an iterator over matches. This is zero-allocation
    /// for the common case of no matches.
    pub fn scan<'a>(&'a self, input: &'a [u8]) -> Vec<PIIMatch> {
        let mut matches = Vec::new();

        // Fast path: no suspicious content
        if self.fast_reject(input) {
            return matches;
        }

        // Try each pattern
        for pattern in &self.patterns {
            self.scan_pattern(input, pattern, &mut matches);
        }

        // Sort by position and deduplicate overlapping matches
        matches.sort_by_key(|m| (m.start, std::cmp::Reverse(m.end)));
        self.deduplicate_matches(&mut matches);

        matches
    }

    fn scan_pattern(&self, input: &[u8], pattern: &CompiledPattern, matches: &mut Vec<PIIMatch>) {
        let mut offset = 0;

        while offset < input.len() {
            let search_input = Input::new(&input[offset..]);

            // DFA search - guaranteed O(n), no backtracking
            match pattern.dfa.try_search_fwd(&search_input) {
                Ok(Some(half_match)) => {
                    let start = offset;
                    let end = offset + half_match.offset();

                    if end > start {
                        // Extract matched text for validation
                        if let Ok(matched_str) = std::str::from_utf8(&input[start..end]) {
                            // Validate with context-aware checker
                            let confidence = match pattern.validator {
                                Some(validator) => {
                                    if validator(matched_str) {
                                        1.0
                                    } else {
                                        0.0
                                    }
                                }
                                None => 0.5, // No validator = medium confidence
                            };

                            if confidence > 0.0 {
                                matches.push(PIIMatch {
                                    start,
                                    end,
                                    rule_type: pattern.rule_type,
                                    rule_id: pattern.rule_id.clone(),
                                    confidence,
                                    action: pattern.action,
                                    mask_config: pattern.mask_config.clone(),
                                    hash_config: pattern.hash_config.clone(),
                                });
                            }
                        }
                    }

                    offset = end.max(offset + 1);
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }

    /// Remove overlapping matches, keeping the most specific one
    fn deduplicate_matches(&self, matches: &mut Vec<PIIMatch>) {
        if matches.len() <= 1 {
            return;
        }

        let mut i = 0;
        while i < matches.len() {
            let mut j = i + 1;
            while j < matches.len() {
                // Check for overlap
                if matches[j].start < matches[i].end {
                    // Keep the one with higher confidence, or shorter match
                    if matches[j].confidence > matches[i].confidence
                        || (matches[j].confidence == matches[i].confidence
                            && matches[j].end - matches[j].start
                                < matches[i].end - matches[i].start)
                    {
                        matches.swap(i, j);
                    }
                    matches.remove(j);
                } else {
                    j += 1;
                }
            }
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Action, HashConfig, MaskConfig, Rule, ScannerSettings};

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
                    mask_config: Some(MaskConfig::default()),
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
    fn test_scanner_build() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();
        assert_eq!(scanner.patterns.len(), 2);
    }

    #[test]
    fn test_fast_reject_no_pii() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();

        // No @ sign, no credit card prefixes
        assert!(scanner.fast_reject(b"hello world"));
        assert!(scanner.fast_reject(b"just some random text"));
    }

    #[test]
    fn test_fast_reject_has_pii() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();

        // Contains @ sign
        assert!(!scanner.fast_reject(b"email@example.com"));
        // Contains credit card prefix
        assert!(!scanner.fast_reject(b"card is 4532015112830366"));
    }

    #[test]
    fn test_scan_email() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();

        let input = b"contact us at john.doe@example.com for info";
        let matches = scanner.scan(input);

        assert!(!matches.is_empty());
        // Should find the email
        let email_match = matches.iter().find(|m| m.rule_type == RuleType::Email);
        assert!(email_match.is_some());
    }

    #[test]
    fn test_scan_credit_card_valid() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();

        // Valid Visa number (passes Luhn)
        let input = b"card: 4532015112830366";
        let matches = scanner.scan(input);

        let cc_match = matches.iter().find(|m| m.rule_type == RuleType::CreditCard);
        assert!(cc_match.is_some());
        assert_eq!(cc_match.unwrap().confidence, 1.0); // Luhn passed
    }

    #[test]
    fn test_scan_credit_card_invalid() {
        let config = test_config();
        let scanner = PIIScanner::from_config(&config).unwrap();

        // Invalid card number (fails Luhn)
        let input = b"card: 1234567890123456";
        let matches = scanner.scan(input);

        // Should not match because Luhn check fails
        let cc_match = matches.iter().find(|m| m.rule_type == RuleType::CreditCard);
        assert!(cc_match.is_none());
    }
}
