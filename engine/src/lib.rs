//! RedactGuard Engine - High-performance PII detection and redaction
//!
//! This crate provides a zero-copy, SIMD-accelerated PII scanner with:
//! - Aho-Corasick for fast literal matching (fast-reject path)
//! - regex-automata DFA for pattern extraction (no backtracking)
//! - Context-aware validators (Luhn, NIK checksum)
//! - Hot-swappable configuration via arc-swap

pub mod config;
pub mod engine;
pub mod ffi;
pub mod json_walker;
pub mod redact;
pub mod scanner;
pub mod validators;

pub use config::{Action, MaskConfig, Rule, RuleType, ScannerConfig};
pub use engine::RedactEngine;
pub use scanner::{PIIMatch, PIIScanner};

/// Result type for engine operations
pub type Result<T> = std::result::Result<T, EngineError>;

/// Engine errors
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("scanner build failed: {0}")]
    ScannerBuild(String),

    #[error("json parse error: {0}")]
    JsonParse(String),

    #[error("regex error: {0}")]
    Regex(String),

    #[error("timeout exceeded")]
    Timeout,
}
