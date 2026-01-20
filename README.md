# RedactGuard - PII Detection Engine

> 🔒 **High-Performance PII Redaction** - A Rust engine for detecting and masking Personally Identifiable Information in JSON documents with sub-millisecond processing.

## 📋 Overview

RedactGuard is a Rust-based PII detection and redaction engine designed for high-throughput API gateways. It uses optimized pattern matching algorithms to detect sensitive data and applies configurable redaction strategies.

### Key Features
- 🦀 **Pure Rust** - FFI-ready (`cdylib` + `rlib`)
- ⚡ **SIMD-Optimized** - Uses `simd-json` for fast parsing
- 🔍 **Pattern Matching** - Aho-Corasick + Regex DFA
- 🔐 **Secure** - Zeroizes sensitive memory on drop
- 📝 **Configurable** - YAML-based rule definitions
- 🎯 **Indonesian PII** - NIK, phone numbers, addresses

---

## 🛠️ Tech Stack

| Dependency | Purpose |
|------------|---------|
| `aho-corasick` | Multi-pattern string matching |
| `regex-automata` | Compiled DFA regex engine |
| `simd-json` | SIMD-accelerated JSON parsing |
| `sha2` | Secure hashing for tokenization |
| `zeroize` | Memory security |
| `arc-swap` | Lock-free config updates |

---

## 📁 Project Structure

```
redactguard/
├── engine/                 # Rust core library
│   ├── src/
│   │   ├── lib.rs          # Public API
│   │   ├── scanner.rs      # Pattern scanning
│   │   ├── redact.rs       # Redaction logic
│   │   ├── config.rs       # Rule configuration
│   │   ├── validators.rs   # PII validators
│   │   └── json_walker.rs  # JSON traversal
│   └── Cargo.toml
├── api/                    # Go API gateway
├── configs/                # Rule definitions
├── bench/                  # Benchmarks
├── deploy/                 # Docker configs
└── scripts/                # Utilities
```

---

## 🚀 Usage

### As a Library
```rust
use redact_engine::{Scanner, ScannerConfig};

let config = ScannerConfig::from_file("rules.yaml")?;
let scanner = Scanner::new(config);

let input = r#"{"email": "john@example.com", "nik": "3171012345670001"}"#;
let (redacted, matches) = scanner.scan_and_redact(input)?;

println!("Redacted: {}", redacted);
// {"email": "j***@example.com", "nik": "[REDACTED]"}
```

---

## ⚙️ Configuration

### Rule Definition (YAML)
```yaml
rules:
  - id: email
    type: email
    pattern: '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    action: mask
    mask_config:
      show_first: 1
      show_last: 0
      preserve_domain: true
      
  - id: nik
    type: NIK
    pattern: '\d{16}'
    validator: nik_checksum
    action: hash
```

### Redaction Actions
| Action | Description |
|--------|-------------|
| `mask` | Replace middle characters with `*` |
| `hash` | SHA256 hash with salt |
| `drop` | Replace with `[REDACTED]` |
| `preserve` | Keep original value |

---

## 🧪 Testing

```bash
cd engine

# Unit tests
cargo test

# Property tests
cargo test --features proptest

# Benchmarks
cargo bench
```

---

## 📊 Performance

Target: **<1ms** per 10KB JSON payload

```
scanner_bench/10kb    time: [0.8 ms 0.82 ms 0.84 ms]
scanner_bench/100kb   time: [7.2 ms 7.4 ms 7.6 ms]
```

---

## 📄 License
MIT
