# RedactGuard

> **PII Detection Engine** - High-performance PII detection and redaction engine (Native + WASM).

---

**RedactGuard** is a Rust-based PII detection and redaction engine designed for high-throughput API gateways and edge environments. It features Aho-Corasick pattern matching and SIMD optimizations for sub-millisecond scans.

## 🏗 Architecture

- **Engine (Rust)** : Core scanning logic using Aho-Corasick and Regex automata.
- **API (Go)**      : Gateway wrapper for RESTful access (optional).
- **WASM**          : WebAssembly target for browser/edge deployment.

## 🛠 Tech Stack

- **Core**          : Rust (SIMD, Aho-Corasick)
- **Serialization** : `simd-json`
- **Security**      : `zeroize` for memory safety

## 🚀 Getting Started

```bash
cd engine
cargo test
cargo run --release
```

## 🧪 Performance
Target: **<1ms** per 10KB JSON.

## 📄 License
MIT
