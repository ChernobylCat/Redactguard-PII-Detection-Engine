use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use redact_engine::{
    config::{Action, MaskConfig, Rule, RuleType, ScannerConfig, ScannerSettings},
    RedactEngine,
};

fn create_test_config() -> ScannerConfig {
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
                action: Action::Mask,
                mask_config: Some(MaskConfig {
                    show_first: 4,
                    show_last: 4,
                    mask_char: '*',
                    preserve_domain: false,
                }),
                hash_config: None,
            },
            Rule {
                id: "nik".to_string(),
                rule_type: RuleType::IdCardId,
                enabled: true,
                action: Action::Mask,
                mask_config: Some(MaskConfig {
                    show_first: 6,
                    show_last: 0,
                    mask_char: 'X',
                    preserve_domain: false,
                }),
                hash_config: None,
            },
        ],
        field_overrides: Default::default(),
    }
}

// Test payloads
const SMALL_CLEAN: &str = r#"{"name": "John Doe", "age": 30, "active": true}"#;

const SMALL_PII: &str = r#"{"email": "john.doe@example.com", "card": "4532015112830366"}"#;

const MEDIUM_CLEAN: &str = r#"{
    "users": [
        {"name": "Alice", "age": 25, "role": "admin"},
        {"name": "Bob", "age": 30, "role": "user"},
        {"name": "Charlie", "age": 35, "role": "guest"}
    ],
    "metadata": {
        "created_at": "2024-01-01",
        "version": "1.0",
        "tags": ["important", "verified", "production"]
    }
}"#;

const MEDIUM_PII: &str = r#"{
    "users": [
        {"name": "Alice", "email": "alice@example.com", "card": "4532015112830366"},
        {"name": "Bob", "email": "bob@test.org", "nik": "3275014501900001"},
        {"name": "Charlie", "phone": "+6281234567890", "email": "charlie@domain.co.id"}
    ],
    "metadata": {
        "created_at": "2024-01-01",
        "admin_email": "admin@internal.example.com"
    }
}"#;

fn benchmark_fast_reject(c: &mut Criterion) {
    let engine = RedactEngine::new(create_test_config()).unwrap();

    let mut group = c.benchmark_group("fast_reject");
    group.throughput(Throughput::Bytes(SMALL_CLEAN.len() as u64));

    group.bench_function("clean_small", |b| {
        b.iter(|| engine.scrub(black_box(SMALL_CLEAN)))
    });

    group.throughput(Throughput::Bytes(MEDIUM_CLEAN.len() as u64));
    group.bench_function("clean_medium", |b| {
        b.iter(|| engine.scrub(black_box(MEDIUM_CLEAN)))
    });

    group.finish();
}

fn benchmark_scrub_pii(c: &mut Criterion) {
    let engine = RedactEngine::new(create_test_config()).unwrap();

    let mut group = c.benchmark_group("scrub_pii");
    group.throughput(Throughput::Bytes(SMALL_PII.len() as u64));

    group.bench_function("pii_small", |b| {
        b.iter(|| engine.scrub(black_box(SMALL_PII)))
    });

    group.throughput(Throughput::Bytes(MEDIUM_PII.len() as u64));
    group.bench_function("pii_medium", |b| {
        b.iter(|| engine.scrub(black_box(MEDIUM_PII)))
    });

    group.finish();
}

fn benchmark_validators(c: &mut Criterion) {
    use redact_engine::validators::{luhn_check, validate_email_domain, validate_nik};

    let mut group = c.benchmark_group("validators");

    group.bench_function("luhn_valid", |b| {
        b.iter(|| luhn_check(black_box("4532015112830366")))
    });

    group.bench_function("luhn_invalid", |b| {
        b.iter(|| luhn_check(black_box("1234567890123456")))
    });

    group.bench_function("nik_valid", |b| {
        b.iter(|| validate_nik(black_box("3275014501900001")))
    });

    group.bench_function("email_valid", |b| {
        b.iter(|| validate_email_domain(black_box("john.doe@example.com")))
    });

    group.finish();
}

fn benchmark_engine_init(c: &mut Criterion) {
    let config = create_test_config();

    c.bench_function("engine_init", |b| {
        b.iter(|| RedactEngine::new(black_box(config.clone())).unwrap())
    });
}

criterion_group!(
    benches,
    benchmark_fast_reject,
    benchmark_scrub_pii,
    benchmark_validators,
    benchmark_engine_init,
);

criterion_main!(benches);
