//! Context-aware validators for PII detection
//!
//! These validators reduce false positives by checking structural validity:
//! - Luhn algorithm for credit cards
//! - NIK (Indonesian ID) format validation
//! - Email domain validation
//! - IP address range validation

/// Luhn Algorithm - Validates credit card numbers
///
/// The Luhn algorithm (also known as the mod-10 algorithm) is a checksum
/// formula used to validate credit card numbers.
///
/// # Example
/// ```
/// use redact_engine::validators::luhn_check;
/// assert!(luhn_check("4532015112830366"));  // Valid Visa
/// assert!(!luhn_check("1234567890123456")); // Invalid
/// ```
#[inline]
pub fn luhn_check(input: &str) -> bool {
    let mut sum = 0u32;
    let mut is_second = false;

    // Process from right to left, ignoring non-digits
    for c in input.chars().rev() {
        if let Some(d) = c.to_digit(10) {
            let mut digit = d;

            if is_second {
                digit *= 2;
                if digit > 9 {
                    digit -= 9;
                }
            }

            sum += digit;
            is_second = !is_second;
        }
    }

    sum > 0 && sum % 10 == 0
}

/// Indonesian NIK (Nomor Induk Kependudukan) validation
///
/// Format: PPKKCC-DDMMYY-XXXX (16 digits)
/// - PP = Province code (01-94)
/// - KK = Regency code
/// - CC = District code
/// - DDMMYY = Birth date (females add 40 to DD)
/// - XXXX = Sequence number
///
/// # Example
/// ```
/// use redact_engine::validators::validate_nik;
/// assert!(validate_nik("3275014501900001"));  // Valid NIK
/// assert!(!validate_nik("0000000000000000")); // Invalid province
/// ```
pub fn validate_nik(nik: &str) -> bool {
    let digits: Vec<u8> = nik
        .chars()
        .filter(|c| c.is_ascii_digit())
        .map(|c| c as u8 - b'0')
        .collect();

    if digits.len() != 16 {
        return false;
    }

    // Province code (first 2 digits) must be valid (01-94)
    let province = digits[0] as u16 * 10 + digits[1] as u16;
    if province == 0 || province > 94 {
        return false;
    }

    // Birth date validation (digits 6-11: DDMMYY)
    let day = digits[6] as u16 * 10 + digits[7] as u16;
    let month = digits[8] as u16 * 10 + digits[9] as u16;

    // Female NIK adds 40 to day
    let actual_day = if day > 40 { day - 40 } else { day };

    if actual_day == 0 || actual_day > 31 {
        return false;
    }
    if month == 0 || month > 12 {
        return false;
    }

    true
}

/// Quick email domain validation
///
/// Checks basic domain structure without full RFC 5322 compliance.
/// This is intentionally fast for high-throughput scanning.
#[inline]
pub fn validate_email_domain(email: &str) -> bool {
    if let Some(at_pos) = email.rfind('@') {
        let domain = &email[at_pos + 1..];
        // Must have at least one dot, no consecutive dots
        domain.len() >= 3
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && !domain.contains("..")
    } else {
        false
    }
}

/// Validate IP address is not a private/reserved range
///
/// Returns true if the IP is a valid public IPv4 address.
/// Returns false for:
/// - Private ranges (10.x.x.x, 172.16-31.x.x, 192.168.x.x)
/// - Loopback (127.x.x.x)
/// - Link-local (169.254.x.x)
/// - Invalid octets (> 255)
pub fn validate_ip_range(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }

    let octets: Vec<u8> = match parts.iter().map(|p| p.parse::<u8>()).collect() {
        Ok(o) => o,
        Err(_) => return false,
    };

    // Check for private/special ranges
    match (octets[0], octets[1]) {
        (10, _) => false,                                       // Private Class A
        (172, 16..=31) => false,                                // Private Class B
        (192, 168) => false,                                    // Private Class C
        (127, _) => false,                                      // Loopback
        (169, 254) => false,                                    // Link-local
        (0, _) => false,                                        // Invalid
        (255, 255) if octets[2] == 255 && octets[3] == 255 => false, // Broadcast
        _ => true,
    }
}

/// Validate JWT structure (basic check)
#[inline]
pub fn validate_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 3 && parts[0].starts_with("eyJ") && parts[1].starts_with("eyJ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_luhn_valid_cards() {
        // Valid test card numbers
        assert!(luhn_check("4532015112830366")); // Visa
        assert!(luhn_check("5425233430109903")); // Mastercard
        assert!(luhn_check("374245455400126"));  // Amex
        assert!(luhn_check("6011000990139424")); // Discover

        // With spaces/dashes
        assert!(luhn_check("4532-0151-1283-0366"));
        assert!(luhn_check("4532 0151 1283 0366"));
    }

    #[test]
    fn test_luhn_invalid_cards() {
        assert!(!luhn_check("1234567890123456")); // Random digits
        assert!(!luhn_check("4532015112830367")); // Off by one
        assert!(!luhn_check("0000000000000000")); // All zeros
        assert!(!luhn_check(""));                 // Empty
    }

    #[test]
    fn test_nik_valid() {
        // Valid NIK format
        assert!(validate_nik("3275014501900001")); // Province 32
        assert!(validate_nik("1101010101010001")); // Province 11
    }

    #[test]
    fn test_nik_invalid() {
        assert!(!validate_nik("0000000000000000")); // Invalid province
        assert!(!validate_nik("9999999999999999")); // Province > 94
        assert!(!validate_nik("3275019901900001")); // Invalid day (99)
        assert!(!validate_nik("3275010013900001")); // Invalid month (13)
        assert!(!validate_nik("123456789"));        // Too short
    }

    #[test]
    fn test_email_domain_valid() {
        assert!(validate_email_domain("test@example.com"));
        assert!(validate_email_domain("user@sub.domain.co.id"));
    }

    #[test]
    fn test_email_domain_invalid() {
        assert!(!validate_email_domain("test@"));
        assert!(!validate_email_domain("test@.com"));
        assert!(!validate_email_domain("test@domain."));
        assert!(!validate_email_domain("test@domain..com"));
        assert!(!validate_email_domain("nodomain"));
    }

    #[test]
    fn test_ip_range_valid() {
        assert!(validate_ip_range("8.8.8.8"));     // Google DNS
        assert!(validate_ip_range("1.1.1.1"));     // Cloudflare
        assert!(validate_ip_range("203.0.113.1")); // Documentation range
    }

    #[test]
    fn test_ip_range_private() {
        assert!(!validate_ip_range("10.0.0.1"));      // Private A
        assert!(!validate_ip_range("172.16.0.1"));    // Private B
        assert!(!validate_ip_range("192.168.1.1"));   // Private C
        assert!(!validate_ip_range("127.0.0.1"));     // Loopback
        assert!(!validate_ip_range("169.254.1.1"));   // Link-local
    }
}
