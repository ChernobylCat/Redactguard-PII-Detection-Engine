//! JSON traversal utilities using simd-json
//!
//! Provides efficient JSON walking to extract string values
//! with their JSONPath locations for targeted redaction.

use crate::{EngineError, Result};

/// Location of a string value within JSON
#[derive(Debug, Clone)]
pub struct StringLocation {
    /// JSONPath to the value (e.g., "user.email" or "items[0].name")
    pub path: String,
    /// The string value
    pub value: String,
    /// Byte offset where the value starts in the original JSON
    pub start_offset: usize,
    /// Byte offset where the value ends in the original JSON
    pub end_offset: usize,
}

/// Walks JSON and extracts all string values with their paths
pub struct JsonStringWalker;

impl JsonStringWalker {
    /// Extract all string values from JSON with their paths
    ///
    /// Uses simd-json for SIMD-accelerated parsing when available.
    pub fn walk_strings(input: &[u8]) -> Result<Vec<StringLocation>> {
        // Parse JSON using serde_json (simd-json requires mutable slice)
        let value: serde_json::Value =
            serde_json::from_slice(input).map_err(|e| EngineError::JsonParse(e.to_string()))?;

        let mut locations = Vec::new();
        Self::walk_value(&value, String::new(), input, &mut locations);

        Ok(locations)
    }

    fn walk_value(
        value: &serde_json::Value,
        path: String,
        original: &[u8],
        locations: &mut Vec<StringLocation>,
    ) {
        match value {
            serde_json::Value::String(s) => {
                // Find the string in the original bytes
                // This is a simple approach; a more robust solution would
                // track offsets during parsing
                if let Some(offset) = Self::find_string_offset(original, &path, s) {
                    locations.push(StringLocation {
                        path,
                        value: s.clone(),
                        start_offset: offset,
                        end_offset: offset + s.len(),
                    });
                } else {
                    locations.push(StringLocation {
                        path,
                        value: s.clone(),
                        start_offset: 0,
                        end_offset: 0,
                    });
                }
            }
            serde_json::Value::Object(obj) => {
                for (key, val) in obj.iter() {
                    let new_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{}.{}", path, key)
                    };
                    Self::walk_value(val, new_path, original, locations);
                }
            }
            serde_json::Value::Array(arr) => {
                for (idx, val) in arr.iter().enumerate() {
                    let new_path = format!("{}[{}]", path, idx);
                    Self::walk_value(val, new_path, original, locations);
                }
            }
            _ => {} // Skip numbers, bools, null
        }
    }

    /// Find the byte offset of a string value in JSON
    ///
    /// This is a simplified approach that works for most cases.
    /// A production implementation would track offsets during parsing.
    fn find_string_offset(original: &[u8], _path: &str, value: &str) -> Option<usize> {
        // Search for the quoted string in the JSON
        let search = format!("\"{}\"", value);
        let search_bytes = search.as_bytes();

        original
            .windows(search_bytes.len())
            .position(|w| w == search_bytes)
            .map(|pos| pos + 1) // +1 to skip the opening quote
    }
}

/// SIMD-accelerated JSON walker using simd-json
///
/// This provides higher performance for large JSON payloads
/// by using SIMD instructions for parsing.
#[cfg(feature = "simd")]
pub struct SimdJsonWalker;

#[cfg(feature = "simd")]
impl SimdJsonWalker {
    /// Walk JSON using simd-json
    ///
    /// Note: simd-json requires a mutable slice as it modifies
    /// the input in place for performance.
    pub fn walk_strings(input: &mut [u8]) -> Result<Vec<StringLocation>> {
        use simd_json::BorrowedValue;

        let value: BorrowedValue =
            simd_json::to_borrowed_value(input).map_err(|e| EngineError::JsonParse(e.to_string()))?;

        let mut locations = Vec::new();
        Self::walk_value(&value, String::new(), &mut locations);

        Ok(locations)
    }

    #[cfg(feature = "simd")]
    fn walk_value(
        value: &simd_json::BorrowedValue,
        path: String,
        locations: &mut Vec<StringLocation>,
    ) {
        use simd_json::BorrowedValue;

        match value {
            BorrowedValue::String(s) => {
                locations.push(StringLocation {
                    path,
                    value: s.to_string(),
                    start_offset: 0,
                    end_offset: 0,
                });
            }
            BorrowedValue::Object(obj) => {
                for (key, val) in obj.iter() {
                    let new_path = if path.is_empty() {
                        key.to_string()
                    } else {
                        format!("{}.{}", path, key)
                    };
                    Self::walk_value(val, new_path, locations);
                }
            }
            BorrowedValue::Array(arr) => {
                for (idx, val) in arr.iter().enumerate() {
                    let new_path = format!("{}[{}]", path, idx);
                    Self::walk_value(val, new_path, locations);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_walk_simple_object() {
        let json = br#"{"name": "John", "email": "john@example.com"}"#;
        let locations = JsonStringWalker::walk_strings(json).unwrap();

        assert_eq!(locations.len(), 2);
        assert!(locations.iter().any(|l| l.path == "name" && l.value == "John"));
        assert!(locations
            .iter()
            .any(|l| l.path == "email" && l.value == "john@example.com"));
    }

    #[test]
    fn test_walk_nested_object() {
        let json = br#"{"user": {"name": "John", "contact": {"email": "john@example.com"}}}"#;
        let locations = JsonStringWalker::walk_strings(json).unwrap();

        assert!(locations.iter().any(|l| l.path == "user.name"));
        assert!(locations.iter().any(|l| l.path == "user.contact.email"));
    }

    #[test]
    fn test_walk_array() {
        let json = br#"{"items": ["apple", "banana", "cherry"]}"#;
        let locations = JsonStringWalker::walk_strings(json).unwrap();

        assert_eq!(locations.len(), 3);
        assert!(locations.iter().any(|l| l.path == "items[0]" && l.value == "apple"));
        assert!(locations.iter().any(|l| l.path == "items[1]" && l.value == "banana"));
        assert!(locations.iter().any(|l| l.path == "items[2]" && l.value == "cherry"));
    }

    #[test]
    fn test_walk_mixed() {
        let json = br#"{
            "name": "John",
            "age": 30,
            "active": true,
            "tags": ["developer", "rust"],
            "metadata": null
        }"#;
        let locations = JsonStringWalker::walk_strings(json).unwrap();

        // Should only find strings: name, tags[0], tags[1]
        assert_eq!(locations.len(), 3);
    }
}
