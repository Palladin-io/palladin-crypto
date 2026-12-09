//! JavaScript-compatible JSON semantics for the canonical Vault plaintext contract.
//!
//! The contract was first defined by the TypeScript client (`JSON.parse`, zod and a
//! canonical sorted-key encoder). These helpers reproduce exactly what that contract
//! accepts and emits: UTF-16 string lengths and ordering, JavaScript `trim`, `JSON.stringify`
//! escaping, and numbers as IEEE-754 doubles that must be safe integers when canonicalized.

use std::cmp::Ordering;

use serde_json::Value;
use unicode_normalization::{IsNormalized, is_nfc_quick};
use zeroize::Zeroize;

use super::PlaintextError;

pub(crate) const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// Strict UTF-8 → JSON value, rejecting duplicate object keys at any depth.
pub(crate) fn parse_json(bytes: &[u8]) -> Result<Value, PlaintextError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PlaintextError::InvalidUtf8)?;
    reject_unpaired_surrogates(text)?;
    reject_duplicate_keys(text)?;
    serde_json::from_str(text).map_err(|_| PlaintextError::InvalidJson)
}

/// JSON text can carry a lone UTF-16 surrogate only as a `\uD800`-style escape (UTF-8 cannot
/// encode one). Readers and writers reject it with this one error, so no client can seal text
/// that another client cannot open.
pub fn reject_unpaired_surrogates(json: &str) -> Result<(), PlaintextError> {
    let bytes = json.as_bytes();
    let escape = |index: usize| -> Option<u16> {
        let digits = bytes.get(index..index + 6)?;
        if digits[0] != b'\\' || digits[1] != b'u' {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(&digits[2..]).ok()?, 16).ok()
    };
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        let Some(unit) = escape(index) else {
            index += 2;
            continue;
        };
        index += 6;
        match unit {
            0xD800..=0xDBFF if matches!(escape(index), Some(0xDC00..=0xDFFF)) => index += 6,
            0xD800..=0xDFFF => return Err(PlaintextError::UnpairedSurrogate),
            _ => {}
        }
    }
    Ok(())
}

/// Port of the TypeScript `rejectDuplicateKeys` scanner (same grammar, same error).
pub(crate) fn reject_duplicate_keys(json: &str) -> Result<(), PlaintextError> {
    let chars: Vec<char> = json.chars().collect();
    let mut scanner = Scanner {
        chars: &chars,
        index: 0,
    };
    scanner.value()?;
    scanner.whitespace();
    if scanner.index != chars.len() {
        return Err(PlaintextError::InvalidJson);
    }
    Ok(())
}

struct Scanner<'a> {
    chars: &'a [char],
    index: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.index).copied()
    }

    fn whitespace(&mut self) {
        while self.peek().is_some_and(is_js_whitespace) {
            self.index += 1;
        }
    }

    fn string(&mut self) -> Result<String, PlaintextError> {
        let start = self.index;
        self.index += 1;
        while self.index < self.chars.len() {
            if self.chars[self.index] == '\\' {
                self.index += 2;
            } else {
                let current = self.chars[self.index];
                self.index += 1;
                if current == '"' {
                    let literal: String = self.chars[start..self.index].iter().collect();
                    return serde_json::from_str::<String>(&literal)
                        .map_err(|_| PlaintextError::InvalidJson);
                }
            }
        }
        Err(PlaintextError::InvalidJson)
    }

    fn value(&mut self) -> Result<(), PlaintextError> {
        self.whitespace();
        match self.peek() {
            Some('{') => {
                self.index += 1;
                self.whitespace();
                let mut keys = std::collections::HashSet::new();
                if self.peek() == Some('}') {
                    self.index += 1;
                    return Ok(());
                }
                loop {
                    self.whitespace();
                    if self.peek() != Some('"') {
                        return Err(PlaintextError::InvalidJson);
                    }
                    let key = self.string()?;
                    if !keys.insert(key.clone()) {
                        return Err(PlaintextError::DuplicateProperty(key));
                    }
                    self.whitespace();
                    if self.next() != Some(':') {
                        return Err(PlaintextError::InvalidJson);
                    }
                    self.value()?;
                    self.whitespace();
                    if self.peek() == Some('}') {
                        self.index += 1;
                        return Ok(());
                    }
                    if self.next() != Some(',') {
                        return Err(PlaintextError::InvalidJson);
                    }
                }
            }
            Some('[') => {
                self.index += 1;
                self.whitespace();
                if self.peek() == Some(']') {
                    self.index += 1;
                    return Ok(());
                }
                loop {
                    self.value()?;
                    self.whitespace();
                    if self.peek() == Some(']') {
                        self.index += 1;
                        return Ok(());
                    }
                    if self.next() != Some(',') {
                        return Err(PlaintextError::InvalidJson);
                    }
                }
            }
            Some('"') => self.string().map(|mut value| value.zeroize()),
            _ => self.literal(),
        }
    }

    fn next(&mut self) -> Option<char> {
        let current = self.peek();
        self.index += 1;
        current
    }

    /// `true|false|null|-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?`
    fn literal(&mut self) -> Result<(), PlaintextError> {
        for word in ["true", "false", "null"] {
            if self.starts_with(word) {
                self.index += word.len();
                return Ok(());
            }
        }
        let start = self.index;
        if self.peek() == Some('-') {
            self.index += 1;
        }
        match self.peek() {
            Some('0') => self.index += 1,
            Some('1'..='9') => self.digits(),
            _ => {
                self.index = start;
                return Err(PlaintextError::InvalidJson);
            }
        }
        if self.peek() == Some('.')
            && self
                .chars
                .get(self.index + 1)
                .is_some_and(char::is_ascii_digit)
        {
            self.index += 1;
            self.digits();
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            let mark = self.index;
            self.index += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.index += 1;
            }
            if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.digits();
            } else {
                self.index = mark;
            }
        }
        Ok(())
    }

    fn digits(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.index += 1;
        }
    }

    fn starts_with(&self, word: &str) -> bool {
        word.chars()
            .enumerate()
            .all(|(offset, expected)| self.chars.get(self.index + offset) == Some(&expected))
    }
}

/// JavaScript `\s`: WhiteSpace and LineTerminator code points.
pub(crate) fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// `String.prototype.trim`.
pub(crate) fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

/// `String.prototype.length` (UTF-16 code units).
pub(crate) fn js_length(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `value === value.normalize('NFC')`.
pub(crate) fn is_nfc(value: &str) -> bool {
    match is_nfc_quick(value.chars()) {
        IsNormalized::Yes => true,
        IsNormalized::No => false,
        IsNormalized::Maybe => unicode_normalization::is_nfc(value),
    }
}

/// JavaScript `<` on strings: UTF-16 code unit order.
pub(crate) fn js_compare(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

pub(crate) fn js_sort(values: &mut [String]) {
    values.sort_by(|left, right| js_compare(left, right));
}

/// A JSON number that is a JavaScript safe integer.
pub(crate) fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_f64()?;
    if number.is_finite() && number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER {
        // In range and integral, so the conversion is exact.
        #[allow(clippy::cast_possible_truncation)]
        Some(number as i64)
    } else {
        None
    }
}

/// The TypeScript `encodeCanonicalVaultJson`: sorted keys (UTF-16 order), no whitespace,
/// `JSON.stringify` string escaping, safe integers only.
/// RFC 8785 (ECMAScript `Number.prototype.toString`) form of a finite non-integral number.
/// Integral values outside the safe range stay rejected, as the TypeScript contract requires.
fn jcs_fraction(number: Option<f64>) -> Result<String, PlaintextError> {
    let number = number
        .filter(|number| number.is_finite() && number.fract() != 0.0)
        .ok_or(PlaintextError::NonCanonicalNumber)?;
    // `{:e}` is Rust's shortest round-trip form, the same digits ECMAScript chooses.
    let scientific = format!("{:e}", number.abs());
    let (mantissa, exponent) = scientific
        .split_once('e')
        .ok_or(PlaintextError::NonCanonicalNumber)?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exponent: i32 = exponent
        .parse()
        .map_err(|_| PlaintextError::NonCanonicalNumber)?;
    let k = i32::try_from(digits.len()).map_err(|_| PlaintextError::NonCanonicalNumber)?;
    let n = exponent + 1;
    let mut text = String::new();
    if number < 0.0 {
        text.push('-');
    }
    if k <= n && n <= 21 {
        text.push_str(&digits);
        text.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        text.push_str(&digits[..n as usize]);
        text.push('.');
        text.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        text.push_str("0.");
        text.extend(std::iter::repeat_n('0', (-n) as usize));
        text.push_str(&digits);
    } else {
        text.push_str(&digits[..1]);
        if k > 1 {
            text.push('.');
            text.push_str(&digits[1..]);
        }
        text.push('e');
        text.push(if n - 1 < 0 { '-' } else { '+' });
        text.push_str(&(n - 1).abs().to_string());
    }
    Ok(text)
}

pub(crate) fn canonical(value: &Value) -> Result<String, PlaintextError> {
    let mut output = String::new();
    write_canonical(value, &mut output)?;
    Ok(output)
}

fn write_canonical(value: &Value, output: &mut String) -> Result<(), PlaintextError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::Number(number) => match safe_integer(value) {
            Some(integer) => output.push_str(&integer.to_string()),
            None => output.push_str(&jcs_fraction(number.as_f64())?),
        },
        Value::String(text) => write_string(text, output),
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(item, output)?;
            }
            output.push(']');
        }
        Value::Object(map) if map.keys().any(|key| key.starts_with("__palladin")) => {
            return Err(if map.contains_key("__palladinNumber") {
                PlaintextError::NonCanonicalNumber
            } else {
                PlaintextError::UnsupportedCanonical
            });
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| js_compare(left, right));
            output.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_string(key, output);
                output.push(':');
                write_canonical(&map[key], output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// `JSON.stringify` for a well-formed string.
pub(crate) fn write_string(text: &str, output: &mut String) {
    output.push('"');
    for c in text.chars() {
        match c {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0C}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (c as u32) < 0x20 => output.push_str(&format!("\\u{:04x}", c as u32)),
            c => output.push(c),
        }
    }
    output.push('"');
}

pub(crate) fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => {
            for (mut key, mut item) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matches_json_stringify_conventions() {
        let value: Value =
            serde_json::from_str(r#"{"b":[1,-0,"\u0001\u2028"],"a":null,"\uE000":1,"😀":2}"#)
                .unwrap();
        // UTF-16 order puts the surrogate pair (0xD83D) before U+E000.
        assert_eq!(
            canonical(&value).unwrap(),
            "{\"a\":null,\"b\":[1,0,\"\\u0001\u{2028}\"],\"😀\":2,\"\u{E000}\":1}"
        );
        assert_eq!(canonical(&serde_json::json!(1.5)).unwrap(), "1.5");
        assert!(canonical(&serde_json::json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn fractions_follow_rfc_8785() {
        // Expected strings are ECMAScript `String(number)` (RFC 8785 section 3.2.2.3).
        for (number, expected) in [
            (0.1, "0.1"),
            (-0.5, "-0.5"),
            (1.5, "1.5"),
            (123.456, "123.456"),
            (0.000001, "0.000001"),
            (0.0000001, "1e-7"),
            (1.0e-7 * 1.5, "1.5e-7"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308 / 3.0e300, "59923104.49541052"),
            (4.35, "4.35"),
            (0.3333333333333333, "0.3333333333333333"),
            (9007199254740.5, "9007199254740.5"),
        ] {
            assert_eq!(
                canonical(&serde_json::json!(number)).unwrap(),
                expected,
                "{number}"
            );
        }
        for rejected in [1e21, 9_007_199_254_740_992.0, -1e300] {
            assert!(
                canonical(&serde_json::json!(rejected)).is_err(),
                "{rejected}"
            );
        }
    }

    #[test]
    fn fractions_match_ecmascript_for_generated_doubles() {
        let document: Value = serde_json::from_str(include_str!(
            "../../../../../vectors/local/jcs-fraction-numbers.json"
        ))
        .unwrap();
        let cases = document["cases"].as_array().unwrap();
        assert!(cases.len() >= 2000);
        for case in cases {
            let bits = u64::from_str_radix(case["bits"].as_str().unwrap(), 16).unwrap();
            let number = f64::from_bits(bits);
            assert_eq!(
                canonical(&serde_json::json!(number)).unwrap(),
                case["string"].as_str().unwrap(),
                "{bits:016x}"
            );
        }
    }

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth() {
        assert!(matches!(
            reject_duplicate_keys(r#"{"a":{"x":1,"x":2}}"#),
            Err(PlaintextError::DuplicateProperty(key)) if key == "x"
        ));
        assert!(reject_duplicate_keys(r#"{"a":"\"","b":[1,{"a":2}]}"#).is_ok());
        assert!(reject_duplicate_keys(r#"{"\u0061":1,"a":2}"#).is_err());
    }

    #[test]
    fn unpaired_surrogate_escapes_are_rejected() {
        for text in [
            r#""\ud800""#,
            r#""\uDBFF x""#,
            r#""\udc00""#,
            r#""a\udfff\ud800""#,
            r#"{"\ud83d":1}"#,
            r#""\ud83d\u0041""#,
        ] {
            assert_eq!(
                parse_json(text.as_bytes()).unwrap_err(),
                PlaintextError::UnpairedSurrogate,
                "{text}"
            );
        }
        for text in [r#""\ud83d\ude00""#, r#""\\ud800""#, r#""😀\u00e9""#] {
            assert!(reject_unpaired_surrogates(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn javascript_string_semantics() {
        assert_eq!(js_trim("\u{FEFF} a \u{3000}"), "a");
        assert_eq!(js_trim("\u{85}a"), "\u{85}a");
        assert_eq!(js_length("😀"), 2);
        assert!(!is_nfc("e\u{301}"));
        assert!(is_nfc("é"));
    }

    #[test]
    fn nfc_uses_current_unicode_tables() {
        assert!(unicode_normalization::UNICODE_VERSION >= (18, 0, 0));
        // Canonical compositions added in Unicode 16: Tulu-Tigalari, Kirat Rai, Gurung Khema.
        for (composed, decomposed) in [
            ("\u{11383}", "\u{11382}\u{113C9}"),
            ("\u{16D68}", "\u{16D67}\u{16D67}"),
            ("\u{16121}", "\u{1611E}\u{1611E}"),
        ] {
            assert!(is_nfc(composed), "{composed:?}");
            assert!(!is_nfc(decomposed), "{decomposed:?}");
        }
        // ZWJ sequences, skin-tone modifiers, flags, keycaps and recent emoji are NFC as-is.
        for emoji in [
            "👩🏽\u{200D}💻",
            "🧑\u{200D}🧑\u{200D}🧒\u{200D}🧒",
            "🏳\u{FE0F}\u{200D}🌈",
            "🇵🇱",
            "1\u{FE0F}\u{20E3}",
            "\u{1FAE9}\u{1FAC6}\u{1FABE}",
        ] {
            assert!(is_nfc(emoji), "{emoji:?}");
        }
        // Combining marks: canonical reordering and composition both make a string non-NFC.
        assert!(!is_nfc("a\u{323}\u{302}"));
        assert!(!is_nfc("a\u{302}\u{323}"));
        assert!(is_nfc("\u{1EAD}"));
        assert!(!is_nfc("\u{1100}\u{1161}"));
        assert!(is_nfc("\u{AC00}"));
        assert!(is_nfc("Zoë\u{0347}"));
    }
}
