//! Reading JavaScript values that crossed the wasm boundary as JSON.
//!
//! The TypeScript facade serializes caller objects with three tags so nothing is lost:
//! `{"__palladinBigInt": "<decimal>"}`, `{"__palladinBytes": "<base64>"}` for `Uint8Array`,
//! `{"__palladinUndefined": true}` for a property that is present but `undefined`, and
//! `{"__palladinNumber": "NaN" | "Infinity" | "-Infinity"}`. Helpers here give those values
//! the exact JavaScript semantics the TypeScript contract code relied on.

use serde_json::Value;

const BIGINT: &str = "__palladinBigInt";
const BYTES: &str = "__palladinBytes";
const UNDEFINED: &str = "__palladinUndefined";
const NUMBER: &str = "__palladinNumber";

fn tag<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let object = value.as_object()?;
    (object.len() == 1).then(|| object.get(name)).flatten()
}

#[must_use]
pub fn is_undefined(value: Option<&Value>) -> bool {
    value.is_none_or(|value| tag(value, UNDEFINED).is_some())
}

/// The property if it is present and not `undefined`.
#[must_use]
pub fn defined(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| tag(value, UNDEFINED).is_none())
}

#[must_use]
pub fn bigint(value: &Value) -> Option<i128> {
    tag(value, BIGINT)?.as_str()?.parse().ok()
}

#[must_use]
pub fn bytes(value: &Value) -> Option<Vec<u8>> {
    let encoded = tag(value, BYTES)?.as_str()?;
    crate::encoding::from_base64(encoded).ok()
}

/// A JavaScript number (`typeof value === 'number'`), including NaN and the infinities.
#[must_use]
pub fn number(value: &Value) -> Option<f64> {
    if let Some(special) = tag(value, NUMBER) {
        return match special.as_str()? {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            _ => None,
        };
    }
    value.as_f64()
}

/// `Number.isSafeInteger(value)`.
#[must_use]
pub fn safe_integer(value: &Value) -> Option<i64> {
    let number = number(value)?;
    if number.is_finite() && number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0 {
        #[allow(clippy::cast_possible_truncation)]
        Some(number as i64)
    } else {
        None
    }
}

/// JavaScript `===` for JSON-carried values (numbers by value; absent equals `undefined`).
#[must_use]
pub fn strict_equal(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (defined(left), defined(right)) {
        (None, None) => true,
        (Some(left), Some(right)) => match (number(left), number(right)) {
            #[allow(clippy::float_cmp)]
            (Some(left), Some(right)) => left == right,
            (None, None) => {
                left == right && !matches!(left, Value::Object(_) | Value::Array(_))
                    || bigint(left).is_some() && bigint(left) == bigint(right)
            }
            _ => false,
        },
        _ => false,
    }
}

/// JavaScript truthiness.
#[must_use]
pub fn truthy(value: Option<&Value>) -> bool {
    match defined(value) {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::String(text)) => !text.is_empty(),
        Some(candidate @ Value::Object(_)) if tag(candidate, NUMBER).is_some() => {
            number(candidate).is_some_and(|number| !number.is_nan())
        }
        Some(candidate @ Value::Object(_)) if tag(candidate, BIGINT).is_some() => {
            bigint(candidate) != Some(0)
        }
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(_) => true,
    }
}

/// `String(value)` for the primitive values a caller can supply.
#[must_use]
pub fn to_js_string(value: Option<&Value>) -> String {
    match defined(value) {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(candidate) if bigint(candidate).is_some() => {
            bigint(candidate).unwrap_or_default().to_string()
        }
        Some(candidate) if tag(candidate, NUMBER).is_some() => tag(candidate, NUMBER)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        Some(Value::Number(number)) => js_number_to_string(number.as_f64().unwrap_or_default()),
        Some(Value::Array(_)) => String::new(),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

/// `Number.prototype.toString()` for the integers and simple decimals protocol inputs use.
#[must_use]
pub fn js_number_to_string(number: f64) -> String {
    if number == 0.0 {
        return "0".into();
    }
    if number.fract() == 0.0 && number.abs() < 1e21 {
        #[allow(clippy::cast_possible_truncation)]
        return (number as i128).to_string();
    }
    number.to_string()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tags_round_trip() {
        assert_eq!(
            bigint(&json!({"__palladinBigInt": "18446744073709551615"})),
            Some(18_446_744_073_709_551_615)
        );
        assert_eq!(
            bytes(&json!({"__palladinBytes": "AAEC"})),
            Some(vec![0, 1, 2])
        );
        assert!(is_undefined(Some(&json!({"__palladinUndefined": true}))));
        assert!(number(&json!({"__palladinNumber": "NaN"})).is_some_and(f64::is_nan));
        assert!(!truthy(Some(&json!(""))));
        assert!(truthy(Some(&json!("a"))));
        assert_eq!(to_js_string(Some(&json!(5.0))), "5");
    }
}
