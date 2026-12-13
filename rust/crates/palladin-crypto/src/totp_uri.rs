//! `otpauth://totp/` URIs: parsing, building from a bare secret and the canonical writer
//! (Key URI Format), shared by every client.

use serde_json::{Map, Value, json};

use crate::canonical_aad::JsError;
use crate::vault_plaintext::js::{is_js_whitespace, js_trim};
use crate::vault_plaintext::{decode_uri_component, encode_uri_component, js_number};

const DEFAULT_DIGITS: i64 = 6;
const DEFAULT_PERIOD: i64 = 30;

fn normalize_algorithm(raw: Option<&str>) -> &'static str {
    let upper: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| *c != '-' && !is_js_whitespace(*c))
        .flat_map(char::to_uppercase)
        .collect();
    match upper.as_str() {
        "SHA256" => "SHA256",
        "SHA512" => "SHA512",
        _ => "SHA1",
    }
}

fn valid_secret(secret: &str) -> bool {
    crate::totp::base32_decode(secret).is_ok()
}

fn number(value: Option<&str>) -> Option<i64> {
    value.and_then(js_number).and_then(|value| value.as_i64())
}

fn params(
    secret: String,
    algorithm: &str,
    digits: i64,
    period: i64,
    issuer: Option<String>,
    account: Option<String>,
) -> Value {
    let mut object = Map::new();
    object.insert("secret".into(), json!(secret));
    object.insert("algorithm".into(), json!(algorithm));
    object.insert("digits".into(), json!(digits));
    object.insert("period".into(), json!(period));
    if let Some(issuer) = issuer {
        object.insert("issuer".into(), json!(issuer));
    }
    if let Some(account) = account {
        object.insert("account".into(), json!(account));
    }
    Value::Object(object)
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = js_trim(value);
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// `parseOtpauthUri`: `None` for anything but a well-formed TOTP URI with a valid secret.
/// `algorithm`, `digits` and `period` fall back to SHA1 / 6 / 30. The issuer comes from the
/// query first, else from the `Issuer:Account` label prefix. A malformed percent escape in the
/// label is a `URIError`, as in the TypeScript client.
pub fn parse_otpauth_uri(uri: &str) -> Result<Option<Value>, JsError> {
    let Ok(url) = url::Url::parse(js_trim(uri)) else {
        return Ok(None);
    };
    if url.scheme() != "otpauth"
        || !url
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case("totp"))
    {
        return Ok(None);
    }
    let query = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let Some(raw_secret) = query("secret").filter(|secret| !secret.is_empty()) else {
        return Ok(None);
    };
    let secret: String = raw_secret
        .chars()
        .filter(|c| !is_js_whitespace(*c))
        .flat_map(char::to_uppercase)
        .collect();
    if !valid_secret(&secret) {
        return Ok(None);
    }
    let digits = number(query("digits").as_deref())
        .filter(|digits| (6..=10).contains(digits))
        .unwrap_or(DEFAULT_DIGITS);
    let period = number(query("period").as_deref())
        .filter(|period| *period > 0)
        .unwrap_or(DEFAULT_PERIOD);
    let label = decode_uri_component(url.path().strip_prefix('/').unwrap_or(url.path())).ok_or(
        JsError {
            kind: "URIError",
            message: "URI malformed".into(),
        },
    )?;
    let query_issuer = query("issuer").as_deref().and_then(non_empty);
    // A writer puts `issuer:account` in the label; an issuer that itself contains `:` is
    // recognized from the query issuer instead of being split at its own colon.
    let (label_issuer, label_account) = match &query_issuer {
        Some(issuer) if js_trim(&label) == issuer => (Some(issuer.clone()), String::new()),
        Some(issuer)
            if label
                .strip_prefix(issuer.as_str())
                .is_some_and(|rest| rest.starts_with(':')) =>
        {
            (Some(issuer.clone()), label[issuer.len() + 1..].to_owned())
        }
        _ => match label.split_once(':') {
            Some((issuer, account)) => (non_empty(issuer), account.to_owned()),
            None => (None, label.clone()),
        },
    };
    let issuer = query_issuer.or(label_issuer);
    let account = non_empty(&label_account);
    Ok(Some(params(
        secret,
        normalize_algorithm(query("algorithm").as_deref()),
        digits,
        period,
        issuer,
        account,
    )))
}

/// `totpParamsFromSecret`: RFC defaults around a bare base32 secret, or `None`.
#[must_use]
pub fn params_from_secret(secret: &str, meta: &Value) -> Option<Value> {
    let clean: String = secret
        .chars()
        .filter(|c| *c != '=' && !is_js_whitespace(*c))
        .flat_map(char::to_uppercase)
        .collect();
    if !valid_secret(&clean) {
        return None;
    }
    let field =
        |name: &str| crate::js_value::defined(meta.get(name)).filter(|value| !value.is_null());
    let mut value = json!({
        "secret": clean,
        "algorithm": field("algorithm").cloned().unwrap_or_else(|| json!("SHA1")),
        "digits": field("digits").cloned().unwrap_or_else(|| json!(DEFAULT_DIGITS)),
        "period": field("period").cloned().unwrap_or_else(|| json!(DEFAULT_PERIOD)),
    });
    for name in ["issuer", "account"] {
        if let Some(text) = field(name) {
            value[name] = text.clone();
        }
    }
    Some(value)
}

/// `formatOtpauthUri` (Key URI Format): the label is `issuer:account` when both exist, else the
/// one that exists, else `TOTP`; each component is URI-encoded and surrounding whitespace is
/// trimmed. The query carries `secret`, `algorithm`, `digits`, `period` and `issuer`.
pub fn format_otpauth_uri(value: &Value) -> Result<String, JsError> {
    let invalid = || JsError {
        kind: "TypeError",
        message: "Invalid TOTP parameters".into(),
    };
    let text = |name: &str| -> Result<Option<String>, JsError> {
        match crate::js_value::defined(value.get(name)) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(non_empty(text)),
            Some(_) => Err(invalid()),
        }
    };
    let secret = value
        .get("secret")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let algorithm = value
        .get("algorithm")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let integer = |name: &str| {
        value
            .get(name)
            .and_then(crate::js_value::safe_integer)
            .ok_or_else(invalid)
    };
    let (digits, period) = (integer("digits")?, integer("period")?);
    let (issuer, account) = (text("issuer")?, text("account")?);
    let label = match (&issuer, &account) {
        (Some(issuer), Some(account)) => {
            format!(
                "{}:{}",
                encode_uri_component(issuer),
                encode_uri_component(account)
            )
        }
        (Some(only), None) | (None, Some(only)) => encode_uri_component(only),
        (None, None) => "TOTP".to_owned(),
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("secret", secret)
        .append_pair("algorithm", algorithm)
        .append_pair("digits", &digits.to_string())
        .append_pair("period", &period.to_string());
    if let Some(issuer) = &issuer {
        query.append_pair("issuer", issuer);
    }
    Ok(format!("otpauth://totp/{label}?{}", query.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(issuer: Option<&str>, account: Option<&str>) -> Value {
        let uri = format_otpauth_uri(&json!({ "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1",
            "digits": 6, "period": 30, "issuer": issuer, "account": account }))
        .unwrap();
        parse_otpauth_uri(&uri).unwrap().unwrap()
    }

    #[test]
    fn the_label_follows_the_key_uri_format() {
        let uri = |issuer: Value, account: Value| {
            format_otpauth_uri(&json!({ "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1",
                "digits": 6, "period": 30, "issuer": issuer, "account": account }))
            .unwrap()
        };
        assert_eq!(
            uri(json!("Example"), json!("alice@example.com")),
            "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30&issuer=Example"
        );
        assert_eq!(
            uri(json!(" Example "), Value::Null),
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30&issuer=Example"
        );
        assert_eq!(
            uri(Value::Null, json!("alice")),
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(
            uri(json!("  "), Value::Null),
            "otpauth://totp/TOTP?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(
            uri(json!("Acme Inc"), json!("a b")),
            "otpauth://totp/Acme%20Inc:a%20b?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30&issuer=Acme+Inc"
        );
    }

    #[test]
    fn issuer_and_account_round_trip() {
        for issuer in [None, Some("Palladin"), Some("Acme:Prod")] {
            let parsed = round_trip(issuer, Some("alice"));
            assert_eq!(parsed["issuer"].as_str(), issuer, "{issuer:?}");
            assert_eq!(parsed["account"], "alice");
            let parsed = round_trip(issuer, Some("alice:ops"));
            assert_eq!(
                parsed["account"].as_str(),
                Some(if issuer.is_some() { "alice:ops" } else { "ops" })
            );
        }
        let parsed = round_trip(Some("Palladin"), None);
        assert_eq!(parsed["issuer"], "Palladin");
        assert!(parsed.get("account").is_none());
    }

    #[test]
    fn parsing_matches_the_typescript_client() {
        let parsed = parse_otpauth_uri(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=jbsw%20y3dp&issuer=ACME%20Co&algorithm=sha-256&digits=8&period=60",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed,
            json!({ "secret": "JBSWY3DP", "algorithm": "SHA256", "digits": 8, "period": 60,
            "issuer": "ACME Co", "account": "john.doe@email.com" })
        );
        let defaults =
            parse_otpauth_uri("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=11&period=0x0")
                .unwrap()
                .unwrap();
        assert_eq!(defaults["digits"], 6);
        assert_eq!(defaults["period"], 30);
        for uri in [
            "https://example.com",
            "otpauth://totp/alice",
            "otpauth://hotp/a?secret=JBSWY3DP",
            "not a uri",
            "otpauth://totp/a?secret=1",
        ] {
            assert_eq!(parse_otpauth_uri(uri).unwrap(), None, "{uri}");
        }
        assert_eq!(
            parse_otpauth_uri("otpauth://totp/%E0%A4%A?secret=JBSWY3DP")
                .unwrap_err()
                .kind,
            "URIError"
        );
    }
}
