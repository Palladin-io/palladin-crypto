//! palladin-protocol `contracts/mcp-access/v1`, `listing`: which tools of an MCP server exist for
//! members and Agents. The runtime and every client use this one function; two implementations
//! that skip or measure differently would let an Agent call a tool no member can see.
//!
//! The input is the raw response text. A parser that keeps the last of two repeated keys has
//! already hidden the difference between what one client shows and another one runs.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};

use crate::CryptoError;
use crate::vault_plaintext::js::parse_json;
use crate::vault_plaintext::schema::mcp as schema;

const MAX_RESPONSES: usize = 100;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Of the raw values of the six members of one entry, checked before they are parsed.
const MAX_TOOL_BYTES: usize = 256 * 1024;

/// The members of one object in their order, also repeated ones, with unparsed values. A key
/// whose text cannot be read is `None`; it cannot be any key this contract names.
struct RawObject<'a>(Vec<(Option<String>, &'a RawValue)>);

impl<'de> Deserialize<'de> for RawObject<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> Visitor<'de> for Members {
            type Value = RawObject<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some((key, value)) = map.next_entry::<&'de RawValue, &'de RawValue>()? {
                    members.push((serde_json::from_str(key.get()).ok(), value));
                }
                Ok(RawObject(members))
            }
        }
        deserializer.deserialize_map(Members)
    }
}

impl<'a> RawObject<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    fn values(&self, key: &str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(name, _)| name.as_deref() == Some(key))
            .map(|(_, value)| value.get())
    }

    /// The value of a key that may be absent. A repeated one is contradictory.
    fn only(&self, key: &str) -> Result<Option<&'a str>, CryptoError> {
        let mut values = self.values(key);
        let value = values.next();
        if values.next().is_some() {
            return Err(CryptoError::InvalidProfile);
        }
        Ok(value)
    }
}

/// The entries of one complete response. `last` is the page after which no other one may follow:
/// a list cut short would hide from members what the runtime still offers.
fn entries(message: &str, last: bool) -> Result<Vec<&RawValue>, CryptoError> {
    let invalid = CryptoError::InvalidProfile;
    let response = RawObject::parse(message).ok_or(invalid)?;
    if response.only("error")?.is_some_and(|error| error != "null") {
        return Err(invalid);
    }
    let result = response.only("result")?.ok_or(invalid)?;
    let result = RawObject::parse(result).ok_or(invalid)?;
    if let Some(kind) = result.only("resultType")?
        && text(kind).as_deref() != Some("complete")
    {
        return Err(invalid);
    }
    let cursor = result
        .only("nextCursor")?
        .filter(|cursor| *cursor != "null");
    if cursor.is_some() == last || cursor.is_some_and(|cursor| text(cursor).is_none()) {
        return Err(invalid);
    }
    let tools = result.only("tools")?.ok_or(invalid)?;
    serde_json::from_str(tools).map_err(|_| invalid)
}

fn text(raw: &str) -> Option<String> {
    serde_json::from_str(raw).ok()
}

/// How many objects and arrays a valid JSON text nests, measured on the text itself so that the
/// limit holds before anything is parsed.
fn levels(text: &str) -> usize {
    let (mut depth, mut deepest) = (0_usize, 0);
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'"' => {
                while let Some(byte) = bytes.next().filter(|byte| *byte != b'"') {
                    if byte == b'\\' {
                        bytes.next();
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// The six definition members of one entry, or `None` when the entry must be skipped.
fn definition(entry: &RawObject<'_>) -> Option<Value> {
    let bytes: usize = schema::DEFINITION_FIELDS
        .iter()
        .flat_map(|field| entry.values(field))
        .map(str::len)
        .sum();
    if bytes > MAX_TOOL_BYTES {
        return None;
    }
    let mut tool = Map::new();
    for field in schema::DEFINITION_FIELDS {
        let mut values = entry.values(field);
        let value = match values.next() {
            Some(text) if levels(text) > schema::READABLE_DEPTH => return None,
            Some(text) => parse_json(text.as_bytes()).ok()?,
            None => Value::Null,
        };
        if values.next().is_some() {
            return None;
        }
        tool.insert(field.to_owned(), value);
    }
    // The catalog stores the description as a string, so a missing one is digested as empty.
    if tool["description"].is_null() {
        tool["description"] = json!("");
    }
    let tool = Value::Object(tool);
    schema::listed_tool(&tool).ok()?;
    Some(tool)
}

/// `messages` are the JSON texts of the JSON-RPC responses to `tools/list`, one per page. Returns
/// `{ tools, skippedToolCount }` with the tools in the server's order. A broken entry costs only
/// itself; a repeated name refuses the list, because a member's decision about that name could
/// not say which tool it means.
pub fn list_tools<T: AsRef<str>>(messages: &[T]) -> Result<Value, CryptoError> {
    let bytes: usize = messages.iter().map(|message| message.as_ref().len()).sum();
    if messages.len() > MAX_RESPONSES || bytes > MAX_RESPONSE_BYTES {
        return Err(CryptoError::McpCatalogTooLarge);
    }
    let last = messages
        .len()
        .checked_sub(1)
        .ok_or(CryptoError::InvalidProfile)?;
    let mut names = BTreeSet::new();
    let mut tools = Vec::new();
    let mut skipped: u32 = 0;
    for (index, message) in messages.iter().enumerate() {
        for entry in entries(message.as_ref(), index == last)? {
            let object = RawObject::parse(entry.get());
            let own_names: BTreeSet<String> = object
                .iter()
                .flat_map(|object| object.values("name"))
                .filter_map(text)
                .collect();
            for name in own_names {
                if !names.insert(name) {
                    return Err(CryptoError::InvalidProfile);
                }
            }
            match object.as_ref().and_then(definition) {
                Some(tool) => tools.push(tool),
                None => skipped = skipped.checked_add(1).ok_or(CryptoError::InvalidLength)?,
            }
        }
    }
    if tools.len() > schema::MAX_TOOLS {
        return Err(CryptoError::McpCatalogTooLarge);
    }
    Ok(json!({ "tools": tools, "skippedToolCount": skipped }))
}
