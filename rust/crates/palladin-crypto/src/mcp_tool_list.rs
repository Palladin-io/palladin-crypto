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

    /// The value of a key that must be there exactly once.
    fn only(&self, key: &str) -> Option<&'a str> {
        let mut values = self.values(key);
        values.next().filter(|_| values.next().is_none())
    }
}

fn entries(message: &str) -> Option<Vec<&RawValue>> {
    let result = RawObject::parse(message)?.only("result")?;
    let tools = RawObject::parse(result)?.only("tools")?;
    serde_json::from_str(tools).ok()
}

/// The six definition members of one entry, or `None` when the entry must be skipped.
fn definition(entry: &RawObject<'_>) -> Option<Value> {
    let mut tool = Map::new();
    for field in schema::DEFINITION_FIELDS {
        let mut values = entry.values(field);
        let value = match values.next() {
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
    if messages.is_empty() {
        return Err(CryptoError::InvalidProfile);
    }
    let mut names = BTreeSet::new();
    let mut tools = Vec::new();
    let mut skipped: u32 = 0;
    for message in messages {
        for entry in entries(message.as_ref()).ok_or(CryptoError::InvalidProfile)? {
            let object = RawObject::parse(entry.get());
            let own_names: BTreeSet<String> = object
                .iter()
                .flat_map(|object| object.values("name"))
                .filter_map(|name| serde_json::from_str(name).ok())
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
