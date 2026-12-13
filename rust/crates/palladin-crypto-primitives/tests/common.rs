use serde_json::Value;

pub fn load(relative: &str) -> Value {
    let path = format!("{}/../../../vectors/{relative}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("JSON")
}

pub fn hex(value: &Value, field: &str) -> Vec<u8> {
    hex::decode(value[field].as_str().unwrap_or_else(|| panic!("{field}"))).expect("hex")
}

#[allow(dead_code)]
pub fn h(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex")
}
