//! Serde failures as field name + path, never the value.

use std::path::Path;

use anyhow::Context;
use serde::de::DeserializeOwned;

/// Read `path` and deserialize `T`.
///
/// Read failures name the path. JSON failures name the file and, for data
/// errors, the JSON path and field. Values, including hex, are left out.
pub(crate) fn read_json<T: DeserializeOwned>(path: &Path, what: &str) -> anyhow::Result<T> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    parse_slice(&bytes, path, what)
}

/// Deserialize bytes that already came from `path` (for example a decrypted payload).
pub(crate) fn parse_slice<T: DeserializeOwned>(
    bytes: &[u8],
    path: &Path,
    what: &str,
) -> anyhow::Result<T> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    match serde_path_to_error::deserialize(&mut de) {
        Ok(value) => Ok(value),
        Err(err) => Err(explain(path, what, err)),
    }
}

fn explain(
    path: &Path,
    what: &str,
    err: serde_path_to_error::Error<serde_json::Error>,
) -> anyhow::Error {
    let json_path = err.path().to_string();
    let inner = err.into_inner();
    let file = path.display();
    if inner.classify() != serde_json::error::Category::Data {
        return anyhow::anyhow!("{what} ({file}): invalid JSON");
    }
    let raw = inner.to_string();
    let body = raw.split(" at line ").next().unwrap_or(raw.as_str()).trim();
    let at = if json_path.is_empty() || json_path == "." {
        String::new()
    } else {
        format!(" at `{json_path}`")
    };
    if let Some(name) = unknown_variant(body)
        && (json_path == "tier" || json_path.ends_with(".tier"))
    {
        return anyhow::anyhow!("{what} ({file}){at}: unknown tier {}", display_tier(&name));
    }
    let detail = safe_detail(body, &json_path);
    anyhow::anyhow!("{what} ({file}){at}: {detail}")
}

fn unknown_variant(body: &str) -> Option<String> {
    let marker = "unknown variant `";
    let start = body.find(marker)? + marker.len();
    let tail = body.get(start..)?;
    let end = tail.find('`')?;
    Some(tail[..end].to_string())
}

/// Lowercase tier tokens only. Long hex and anything else is redacted.
fn display_tier(name: &str) -> String {
    let token = name.len() <= 32
        && !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    let hexish = name.len() >= 16 && name.chars().all(|c| c.is_ascii_hexdigit());
    if token && !hexish {
        format!("`{name}`")
    } else {
        "(redacted)".to_string()
    }
}

fn safe_detail(body: &str, json_path: &str) -> String {
    if let Some(field) = labeled_ident(body, "missing field `") {
        return format!("missing field `{field}`");
    }
    if let Some(field) = labeled_ident(body, "duplicate field `") {
        return format!("duplicate field `{field}`");
    }
    if let Some(field) = labeled_ident(body, "unknown field `") {
        return format!("unknown field `{field}`");
    }
    if let Some(rest) = body.strip_prefix("invalid type:")
        && let Some(expected) = rest.split("expected ").nth(1)
    {
        return format!("invalid type, expected {}", tame(expected));
    }
    if !json_path.is_empty() && json_path != "." {
        format!("invalid value at `{json_path}`")
    } else {
        "invalid value".to_string()
    }
}

fn labeled_ident(body: &str, marker: &str) -> Option<String> {
    let start = body.find(marker)? + marker.len();
    let tail = body.get(start..)?;
    let end = tail.find('`')?;
    let field = &tail[..end];
    if field.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !field.is_empty() {
        Some(field.to_string())
    } else {
        None
    }
}

fn tame(expected: &str) -> String {
    let expected = expected.trim().trim_end_matches('.');
    let ok = expected.len() <= 160
        && !expected.is_empty()
        && expected
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " `,_".contains(c));
    if ok {
        expected.to_string()
    } else {
        "a different type".to_string()
    }
}
