//! Constant-memory extraction of resource IDs and tokens from URLs and bodies.

use std::hash::{DefaultHasher, Hash, Hasher};

use daedalus_core::types::RequestContext;

/// Longest string retained by the scanner; longer values are truncated.
const MAX_STRING: usize = 512;
const MAX_ID_LEN: usize = 128;

const STATIC_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "map", "woff", "woff2", "ttf", "otf", "eot", "png", "jpg", "jpeg", "gif",
    "svg", "ico", "webp", "avif", "mp4", "webm",
];

/// ID-like fields that clients legitimately invent themselves.
const CLIENT_GENERATED: &[&str] = &[
    "client_id",
    "session_id",
    "request_id",
    "trace_id",
    "correlation_id",
    "device_id",
];

pub fn is_static_asset(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        STATIC_EXTENSIONS
            .iter()
            .any(|s| ext.eq_ignore_ascii_case(s))
    })
}

/// Case-insensitive 64-bit hash of an ID or path.
pub fn hash64(value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.to_ascii_lowercase().hash(&mut hasher);
    hasher.finish()
}

fn is_id_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(lower.as_str(), "id" | "ids" | "uuid")
        || ["_id", "_ids", "_uuid"].iter().any(|s| lower.ends_with(s))
        || ["account_", "doc_"].iter().any(|s| lower.starts_with(s))
        || ["Id", "Ids", "ID"].iter().any(|s| key.ends_with(s))
}

/// Numeric, UUID or 24-hex (ObjectId) values: unambiguous resource references.
fn looks_like_id(value: &str) -> bool {
    let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    match value.len() {
        0 => false,
        1..=20 => value.bytes().all(|b| b.is_ascii_digit()),
        24 => is_hex(value),
        36 => {
            let parts: Vec<&str> = value.split('-').collect();
            parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) && parts.iter().all(|p| is_hex(p))
        }
        _ => false,
    }
}

/// Hash of `value` if a server-emitted field `key` carries a resource ID.
pub fn emitted_id(key: &str, value: &str) -> Option<u64> {
    let usable = is_id_key(key)
        && !value.is_empty()
        && value.len() <= MAX_ID_LEN
        && !matches!(value, "null" | "true" | "false");
    usable.then(|| hash64(value))
}

fn referenced_id(key: &str, value: &str) -> Option<u64> {
    let client_made = CLIENT_GENERATED.iter().any(|k| key.eq_ignore_ascii_case(k));
    (is_id_key(key) && !client_made && looks_like_id(value)).then(|| hash64(value))
}

/// Resource IDs referenced by a URL's path segments and ID-named query parameters.
pub fn ids_in_url(path: &str, query: Option<&str>) -> Vec<u64> {
    let mut ids: Vec<u64> = path
        .split('/')
        .filter(|s| looks_like_id(s))
        .map(hash64)
        .collect();
    ids.extend(form_pairs(query.unwrap_or_default()).filter_map(|(k, v)| referenced_id(&k, &v)));
    ids
}

/// Resource IDs referenced by an inspected request body.
pub fn ids_in_body(ctx: &RequestContext) -> Vec<u64> {
    let mut ids = Vec::new();
    for_each_body_field(ctx, |key, value| ids.extend(referenced_id(key, value)));
    ids
}

/// Visit `(key, value)` for every field of a JSON or form request body.
/// JSON keys are also reported on their own with an empty value.
pub fn for_each_body_field(ctx: &RequestContext, mut f: impl FnMut(&str, &str)) {
    if ctx
        .header("content-type")
        .is_some_and(|c| c.contains("json"))
    {
        JsonScanner::default().push(&ctx.body, |event| match event {
            JsonEvent::Key(key) => f(key, ""),
            JsonEvent::Value { key, value, .. } => f(key, value),
        });
    } else {
        for (key, value) in form_pairs(&String::from_utf8_lossy(&ctx.body)) {
            f(&key, &value);
        }
    }
}

/// Decoded `key=value` pairs of a query string or urlencoded form.
pub fn form_pairs(raw: &str) -> impl Iterator<Item = (String, String)> + '_ {
    raw.split('&').filter(|p| !p.is_empty()).map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (percent_decode(key), percent_decode(value))
    })
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
        match (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 2;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Lowercased identifier-like words (4 to 64 characters, not purely numeric).
pub fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .filter(|w| (4..=64).contains(&w.len()) && !w.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_ascii_lowercase)
}

pub enum JsonEvent<'a> {
    Key(&'a str),
    /// `key` is empty for values that do not belong to a named field.
    Value {
        key: &'a str,
        value: &'a str,
        is_string: bool,
    },
}

#[derive(Default, PartialEq)]
enum ScanState {
    #[default]
    Idle,
    Text {
        escaped: bool,
    },
    Scalar,
}

/// Incremental JSON scanner. Accepts arbitrary chunk boundaries, keeps only the current
/// key and value, and tolerates malformed input.
#[derive(Default)]
pub struct JsonScanner {
    state: ScanState,
    key: String,
    /// Completed string whose role (key or value) depends on the next byte.
    pending: Option<String>,
    buf: Vec<u8>,
}

impl JsonScanner {
    pub fn push(&mut self, data: &[u8], mut on: impl FnMut(JsonEvent<'_>)) {
        for &b in data {
            match self.state {
                ScanState::Text { escaped: true } => {
                    self.keep(b);
                    self.state = ScanState::Text { escaped: false };
                }
                ScanState::Text { escaped: false } => match b {
                    b'\\' => self.state = ScanState::Text { escaped: true },
                    b'"' => {
                        self.pending = Some(self.take_buf());
                        self.state = ScanState::Idle;
                    }
                    _ => self.keep(b),
                },
                ScanState::Scalar if !b",}] \t\r\n".contains(&b) => self.keep(b),
                ScanState::Scalar => {
                    let value = self.take_buf();
                    on(JsonEvent::Value {
                        key: &self.key,
                        value: &value,
                        is_string: false,
                    });
                    self.state = ScanState::Idle;
                    self.structural(b, &mut on);
                }
                ScanState::Idle => self.structural(b, &mut on),
            }
        }
    }

    fn structural(&mut self, b: u8, on: &mut impl FnMut(JsonEvent<'_>)) {
        if b.is_ascii_whitespace() {
            return;
        }
        if let Some(text) = self.pending.take() {
            if b == b':' {
                self.key = text;
                on(JsonEvent::Key(&self.key));
                return;
            }
            on(JsonEvent::Value {
                key: &self.key,
                value: &text,
                is_string: true,
            });
        }
        match b {
            b'"' => self.state = ScanState::Text { escaped: false },
            b'{' | b'}' | b']' => self.key.clear(),
            b',' | b'[' | b':' => {}
            _ => {
                self.keep(b);
                self.state = ScanState::Scalar;
            }
        }
    }

    fn keep(&mut self, b: u8) {
        if self.buf.len() < MAX_STRING {
            self.buf.push(b);
        }
    }

    fn take_buf(&mut self) -> String {
        let text = String::from_utf8_lossy(&self.buf).into_owned();
        self.buf.clear();
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emitted(chunks: &[&str]) -> Vec<u64> {
        let mut scanner = JsonScanner::default();
        let mut ids = Vec::new();
        for chunk in chunks {
            scanner.push(chunk.as_bytes(), |e| {
                if let JsonEvent::Value { key, value, .. } = e {
                    ids.extend(emitted_id(key, value));
                }
            });
        }
        ids
    }

    #[test]
    fn json_ids_survive_any_chunking() {
        let doc = r#"{"id": 41, "name":"a\"id\":9", "owner":{"accountId":"AB-1"},
            "tag_ids":[7,8],"n":5,"items":[{"doc_id":"x"}],"parent_id":null}"#;
        let expected: Vec<u64> = ["41", "AB-1", "7", "8", "x"].map(hash64).to_vec();
        assert_eq!(emitted(&[doc]), expected);
        for cut in 1..doc.len() {
            assert_eq!(emitted(&[&doc[..cut], &doc[cut..]]), expected, "cut {cut}");
        }
    }

    #[test]
    fn url_ids() {
        let uuid = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
        let ids = ids_in_url(
            &format!("/api/v2/users/42/{uuid}"),
            Some("order%5Fid=7&page=3&client_id=9"),
        );
        assert_eq!(ids, ["42", uuid, "7"].map(hash64));
    }
}
