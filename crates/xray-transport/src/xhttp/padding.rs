//! xPadding generation, extraction and validation (01a §10.4).
//!
//! rs implements the default shape only: `repeat-x` generation, request-side
//! query-in-header placement (the padding rides a URL in the `Referer`
//! header), response-side `X-Padding` header. The `tokenish`/obfs variants
//! are deferred (docs/design/xhttp-transport.md).

/// Generate `repeat-x` padding: `length` `'X'` bytes; non-positive lengths
/// produce empty padding.
pub fn generate_padding(length: i64) -> String {
    if length <= 0 {
        return String::new();
    }
    "X".repeat(length as usize)
}

/// Random padding length from the configured inclusive range.
pub fn random_padding_length(range: (i64, i64)) -> i64 {
    super::rand_between(range)
}

/// Build the `Referer` header value for one request: the request URL with its
/// query **replaced** by `x_padding=<padding>`. The wire request URL itself
/// keeps the real query; only the Referer carries the padding.
///
/// A URL without any path part still gains the query (`/x?x_padding=...`).
pub fn build_referer_with_padding(raw_url: &str, padding: &str) -> String {
    let base = match raw_url.split_once('?') {
        Some((base, _)) => base,
        None => raw_url,
    };
    format!("{base}?x_padding={padding}")
}

/// Extract the padding value the way the server does: a present `Referer`
/// header is the only source (its missing/empty `x_padding` yields an empty
/// value, which fails validation); only when the header is absent does the
/// request URL's own query get read.
pub fn extract_padding(referer: Option<&str>, request_query: Option<&str>) -> String {
    let source = match referer {
        Some(referer) => referer
            .split_once('?')
            .map(|(_, query)| query)
            .unwrap_or(""),
        None => match request_query {
            Some(query) => query,
            None => return String::new(),
        },
    };
    query_param(source, "x_padding")
        .map(str::to_string)
        .unwrap_or_default()
}

/// Read one URL query parameter (first occurrence, `+` not decoded — the
/// padding alphabet `X` needs no escaping).
fn query_param<'q>(query: &'q str, key: &str) -> Option<&'q str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == key).then_some(v)
    })
}

/// Server-side validation: empty padding is invalid (400), otherwise the
/// `repeat-x`/default rule — byte length within `[from, to]`.
pub fn validate_padding(padding: &str, from: i64, to: i64) -> bool {
    if padding.is_empty() {
        return false;
    }
    let len = padding.len() as i64;
    len >= from && len <= to
}
