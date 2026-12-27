//! Protocol parsers and serializers for every supported subscription format.
//!
//! [`parse_line`] follows a log-and-skip contract: it never panics and
//! reports unrecognized lines instead of failing. Every parser has a
//! serializer; URI schemes round-trip byte-for-byte whenever the original
//! used percent-encoded fragments and standard formatting, while vmess and
//! ss normalize encoding and guarantee semantic round-trip instead
//! (`parse ∘ serialize ∘ parse` equals the first parse). Unknown parameters
//! always pass through untouched.
//!
//! Entries that never had a source line (Clash YAML, sing-box JSON) may
//! carry mihomo field names; their parameters are translated onto the URI
//! vocabulary at output time only (`canonical_uri_entry`), stored
//! parameters are not rewritten.

pub mod clash;
pub mod singbox;
pub mod ss;
pub mod uri;
pub mod vmess;

use std::borrow::Cow;
use std::collections::HashSet;

use crate::models::{Encoding, InputFormat, Param, ProxyEntry, Scheme};

/// Outcome of parsing a single non-comment line.
#[derive(Debug)]
pub enum LineOutcome {
    Parsed(ProxyEntry),
    /// Recognized format that is deliberately dropped (`happ://`).
    Discarded,
    /// Unknown scheme or malformed line, counted and skipped.
    Unrecognized,
}

/// Machine-readable category of a single-line parse failure: what the skip
/// counters and tests branch on without string matching; the message text is
/// for humans reading the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// The transport payload (base64 blob, JSON) did not decode.
    MalformedPayload,
    /// A required field is absent.
    MissingField,
    /// A present field carries an unusable value (wrong type, out of range,
    /// a line break).
    InvalidField,
    /// A size cap (parameters, bytes) is exceeded.
    OverCap,
}

impl ParseErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ParseErrorKind::MalformedPayload => "malformed-payload",
            ParseErrorKind::MissingField => "missing-field",
            ParseErrorKind::InvalidField => "invalid-field",
            ParseErrorKind::OverCap => "over-cap",
        }
    }
}

/// A parse failure carrying its [`ParseErrorKind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ParseErrorKind,
    pub message: String,
}

impl ParseError {
    pub fn new(kind: ParseErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// An error returned as a plain `String` (parsers not converted to
/// [`ParseError`] yet) folds into [`ParseErrorKind::InvalidField`], the
/// dominant single-line failure class; the message stays the authoritative
/// description.
impl From<String> for ParseError {
    fn from(message: String) -> Self {
        Self {
            kind: ParseErrorKind::InvalidField,
            message,
        }
    }
}

/// Upper bound on the entries one payload may produce.
///
/// A payload is attacker-controlled feed content bounded only by the fetch
/// cap, and every entry costs a row, a fingerprint and a parameter set: a
/// million-line feed would otherwise load a million rows in one refresh.
/// The cap stops the parse; the remainder is counted (unrecognized for a URI
/// list, skipped for the structured formats) so the truncation stays visible.
pub const MAX_ENTRIES: usize = 4096;

/// Parse one subscription line. Comments and blank lines must be filtered
/// out by the caller ([`parse_subscription`] does this).
pub fn parse_line(line: &str) -> LineOutcome {
    // Line-size cap: `raw_line` is persisted verbatim onto every stored row,
    // so an oversized line is a storage bomb; the caller's log-and-skip path
    // drops it like any other malformed line
    if line.len() > uri::MAX_LINE_BYTES {
        tracing::warn!(
            bytes = line.len(),
            cap = uri::MAX_LINE_BYTES,
            "skipping oversized proxy line"
        );
        return LineOutcome::Unrecognized;
    }
    let line = line.trim();
    let Some((scheme_raw, rest)) = line.split_once("://") else {
        return LineOutcome::Unrecognized;
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    match scheme.as_str() {
        "ss" => parsed("ss", line, ss::parse(rest, line).map_err(ParseError::from)),
        "vmess" => parsed("vmess", line, vmess::parse(rest, line)),
        // happ:// is recognized and deliberately discarded
        "happ" => LineOutcome::Discarded,
        // `naive+<transport>`: the transport suffix is scheme identity, so it
        // gets its own arm ahead of the registry lookup and is preserved as
        // the synthetic `naive_transport` parameter
        other if let Some(transport) = other.strip_prefix("naive+") => {
            parse_naive(transport, rest, line)
        }
        other => match uri::spec_for(other) {
            Some(spec) => parsed(
                other,
                line,
                uri::parse_with_spec(spec, rest, line).map_err(ParseError::from),
            ),
            // The unknown-scheme log is per payload, see `parse_uri_list`
            None => LineOutcome::Unrecognized,
        },
    }
}

/// Wrap a parse result into a [`LineOutcome`], logging the skip with the
/// context a malformed line needs to be findable in a feed: scheme, failure
/// kind, best-effort host, first bytes of the line.
fn parsed(scheme: &str, line: &str, result: Result<ProxyEntry, ParseError>) -> LineOutcome {
    match result {
        Ok(entry) => LineOutcome::Parsed(entry),
        Err(error) => {
            tracing::debug!(
                scheme,
                kind = error.kind.as_str(),
                host = skip_host(line),
                line = %truncate_utf8(line, 80),
                error = %error.message,
                "skipping malformed proxy line"
            );
            LineOutcome::Unrecognized
        }
    }
}

/// Cut `value` to at most `max` bytes without splitting a UTF-8 character:
/// log fields built from feed-controlled text must stay bounded.
pub(crate) fn truncate_utf8(value: &str, max: usize) -> &str {
    let mut end = max.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Best-effort `host:port` of a line that failed to parse, for the skip
/// diagnostics: mirrors `split_uri`'s precedence, minus scheme, fragment/
/// query, userinfo and path.
fn skip_host(line: &str) -> &str {
    let Some((_, rest)) = line.split_once("://") else {
        return "";
    };
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let rest = rest.rsplit_once('@').map(|(_, host)| host).unwrap_or(rest);
    let rest = rest.split('/').next().unwrap_or(rest);
    truncate_utf8(rest, 128)
}

/// Normalize a host to the shape the URI parser produces: the literal
/// without its brackets (`[2001:db8::1]` becomes `2001:db8::1`), `%zone`
/// scope ids stripped. The fingerprint, the SSRF vetting and the serializer
/// all read the stored host as an address, so it must have one shape.
pub(crate) fn normalize_host(host: &str) -> String {
    crate::ssrf::strip_host_decorations(host).to_string()
}

/// Reject a field value that would break the one-proxy-per-line contract:
/// the URI serializers emit `host` and `credential` verbatim, parameter
/// values with only the query delimiters escaped (`uri::encode_query_delimiters`),
/// and `name` through [`uri::encode_fragment`], so a line break inside any of
/// them splits one stored proxy into several output lines; a crafted Clash
/// YAML or legacy-`ss` feed could smuggle a proxy of an entirely different
/// scheme past a source's protocol allowlist, or forge `url_list` metadata
/// comments.
///
/// URI-list input cannot reach this: `parse_uri_list` iterates over
/// `str::lines`. The vectors are the formats whose fields are not
/// line-delimited: Clash YAML scalars, vmess JSON `\n` escapes, the base64
/// blob of a legacy `ss` line.
pub(crate) fn reject_line_breaks(field: &str, value: &str) -> Result<(), String> {
    if value.contains(['\n', '\r']) {
        return Err(format!("{field} contains a line break"));
    }
    Ok(())
}

/// Reject a persisted field that is over the byte cap.
///
/// The host, the credential and the name are stored verbatim on every row,
/// so an oversized one is a storage bomb exactly like an oversized parameter.
/// URI-list input is bounded as a whole by [`uri::MAX_LINE_BYTES`]; the
/// vector formats (Clash YAML, vmess JSON, the base64 blob of a legacy `ss`
/// line) are not, so their fields are capped one by one.
pub(crate) fn check_field_size(field: &str, value: &str) -> Result<(), String> {
    if value.len() > uri::MAX_PARAM_BYTES {
        return Err(format!(
            "{field} over the {}-byte cap ({} bytes)",
            uri::MAX_PARAM_BYTES,
            value.len()
        ));
    }
    Ok(())
}

/// Enforce the parameter caps on a structured-format entry: at most
/// [`uri::MAX_QUERY_PARAMS`] parameters and [`uri::MAX_PARAM_BYTES`] per
/// key and value, with one message wording shared by every vector parser.
/// The vector formats feed decoded text straight into the parameter list,
/// bypassing [`uri::parse_query`], so the caps `parse_query` enforces for
/// URI lines are checked here, per entry.
pub(crate) fn validate_params(prefix: &str, params: &[Param]) -> Result<(), String> {
    if params.len() > uri::MAX_QUERY_PARAMS {
        return Err(format!(
            "{prefix}: {} parameters, over the {} cap",
            params.len(),
            uri::MAX_QUERY_PARAMS
        ));
    }
    for param in params {
        if param.key.len() > uri::MAX_PARAM_BYTES || param.value.len() > uri::MAX_PARAM_BYTES {
            return Err(format!(
                "{prefix}: field over the {}-byte cap",
                uri::MAX_PARAM_BYTES
            ));
        }
    }
    Ok(())
}

/// The number types of the two serde backends the vector parsers read
/// (`serde_json` for vmess/sing-box, `serde_norway` for Clash YAML), behind
/// one port-reading face so the port rule lives in [`port_from_number`].
pub(crate) trait PortNumber {
    fn port_u64(&self) -> Option<u64>;

    fn port_f64(&self) -> Option<f64>;

    fn port_text(&self) -> String;
}

impl PortNumber for serde_json::Number {
    fn port_u64(&self) -> Option<u64> {
        self.as_u64()
    }

    fn port_f64(&self) -> Option<f64> {
        self.as_f64()
    }

    fn port_text(&self) -> String {
        self.to_string()
    }
}

impl PortNumber for serde_norway::Number {
    fn port_u64(&self) -> Option<u64> {
        self.as_u64()
    }

    fn port_f64(&self) -> Option<f64> {
        self.as_f64()
    }

    fn port_text(&self) -> String {
        self.to_string()
    }
}

/// The port a vector-format record carries as a JSON/YAML number: the
/// integer spelling (`443`) or the float one a producer may emit (`443.0`,
/// accepted when the fraction is zero and it fits u16).
///
/// Port 0 is not a dialable endpoint (the schema CHECK, migration 0018,
/// refuses it too), so the record is as invalid as an out-of-range one.
pub(crate) fn port_from_number(n: &impl PortNumber, dialect: &str) -> Result<u16, String> {
    let port = match n.port_u64() {
        Some(v) => u16::try_from(v).ok(),
        None => n
            .port_f64()
            .filter(|v| v.fract() == 0.0 && *v >= 0.0 && *v <= f64::from(u16::MAX))
            .map(|v| v as u16),
    };
    port.filter(|&p| p != 0)
        .ok_or_else(|| format!("{dialect}: port out of range: {}", n.port_text()))
}

/// The port a vector-format record carries as a decimal string: the same
/// zero rejection as [`port_from_number`], the echoed value bounded (a junk
/// "port" can be arbitrarily long and the diagnostic travels into the logs).
pub(crate) fn port_from_string(s: &str, dialect: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(format!(
            "{dialect}: invalid port string: {:?}",
            truncate_utf8(s, 16)
        )),
        Ok(port) => Ok(port),
    }
}

/// Reject a YAML document that contains an alias reference (`*anchor`).
///
/// `serde_norway` re-materializes the anchor's whole subtree for every
/// reference, so one anchor of `s` events plus `k` references yields
/// ~`k×s` values from a payload of ~`k+s` events: quadratic memory
/// amplification from a feed payload bounded only by the 10 MiB fetch cap
/// (20 KiB → >1 GiB heap, allocation failure aborts the whole process).
/// Feed content has no legitimate use for aliases, so the entire class is
/// refused before parsing rather than budgeted.
///
/// The scan is a small YAML-token scanner, not a parser, biased toward false
/// positives: a missed alias is a security hole, a wrongly rejected payload
/// is a visible parse error. In valid YAML a `*` at a token position is
/// always an alias, while the quoted scalars and block scalars real configs
/// carry are treated as literal text (`password: pass*word` must keep
/// parsing).
pub(crate) fn reject_yaml_aliases(payload: &str) -> Result<(), String> {
    let mut block_indent: Option<usize> = None;
    let mut in_double = false;
    let mut in_single = false;
    for (idx, line) in payload.lines().enumerate() {
        let indent = line.len() - line.trim_start().len();
        if let Some(header_indent) = block_indent {
            // Block-scalar content: blank lines and anything more indented
            // than the header line is literal text, however alias-shaped
            if line.trim().is_empty() || indent > header_indent {
                continue;
            }
            block_indent = None;
        }
        if scan_yaml_line(
            line,
            indent,
            &mut in_double,
            &mut in_single,
            &mut block_indent,
        ) {
            return Err(format!(
                "YAML alias reference (`*…`) on line {}: feed content must not use YAML \
                 aliases, the parser re-materializes the anchor's whole subtree for every \
                 reference and a small payload amplifies into quadratic memory",
                idx + 1
            ));
        }
    }
    Ok(())
}

/// Scan one line for alias references. Returns `true` when an alias was
/// found. Quote state is carried across calls (multi-line quoted scalars
/// are legal); a recognized block-scalar header stores its indentation so
/// [`reject_yaml_aliases`] skips the literal content lines that follow.
fn scan_yaml_line(
    line: &str,
    indent: usize,
    in_double: &mut bool,
    in_single: &mut bool,
    block_indent: &mut Option<usize>,
) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // A token boundary is the start of the line or a position after
        // whitespace or a structural character. `:` counts even without a
        // following space: block-context `key:*a` is a plain scalar, but a
        // missed alias is a hole while a rejected odd scalar is only a
        // parse error, so the boundary set is biased wide. `?` too: in flow
        // context libyaml's scanner emits a key token for a bare `?` and
        // reads `?*a` as an alias even without a space
        let boundary = i == 0
            || matches!(
                bytes[i - 1],
                b' ' | b'\t' | b',' | b'[' | b'{' | b':' | b'?'
            );
        if *in_double {
            match b {
                b'\\' => i += 1,
                b'"' => *in_double = false,
                _ => {}
            }
        } else if *in_single {
            if b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                i += 1; // '' is an escaped literal quote
            } else if b == b'\'' {
                *in_single = false;
            }
        } else if b == b'"' && at_value_position(&line[..i]) {
            *in_double = true;
        } else if b == b'\'' && at_value_position(&line[..i]) {
            *in_single = true;
        } else if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            break;
        } else if b == b'*' && boundary {
            // In valid YAML a `*` at a token position is always an alias:
            // plain scalars cannot start with an indicator character
            return true;
        } else if (b == b'|' || b == b'>')
            && boundary
            && is_block_scalar_header(&line[..i], &line[i..])
        {
            *block_indent = Some(indent);
        }
        i += 1;
    }
    false
}

/// Is the text before `prefix` a value position, the place where a quoted
/// scalar may start? The last non-whitespace character before the quote must
/// be a structural one (`:`, `,`, `[`, `{`, `-`, `?`), or the quote must be
/// the first thing on its line.
///
/// A quote that is *not* in a value position belongs to a plain scalar
/// (`name: foo "bar`) and is an ordinary character. Treating it as a
/// quoting delimiter switched the scanner into quoted mode for the rest of
/// the payload and blinded it to every alias reference behind it, the exact
/// hole the alias scan exists to close.
fn at_value_position(prefix: &str) -> bool {
    for byte in prefix.bytes().rev() {
        match byte {
            b' ' | b'\t' => continue,
            b':' | b',' | b'[' | b'{' | b'-' | b'?' => return true,
            _ => return false,
        }
    }
    // Only whitespace before the quote: it opens the line's value
    true
}

/// Does the `|`/`>` starting at `header` begin a block scalar? The header
/// must sit at a value position: after `key:`, after a `-` entry marker, or
/// alone on the line, and may only carry the indentation digit and chomping
/// indicator before whitespace or a comment. Text like `key: a |` is a plain
/// scalar ending in `|`; treating it as a header would swallow the
/// alias-bearing lines that follow.
fn is_block_scalar_header(prefix: &str, header: &str) -> bool {
    let mut rest = prefix.trim();
    while let Some(stripped) = rest.strip_prefix("- ") {
        rest = stripped.trim_start();
    }
    if !rest.is_empty() && rest != "-" && !rest.ends_with(':') {
        return false;
    }
    // Indicators after the `|`/`>` byte: one indentation digit and one
    // chomping marker, in either order
    let bytes = header.as_bytes();
    let mut i = 1;
    let mut saw_indent = false;
    let mut saw_chomp = false;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'0'..=b'9' if !saw_indent => {
                saw_indent = true;
                i += 1;
            }
            b'+' | b'-' if !saw_chomp => {
                saw_chomp = true;
                i += 1;
            }
            _ => break,
        }
    }
    let tail = header[i..].trim();
    tail.is_empty() || tail.starts_with('#')
}

/// `naive+https` / `naive+quic`: the transport suffix is scheme identity and
/// is preserved as the synthetic `naive_transport` parameter so the
/// serializer can rebuild the exact prefix.
fn parse_naive(transport: &str, rest: &str, line: &str) -> LineOutcome {
    if !matches!(transport, "https" | "quic") {
        tracing::debug!(
            transport,
            "unrecognized naive transport (expected https or quic)"
        );
        return LineOutcome::Unrecognized;
    }
    let mut entry = match uri::parse_with_spec(&uri::NAIVE_SPEC, rest, line) {
        Ok(entry) => entry,
        Err(message) => return parsed("naive", line, Err(ParseError::from(message))),
    };
    // Insert first so the serializer sees it deterministically
    entry.params.insert(
        0,
        crate::models::Param {
            key: uri::NAIVE_TRANSPORT_PARAM.to_string(),
            value: transport.to_string(),
            known: true,
            bare: false,
        },
    );
    LineOutcome::Parsed(entry)
}

impl ProxyEntry {
    /// The transport of a `naive+…` entry (`https` / `quic`).
    ///
    /// The transport rides in a synthetic parameter the parser attaches and
    /// the serializer consumes; it is never a client-facing query key. The
    /// parameter survives the database round-trip, so the accessor reads it
    /// from the stored parameter list.
    pub fn naive_transport(&self) -> Option<&str> {
        self.param(uri::NAIVE_TRANSPORT_PARAM)
    }
}

/// Serialize an entry back into a subscription line.
///
/// Entries with a source line keep their query bytes (almost) untouched;
/// entries without one (Clash YAML, sing-box JSON) go through
/// [`canonical_uri_entry`] first, so a Clash item's mihomo field names
/// become the URI vocabulary a client understands.
///
/// Guaranteed to return a single line: `sanitize_for_output` strips line
/// breaks from the fields the serializers emit verbatim. Parsers reject such
/// values up front, so this only catches rows that predate the check or were
/// written directly into SQLite.
pub fn serialize(entry: &ProxyEntry) -> String {
    let translated;
    let entry = if entry.raw_line.is_empty() {
        // The canonical translation is computed once at parse time and
        // cached on the entry (see `with_canonical_cache`); recomputing it
        // per call would re-parse the stored YAML blocks (`ws-opts`,
        // `reality-opts`, …) on every rendered line. Entries without the
        // cache (records rebuilt from SQLite) take the fallback
        translated = match &entry.canonical {
            Some(params) => ProxyEntry {
                params: params.clone(),
                ..entry.clone()
            },
            None => canonical_uri_entry(entry),
        };
        &translated
    } else {
        entry
    };
    let sanitized = sanitize_for_output(entry);
    let entry = sanitized.as_ref().unwrap_or(entry);
    match entry.scheme {
        Scheme::Naive => serialize_naive(entry),
        Scheme::Ss => ss::serialize(entry),
        Scheme::Vmess => vmess::serialize(entry),
        // The URI family shares one serializer; each arm names its registry
        // spec, the same table `parse_line` reaches through `spec_for`. The
        // match is exhaustive over `Scheme`, so a new variant without an arm
        // fails to compile instead of missing its spec at runtime
        Scheme::Vless => uri::serialize_with_spec(&uri::VLESS_SPEC, entry),
        Scheme::Trojan => uri::serialize_with_spec(&uri::TROJAN_SPEC, entry),
        Scheme::Hysteria2 => uri::serialize_with_spec(&uri::HYSTERIA2_SPEC, entry),
        Scheme::Tuic => uri::serialize_with_spec(&uri::TUIC_SPEC, entry),
        Scheme::Mieru => uri::serialize_with_spec(&uri::MIERU_SPEC, entry),
        Scheme::Socks5 => uri::serialize_with_spec(&uri::SOCKS5_SPEC, entry),
        Scheme::Snell => uri::serialize_with_spec(&uri::SNELL_SPEC, entry),
        Scheme::AnyTls => uri::serialize_with_spec(&uri::ANYTLS_SPEC, entry),
    }
}

/// Translate an entry's parameters from mihomo (Clash) spellings onto the
/// canonical URI vocabulary, flattening the structured blocks Clash keeps
/// as YAML text. Emitted verbatim into a URI query, a mihomo field name is
/// either ignored by the client (`network` selects no transport, `servername`
/// sets no SNI) or is outright unparseable (`ws-opts` is a multi-line YAML
/// block). Only entries without a source line reach this: URI-parsed entries
/// keep their stored spellings byte-for-byte, and the Clash/sing-box writers
/// read both vocabularies, so the stored parameters are deliberately not
/// touched. A translated key colliding with one already present (`servername`
/// next to a real `sni`) resolves to the first occurrence in stored order.
///
/// REALITY needs a value rewrite of its own: mihomo spells it as
/// `tls: true` + `reality-opts`, so flattening the block while the `tls` arm
/// still emitted `security=tls` handed clients a plain TLS node that drops
/// the REALITY keys.
fn canonical_uri_entry(entry: &ProxyEntry) -> ProxyEntry {
    let mut out = entry.clone();
    out.params.clear();
    for param in &entry.params {
        translate_uri_param(entry.scheme, param, &mut out.params);
    }
    let mut seen: HashSet<String> = HashSet::new();
    out.params
        .retain(|p| seen.insert(p.key.to_ascii_lowercase()));
    // Force the one key the translation cannot know about: a public key
    // makes this a REALITY node whatever `security` says (or omits)
    if matches!(entry.scheme, Scheme::Vless | Scheme::Trojan)
        && crate::params::reality(entry, &crate::params::Blocks::of(entry))
            .public_key
            .is_some()
    {
        match out
            .params
            .iter_mut()
            .find(|p| p.key.eq_ignore_ascii_case("security"))
        {
            Some(security) => security.value = "reality".to_string(),
            None => push(&mut out.params, "security", "reality"),
        }
    }
    out
}

/// Attach the canonical-parameter cache to a structured entry: the
/// translation [`canonical_uri_entry`] would compute, done once at parse
/// time so a repeated `serialize` does not re-parse the stored YAML blocks.
/// The structured parsers call this on their output; entries the cache was
/// never filled for (records rebuilt from SQLite) take the
/// [`canonical_uri_entry`] fallback inside [`serialize`].
pub(crate) fn with_canonical_cache(mut entry: ProxyEntry) -> ProxyEntry {
    if entry.raw_line.is_empty() {
        let canonical = canonical_uri_entry(&entry);
        entry.canonical = Some(canonical.params);
    }
    entry
}

fn translate_uri_param(scheme: Scheme, param: &Param, out: &mut Vec<Param>) {
    let key = param.key.to_ascii_lowercase();
    let value = param.value.trim();
    // Each helper answers "did this key belong to me?" so the dispatcher stays
    // a flat chain: a matched key stops here even when it emits nothing (a
    // falsy toggle, an unparseable block), an unmatched one falls through to
    // the verbatim pass-through below
    if rename_common(&key, value, out) || rename_by_scheme(scheme, &key, value, out) {
        return;
    }
    if translate_tls(scheme, &key, value, param, out) {
        return;
    }
    if translate_skip_cert_verify(scheme, &key, value, out) {
        return;
    }
    if flatten_block(&key, value, out) {
        return;
    }
    out.push(param.clone());
}

/// Plain table renames, identical on every scheme.
const COMMON_RENAMES: &[(&str, &str)] = &[
    ("servername", "sni"),
    ("ws-path", "path"),
    ("client-fingerprint", "fp"),
    ("grpc-service-name", "servicename"),
    ("fingerprint", "pinsha256"),
];

/// The table above, plus `alpn` whose list form needs the join rewrite.
fn rename_common(key: &str, value: &str, out: &mut Vec<Param>) -> bool {
    if key == "alpn" {
        push(out, "alpn", &joined_alpn(value));
        return true;
    }
    let Some((_, target)) = COMMON_RENAMES.iter().find(|(k, _)| *k == key) else {
        return false;
    };
    push(out, target, value);
    true
}

/// Renames whose target depends on the scheme (and whose key only exists for
/// vmess JSON, where the cipher is `scy` and the alter id `aid`).
fn rename_by_scheme(scheme: Scheme, key: &str, value: &str, out: &mut Vec<Param>) -> bool {
    match (key, scheme) {
        ("network", Scheme::Vmess) => push(out, "net", value),
        ("network", _) => push(out, "type", value),
        ("cipher", Scheme::Vmess) => push(out, "scy", value),
        ("alterid", Scheme::Vmess) => push(out, "aid", value),
        _ => return false,
    }
    true
}

/// Clash's `tls` boolean onto the URI spellings: `security=tls` for the
/// URI-family schemes, the `tls: "tls"` string for vmess JSON (also what the
/// sing-box parser stores, hence the literal check). A falsy toggle means
/// plaintext, i.e. nothing.
fn translate_tls(
    scheme: Scheme,
    key: &str,
    value: &str,
    param: &Param,
    out: &mut Vec<Param>,
) -> bool {
    if key != "tls" {
        return false;
    }
    let on = crate::models::is_truthy_toggle(value) || value.eq_ignore_ascii_case("tls");
    match scheme {
        Scheme::Vless | Scheme::Trojan => {
            if on {
                push(out, "security", "tls");
            }
        }
        Scheme::Vmess => {
            if on {
                push(out, "tls", "tls");
            }
        }
        _ => out.push(param.clone()),
    }
    true
}

/// The one Clash-only toggle spelling: mihomo writes `skip-cert-verify`, the
/// URI family reads `allowInsecure` (vless, trojan, vmess JSON) or `insecure`
/// (hysteria2, anytls). A falsy toggle means verification on, i.e. nothing to
/// emit; the `insecure`/`allowInsecure` spellings themselves pass through
/// untouched wherever the source already used them.
fn translate_skip_cert_verify(
    scheme: Scheme,
    key: &str,
    value: &str,
    out: &mut Vec<Param>,
) -> bool {
    if key != "skip-cert-verify" {
        return false;
    }
    if crate::models::is_truthy_toggle(value) {
        match scheme {
            Scheme::Vless | Scheme::Trojan | Scheme::Vmess => push(out, "allowInsecure", "1"),
            Scheme::Hysteria2 | Scheme::AnyTls => push(out, "insecure", "1"),
            _ => {}
        }
    }
    true
}

/// Structured YAML blocks flattened onto the URI scalar pairs.
fn flatten_block(key: &str, value: &str, out: &mut Vec<Param>) -> bool {
    match key {
        "ws-opts" | "http-opts" => flatten_path_headers_opts(value, out),
        "ws-headers" => flatten_host_header(value, out),
        "reality-opts" => flatten_reality_opts(value, out),
        "grpc-opts" => flatten_grpc_opts(value, out),
        "h2-opts" => flatten_h2_opts(value, out),
        "obfs-opts" => flatten_obfs_opts(value, out),
        _ => return false,
    }
    true
}

/// Copy the first present spelling of each `(param, keys)` entry out of a
/// structured block; both mihomo spellings (`kebab-case`, `camelCase`) are
/// tried in order.
fn flatten_fields(value: &str, out: &mut Vec<Param>, fields: &[(&str, &[&str])]) {
    let Some(map) = yaml_mapping(value) else {
        return;
    };
    for (param, keys) in fields {
        push_opt(
            out,
            param,
            keys.iter().find_map(|key| block_string(&map, key)),
        );
    }
}

fn flatten_host_header(value: &str, out: &mut Vec<Param>) {
    flatten_fields(value, out, &[("host", &["host"])]);
}

fn flatten_reality_opts(value: &str, out: &mut Vec<Param>) {
    flatten_fields(
        value,
        out,
        &[
            ("pbk", &["public-key", "public_key"]),
            ("sid", &["short-id", "short_id"]),
        ],
    );
}

fn flatten_grpc_opts(value: &str, out: &mut Vec<Param>) {
    flatten_fields(
        value,
        out,
        &[("servicename", &["grpc-service-name", "serviceName"])],
    );
}

fn flatten_h2_opts(value: &str, out: &mut Vec<Param>) {
    flatten_fields(value, out, &[("host", &["host"]), ("path", &["path"])]);
}

/// Snell spells its obfuscation as a nested block; the URI form is the flat
/// `obfs` / `obfs-host` pair.
fn flatten_obfs_opts(value: &str, out: &mut Vec<Param>) {
    flatten_fields(value, out, &[("obfs", &["mode"]), ("obfs-host", &["host"])]);
}

/// `ws-opts`/`http-opts`: `{path: /ws, headers: {Host: h}}` → URI `path` +
/// `host`. The remaining mihomo knobs (`max-early-data`,
/// `early-data-header-name`) have no URI spelling and are dropped rather
/// than emitted as YAML text.
fn flatten_path_headers_opts(value: &str, out: &mut Vec<Param>) {
    let Some(map) = yaml_mapping(value) else {
        return;
    };
    push_opt(out, "path", block_string(&map, "path"));
    if let Some(headers) = block_value(&map, "headers").and_then(|v| v.as_mapping()) {
        push_opt(out, "host", block_string(headers, "host"));
    }
}

fn push(out: &mut Vec<Param>, key: &str, value: &str) {
    if !value.is_empty() {
        out.push(Param {
            key: key.to_string(),
            value: value.to_string(),
            known: true,
            bare: false,
        });
    }
}

fn push_opt(out: &mut Vec<Param>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        push(out, key, &value);
    }
}

/// URI `alpn` is one comma-joined value; Clash feeds list it as a YAML
/// sequence, which the Clash parser stores as YAML text and a URI client
/// cannot read. Plain scalars pass through.
fn joined_alpn(value: &str) -> String {
    match yaml_value(value) {
        Some(serde_norway::Value::Sequence(items)) => {
            let items: Vec<String> = items.iter().filter_map(yaml_scalar).collect();
            if items.is_empty() {
                // An empty (or all-non-scalar) list has no URI spelling;
                // the empty string makes `push` drop the parameter instead
                // of emitting the raw YAML text
                String::new()
            } else {
                items.join(",")
            }
        }
        _ => value.to_string(),
    }
}

/// Parse stored YAML text back into a value, refusing alias references
/// first: block values are feed-controlled like any other parameter (see
/// [`reject_yaml_aliases`]).
fn yaml_value(text: &str) -> Option<serde_norway::Value> {
    if reject_yaml_aliases(text).is_err() {
        return None;
    }
    serde_norway::from_str(text).ok()
}

/// Parse a stored structured block (`ws-opts`, `reality-opts`, …) into a
/// mapping; `None` for anything else, including unparseable text.
fn yaml_mapping(text: &str) -> Option<serde_norway::Mapping> {
    match yaml_value(text) {
        Some(serde_norway::Value::Mapping(map)) => Some(map),
        _ => None,
    }
}

/// Case-insensitive lookup inside a parsed block.
fn block_value<'a>(map: &'a serde_norway::Mapping, key: &str) -> Option<&'a serde_norway::Value> {
    map.iter()
        .find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(key)))
        .map(|(_, v)| v)
}

/// Scalar under `key` inside a parsed block, as the text a URI value
/// needs. A sequence collapses to its items joined with `,` (Clash lists
/// hosts); anything else has no URI scalar form.
fn block_string(map: &serde_norway::Mapping, key: &str) -> Option<String> {
    match block_value(map, key)? {
        serde_norway::Value::Sequence(items) => {
            let items: Vec<String> = items.iter().filter_map(yaml_scalar).collect();
            (!items.is_empty()).then(|| items.join(","))
        }
        other => yaml_scalar(other).filter(|s| !s.is_empty()),
    }
}

/// Scalar value as text; sequences and mappings have no scalar form.
fn yaml_scalar(value: &serde_norway::Value) -> Option<String> {
    match value {
        serde_norway::Value::String(s) => Some(s.clone()),
        serde_norway::Value::Number(n) => Some(n.to_string()),
        serde_norway::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Replace line breaks in `host`, `credential` and parameter values with a
/// space, returning `None` when the entry is already clean (the overwhelming
/// case, so no allocation). `name` needs no treatment: every serializer
/// percent-encodes or JSON-escapes it.
fn sanitize_for_output(entry: &ProxyEntry) -> Option<ProxyEntry> {
    let dirty = |value: &str| value.contains(['\n', '\r']);
    let needs_fix = dirty(&entry.host)
        || dirty(&entry.credential)
        || dirty(&entry.raw_path)
        || entry
            .params
            .iter()
            .any(|p| dirty(&p.key) || dirty(&p.value));
    if !needs_fix {
        return None;
    }
    tracing::warn!(
        scheme = entry.scheme.as_str(),
        name = %entry.name.replace(['\n', '\r'], "\\n"),
        host = %truncate_utf8(&entry.host.replace(['\n', '\r'], "\\n"), 128),
        port = entry.port,
        "proxy entry carries line breaks, sanitizing before output"
    );
    let strip = |value: &str| value.replace(['\n', '\r'], " ");
    let mut clean = entry.clone();
    clean.host = strip(&entry.host);
    clean.credential = strip(&entry.credential);
    clean.raw_path = strip(&entry.raw_path);
    for param in &mut clean.params {
        param.key = param.key.replace(['\n', '\r'], " ");
        param.value = param.value.replace(['\n', '\r'], " ");
    }
    Some(clean)
}

fn serialize_naive(entry: &ProxyEntry) -> String {
    let transport = entry.naive_transport().unwrap_or("https");
    let prefix = format!("naive+{transport}://");
    // Serialize through the generic machinery, then swap the prefix; the
    // synthetic parameter itself must not leak into the query string
    let mut stripped = entry.clone();
    stripped
        .params
        .retain(|p| p.key != uri::NAIVE_TRANSPORT_PARAM);
    let spec_prefix = uri::NAIVE_SPEC.prefix;
    let generic = uri::serialize_with_spec(&uri::NAIVE_SPEC, &stripped);
    format!("{prefix}{}", &generic[spec_prefix.len()..])
}

/// How many unrecognized-line samples [`ParsedSubscription`] keeps.
const UNRECOGNIZED_SAMPLES: usize = 5;

/// Aggregated result of parsing a whole subscription payload.
#[derive(Debug, Default)]
pub struct ParsedSubscription {
    pub entries: Vec<ProxyEntry>,
    /// Recognized lines deliberately dropped (`happ://`).
    pub discarded: usize,
    /// Unknown/malformed lines skipped.
    pub unrecognized: usize,
    /// Structured-format (Clash YAML, sing-box/Xray JSON) items that
    /// produced no entry: unsupported types, malformed items and any further
    /// skip class the structured parsers report, logged once per payload.
    pub skipped: usize,
    /// The format the payload was detected (or pinned) as.
    pub format: InputFormat,
    /// Up to [`UNRECOGNIZED_SAMPLES`] unrecognized lines, each truncated,
    /// for the diagnostics of a payload that recognized nothing.
    pub unrecognized_samples: Vec<String>,
}

/// Decode and parse a full subscription payload.
///
/// `encoding` and `input_format` mirror the `sources` columns: explicit pins
/// override auto-detection. Returns `Err` only when the payload as a whole
/// is unusable (bad pinned base64, invalid YAML/JSON); individual bad lines
/// are counted and skipped, never fatal.
pub fn parse_subscription(
    payload: &str,
    encoding: Encoding,
    input_format: Option<InputFormat>,
) -> crate::Result<ParsedSubscription> {
    let text = decode_payload(payload, encoding)?;
    let format = match input_format {
        Some(pinned) => pinned,
        None => detect_format(&text),
    };
    match format {
        InputFormat::UriList => parse_uri_list(&text, format),
        InputFormat::ClashYaml => parse_clash_payload(&text),
        InputFormat::SingBoxJson => parse_singbox_payload(&text),
    }
}

/// Unwrap the transport encoding. `auto` base64-decodes only when the payload
/// cannot already be a plain subscription (no `://` marker) and decodes to
/// something subscription-shaped: a URI list, Clash YAML, or a JSON config
/// (object or array, the v2rayN share format). The structured markers come
/// from [`detect_structured_format`], the same function the format detection
/// reads, so a wrapped payload with a structured marker decodes into the
/// format that marker selects.
fn decode_payload(payload: &str, encoding: Encoding) -> crate::Result<Cow<'_, str>> {
    match encoding {
        Encoding::Plain => Ok(Cow::Borrowed(payload)),
        Encoding::Base64 => decode_base64_text(payload)
            .map(Cow::Owned)
            .map_err(|reason| {
                crate::Error::Parse(format!(
                    "payload is not valid base64 ({reason}, {} bytes; pinned encoding)",
                    payload.len()
                ))
            }),
        Encoding::Auto => {
            let trimmed = payload.trim();
            if !trimmed.is_empty()
                && !trimmed.contains("://")
                && let Ok(decoded) = decode_base64_text(trimmed)
            {
                if decoded.contains("://") || detect_structured_format(&decoded).is_some() {
                    return Ok(Cow::Owned(decoded));
                }
                // Decoded to text but nothing subscription-shaped inside:
                // the source probably pinned the wrong encoding
                tracing::warn!(
                    bytes = trimmed.len(),
                    "payload looks base64-encoded but did not decode to a subscription; \
                     try pinning the encoding"
                );
            }
            Ok(Cow::Borrowed(payload))
        }
    }
}

/// Decode a base64 payload to text. The `Err` reason distinguishes why the
/// payload was refused: `bad-base64` (not valid under either alphabet),
/// `non-utf8` (binary garbage) or `empty` (nothing left after decoding).
fn decode_base64_text(input: &str) -> Result<String, &'static str> {
    // Feeds wrap long payloads at 76 columns or pad them with blank lines;
    // base64 has no whitespace of its own, so interior whitespace (which
    // also breaks the length-modulo check) is stripped before decoding
    let compact = input.split_whitespace().collect::<String>();
    let Some(bytes) = uri::decode_b64_lenient(&compact) else {
        return Err(if compact.is_empty() {
            "empty"
        } else {
            "bad-base64"
        });
    };
    let text = String::from_utf8(bytes).map_err(|_| "non-utf8")?;
    if text.trim().is_empty() {
        return Err("empty");
    }
    Ok(text)
}

/// The structured-format markers of a subscription payload: JSON (an object
/// or the v2rayN share array) means sing-box, a `proxies:` key means Clash
/// YAML. `None` leaves the payload to the URI-list parser. The one shared
/// marker set of [`decode_payload`] (the base64 gate must unwrap anything
/// the detection below would recognize) and of [`detect_format`].
fn detect_structured_format(text: &str) -> Option<InputFormat> {
    // A leading UTF-8 BOM precedes the markers in the wild; both callers
    // read this, so it is stripped once here
    let text = text.trim_start_matches('\u{feff}');
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Some(InputFormat::SingBoxJson);
    }
    // CRLF needs no separate `\r\nproxies:` check: that spelling contains
    // `\nproxies:` already
    let has_proxies_key = trimmed.starts_with("proxies:") || text.contains("\nproxies:");
    if has_proxies_key {
        return Some(InputFormat::ClashYaml);
    }
    None
}

fn detect_format(text: &str) -> InputFormat {
    detect_structured_format(text).unwrap_or(InputFormat::UriList)
}

fn parse_uri_list(text: &str, format: InputFormat) -> crate::Result<ParsedSubscription> {
    let mut result = ParsedSubscription {
        format,
        ..Default::default()
    };
    let mut unknown_schemes: HashSet<String> = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if result.entries.len() >= MAX_ENTRIES {
            // Past the cap: the rest is counted instead of parsed, so the
            // truncation shows
            result.unrecognized += 1;
            continue;
        }
        match parse_line(line) {
            LineOutcome::Parsed(entry) => result.entries.push(entry),
            LineOutcome::Discarded => result.discarded += 1,
            LineOutcome::Unrecognized => {
                result.unrecognized += 1;
                // Keep a few samples so a payload that recognizes nothing
                // can be diagnosed from the aggregate result alone
                if result.unrecognized_samples.len() < UNRECOGNIZED_SAMPLES {
                    result
                        .unrecognized_samples
                        .push(truncate_utf8(line, 80).to_string());
                }
                // One log per unknown scheme per payload, not once per
                // line: a feed of ten thousand junk lines must not flood
                // the log
                if let Some((scheme, _)) = line.split_once("://")
                    && unknown_schemes.insert(scheme.to_ascii_lowercase())
                {
                    tracing::debug!(scheme, "unrecognized proxy scheme");
                }
            }
        }
    }
    Ok(result)
}

/// Turn one dialect's payload result into a subscription: name the skipped
/// components once per payload, then keep only their aggregate. The
/// aggregate alone hides which part of the feed was dropped.
fn payload_subscription<T>(
    result: Result<T, String>,
    dialect: &str,
    format: InputFormat,
    unpack: impl FnOnce(T) -> (Vec<ProxyEntry>, usize, usize, usize),
) -> crate::Result<ParsedSubscription> {
    let parsed = result.map_err(crate::Error::Parse)?;
    let (entries, unsupported, invalid, dropped) = unpack(parsed);
    let skipped = unsupported + invalid + dropped;
    if skipped > 0 {
        tracing::warn!(
            unsupported,
            invalid,
            skipped = dropped,
            "{dialect} payload: items produced no entry"
        );
    }
    Ok(ParsedSubscription {
        entries,
        skipped,
        format,
        ..Default::default()
    })
}

fn parse_clash_payload(text: &str) -> crate::Result<ParsedSubscription> {
    payload_subscription(
        clash::parse_payload(text),
        "clash",
        InputFormat::ClashYaml,
        |r| (r.entries, r.unsupported, r.invalid, r.skipped),
    )
}

fn parse_singbox_payload(text: &str) -> crate::Result<ParsedSubscription> {
    payload_subscription(
        singbox::parse_payload(text),
        "sing-box",
        InputFormat::SingBoxJson,
        |r| (r.entries, r.unsupported, r.invalid, r.skipped),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_for(line: &str) -> ProxyEntry {
        match parse_line(line) {
            LineOutcome::Parsed(entry) => entry,
            other => panic!("expected Parsed for {line:?}, got {other:?}"),
        }
    }

    /// Compare two entries ignoring `raw_line`, which legitimately differs
    /// after a re-serialization.
    fn assert_semantically_equal(a: &ProxyEntry, b: &ProxyEntry) {
        assert_eq!(a.scheme, b.scheme, "scheme");
        assert_eq!(a.name, b.name, "name");
        assert_eq!(a.host, b.host, "host");
        assert_eq!(a.port, b.port, "port");
        assert_eq!(a.credential, b.credential, "credential");
        assert_eq!(a.params, b.params, "params");
        assert_eq!(a.raw_path, b.raw_path, "raw_path");
    }

    #[test]
    fn naive_transport_round_trip() {
        let line =
            "naive+https://User:d75ca9b2@grape.example.net:5443?sni=grape.example.net#Unknown";
        let entry = entry_for(line);
        assert_eq!(entry.scheme, Scheme::Naive);
        assert_eq!(entry.naive_transport(), Some("https"));
        assert_eq!(serialize(&entry), line);
    }

    #[test]
    fn a_payload_with_too_many_entries_is_capped() {
        let payload = (0..MAX_ENTRIES + 10)
            .map(|i| format!("vless://u{i}@h{i}.example.com:443#n{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let result = parse_subscription(&payload, Encoding::Plain, None).unwrap();
        assert_eq!(result.entries.len(), MAX_ENTRIES);
        assert_eq!(result.unrecognized, 10);
    }

    /// The naive transport rides in a synthetic parameter, so it must never
    /// reach a client: the emitted URI carries the transport in the scheme
    /// prefix, nothing else.
    #[test]
    fn the_naive_transport_parameter_never_leaves_the_module() {
        let line =
            "naive+quic://User:d75ca9b2@grape.example.net:5443?sni=grape.example.net#Unknown";
        let mut entry = entry_for(line);
        assert_eq!(entry.naive_transport(), Some("quic"));
        assert_eq!(serialize(&entry), line);

        // The stored shape (no source line): the serializer rebuilds the
        // prefix from the synthetic parameter and drops the parameter itself
        entry.raw_line.clear();
        let out = serialize(&entry);
        assert!(out.starts_with("naive+quic://"), "{out}");
        assert!(!out.contains("naive_transport"), "{out}");
        assert_eq!(out.matches('?').count(), 1, "{out}");
    }

    fn clash_entries(yaml: &str) -> Vec<ProxyEntry> {
        parse_subscription(yaml, Encoding::Plain, Some(InputFormat::ClashYaml))
            .unwrap()
            .entries
    }

    /// A Clash vless item carries mihomo field names; served as a URI it
    /// must come out in the vocabulary a URI client understands, otherwise
    /// the node connects without TLS or transport.
    #[test]
    fn clash_vless_item_serializes_onto_the_uri_vocabulary() {
        let yaml = concat!(
            "proxies:\n",
            "  - name: ws-node\n",
            "    type: vless\n",
            "    server: h.example.com\n",
            "    port: 443\n",
            "    uuid: uuid-1\n",
            "    tls: true\n",
            "    servername: s.example.com\n",
            "    network: ws\n",
            "    client-fingerprint: chrome\n",
            "    flow: xtls-rprx-vision\n",
            "    skip-cert-verify: true\n",
            "    alpn: [h2, http/1.1]\n",
            "    ws-opts:\n",
            "      path: /ws\n",
            "      headers:\n",
            "        Host: ws.example.com\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(
            line.starts_with("vless://uuid-1@h.example.com:443?"),
            "{line}"
        );
        for expected in [
            "security=tls",
            "sni=s.example.com",
            "type=ws",
            "path=/ws",
            "host=ws.example.com",
            "fp=chrome",
            "flow=xtls-rprx-vision",
            "allowInsecure=1",
            "alpn=h2,http/1.1",
        ] {
            assert!(line.contains(expected), "missing {expected:?} in {line}");
        }
        for gone in [
            "network=",
            "servername",
            "ws-opts",
            "skip-cert-verify",
            "tls=true",
        ] {
            assert!(!line.contains(gone), "{gone:?} still in {line}");
        }
        assert!(line.ends_with("#ws-node"), "{line}");

        // The emitted line re-parses into the equivalent entry
        let back = entry_for(&line);
        assert_eq!(back.param("security"), Some("tls"));
        assert_eq!(back.param("sni"), Some("s.example.com"));
        assert_eq!(back.param("type"), Some("ws"));
        assert_eq!(back.param("path"), Some("/ws"));
        assert_eq!(back.param("host"), Some("ws.example.com"));
        assert_eq!(back.param("allowInsecure"), Some("1"));
    }

    /// A Clash vmess item is re-encoded with the vmess JSON vocabulary
    /// (`scy`/`aid`/`net`, `tls` as a string), not the mihomo one.
    #[test]
    fn clash_vmess_item_serializes_onto_the_vmess_json_vocabulary() {
        let yaml = concat!(
            "proxies:\n",
            "  - {name: vm, type: vmess, server: h.example.com, port: 443, uuid: uuid-2, ",
            "alterId: 4, cipher: aes-128-gcm, network: ws, ws-path: /wsp, ",
            "ws-headers: {Host: vh.example.com}, tls: true}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.starts_with("vmess://"), "{line}");
        let back = entry_for(&line);
        assert_eq!(back.scheme, Scheme::Vmess);
        assert_eq!(back.host, "h.example.com");
        assert_eq!(back.param("scy"), Some("aes-128-gcm"));
        assert_eq!(back.param("aid"), Some("4"));
        assert_eq!(back.param("net"), Some("ws"));
        assert_eq!(back.param("path"), Some("/wsp"));
        assert_eq!(back.param("host"), Some("vh.example.com"));
        assert_eq!(back.param("tls"), Some("tls"));
        for gone in ["cipher", "network", "ws-path", "ws-headers", "alterId"] {
            assert!(
                back.param_ignore_case(gone).is_none(),
                "{gone} still present"
            );
        }
    }

    /// The structured blocks Clash keeps as YAML text (`reality-opts`,
    /// `grpc-opts`) flatten onto the URI scalars; the block text itself
    /// must never leak into the query.
    #[test]
    fn clash_structured_blocks_flatten_onto_uri_params() {
        let yaml = concat!(
            "proxies:\n",
            "  - name: r\n",
            "    type: vless\n",
            "    server: h.example.com\n",
            "    port: 443\n",
            "    uuid: u\n",
            "    network: grpc\n",
            "    grpc-opts:\n",
            "      grpc-service-name: svc\n",
            "    reality-opts:\n",
            "      public-key: PBK123\n",
            "      short-id: ab12\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.contains("type=grpc"), "{line}");
        assert!(line.contains("servicename=svc"), "{line}");
        assert!(line.contains("pbk=PBK123"), "{line}");
        assert!(line.contains("sid=ab12"), "{line}");
        assert!(!line.contains("grpc-opts"), "{line}");
        assert!(!line.contains("reality-opts"), "{line}");
        let back = entry_for(&line);
        assert_eq!(back.param("pbk"), Some("PBK123"));
        assert_eq!(back.param("sid"), Some("ab12"));
        assert_eq!(back.param("servicename"), Some("svc"));
    }

    /// `h2-opts` and `http-opts` flatten onto the URI scalars the same way
    /// `ws-opts` does: the block text itself must never leak into the query.
    #[test]
    fn clash_h2_and_http_opts_flatten_onto_uri_params() {
        let yaml = concat!(
            "proxies:\n",
            "  - {name: h2, type: vless, server: h.example.com, port: 443, uuid: u, ",
            "network: h2, h2-opts: {host: [a.com, b.com], path: /p}}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.contains("type=h2"), "{line}");
        assert!(line.contains("host=a.com,b.com"), "{line}");
        assert!(line.contains("path=/p"), "{line}");
        assert!(!line.contains("h2-opts"), "{line}");

        let yaml = concat!(
            "proxies:\n",
            "  - {name: hp, type: vless, server: h.example.com, port: 443, uuid: u, ",
            "network: http, http-opts: {path: /x, headers: {Host: hh}}}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.contains("type=http"), "{line}");
        assert!(line.contains("path=/x"), "{line}");
        assert!(line.contains("host=hh"), "{line}");
        assert!(!line.contains("http-opts"), "{line}");
    }

    /// mihomo spells REALITY as `tls: true` + `reality-opts`; the URI
    /// vocabulary is `security=reality`, never plain TLS.
    #[test]
    fn clash_vless_reality_item_serializes_with_security_reality() {
        let yaml = concat!(
            "proxies:\n",
            "  - name: rl\n",
            "    type: vless\n",
            "    server: h.example.com\n",
            "    port: 443\n",
            "    uuid: u-1\n",
            "    tls: true\n",
            "    servername: s.example.com\n",
            "    client-fingerprint: chrome\n",
            "    reality-opts:\n",
            "      public-key: PBK123\n",
            "      short-id: ab12\n",
            "    network: tcp\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.starts_with("vless://u-1@h.example.com:443?"), "{line}");
        assert!(line.contains("security=reality"), "{line}");
        assert!(!line.contains("security=tls"), "{line}");
        for expected in ["pbk=PBK123", "sid=ab12", "sni=s.example.com", "fp=chrome"] {
            assert!(line.contains(expected), "missing {expected:?} in {line}");
        }
        let back = entry_for(&line);
        assert_eq!(back.param("security"), Some("reality"));
        assert_eq!(back.param("pbk"), Some("PBK123"));
        assert_eq!(back.param("sid"), Some("ab12"));
    }

    #[test]
    fn clash_snell_obfs_block_flattens_to_obfs_params() {
        let yaml = concat!(
            "proxies:\n",
            "  - {name: sn, type: snell, server: 1.2.3.4, port: 44046, psk: psk1, ",
            "version: 4, obfs-opts: {mode: http, host: bing.com}}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.starts_with("snell://psk1@1.2.3.4:44046?"), "{line}");
        assert!(line.contains("obfs=http"), "{line}");
        assert!(line.contains("obfs-host=bing.com"), "{line}");
        assert!(!line.contains("obfs-opts"), "{line}");
        let back = entry_for(&line);
        assert_eq!(back.param("obfs"), Some("http"));
        assert_eq!(back.param("obfs-host"), Some("bing.com"));
        assert_eq!(back.param("version"), Some("4"));
    }

    /// The camelCase spelling mihomo's editor writes is accepted after the
    /// kebab-case one.
    #[test]
    fn clash_grpc_opts_accepts_the_camel_case_key() {
        let yaml = concat!(
            "proxies:\n",
            "  - {name: g, type: vless, server: h.example.com, port: 443, uuid: u, ",
            "network: grpc, grpc-opts: {serviceName: svc-1}}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert!(line.contains("servicename=svc-1"), "{line}");
        assert!(!line.contains("grpc-opts"), "{line}");
    }

    /// A falsy toggle is indistinguishable from no toggle: nothing is
    /// emitted, the line stays clean.
    #[test]
    fn clash_falsy_toggles_are_dropped() {
        let yaml = concat!(
            "proxies:\n",
            "  - {name: n, type: vless, server: h.example.com, port: 443, uuid: u, ",
            "tls: false, skip-cert-verify: false}\n",
        );
        let line = serialize(&clash_entries(yaml)[0]);
        assert_eq!(line, "vless://u@h.example.com:443#n");
    }

    /// The translation is for line-less entries only: a URI line keeps its
    /// stored spelling in the output, mihomo-looking or not.
    #[test]
    fn uri_sourced_entries_are_not_translated() {
        let line = "vless://u@h.example.com:443?network=ws&servername=x.example.com&tls=true#n";
        let entry = entry_for(line);
        assert_eq!(serialize(&entry), line);
    }

    /// The runtime half of the registry invariant behind `serialize`'s
    /// lookup: every scheme the parsers can produce renders a line. The
    /// compile-time half lives in `uri::spec_of_scheme`, whose match over
    /// `Scheme` is exhaustive, so a new variant without a registry entry is
    /// a compile error, not a panic on this path.
    #[test]
    fn every_scheme_serializes_through_its_own_serializer() {
        for scheme in Scheme::all() {
            let entry = ProxyEntry {
                scheme: *scheme,
                name: "n".into(),
                host: "h.example.com".into(),
                port: 443,
                credential: "pw".into(),
                params: vec![],
                raw_path: String::new(),
                raw_line: String::new(),
                canonical: None,
            };
            let line = serialize(&entry);
            assert!(line.starts_with(scheme.as_str()), "{scheme}: {line}");
        }
    }

    #[test]
    fn happ_is_discarded() {
        assert!(matches!(
            parse_line("happ://some-encoded-payload"),
            LineOutcome::Discarded
        ));
    }

    /// A line break in `host`/`credential`/params splits one stored proxy
    /// into several output lines, smuggling a proxy of a different scheme
    /// past a source's protocol allowlist.
    #[test]
    fn line_breaks_are_rejected_at_parse_time() {
        let clash = |body: &str| {
            parse_subscription(body, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap()
        };

        // Credential: a trojan-only source would have served a vless node
        let smuggled = clash(concat!(
            "proxies:\n",
            "  - name: ok\n",
            "    type: trojan\n",
            "    server: good.example.com\n",
            "    port: 443\n",
            "    password: \"pw\\nvless://SMUGGLED@3.3.3.3:443#pwn\"\n",
        ));
        assert!(smuggled.entries.is_empty());
        assert_eq!(smuggled.skipped, 1);

        let bad_host = clash(concat!(
            "proxies:\n",
            "  - name: ok\n",
            "    type: trojan\n",
            "    server: \"h.example.com\\nvless://X@9.9.9.9:443#inj\"\n",
            "    port: 443\n",
            "    password: pw\n",
        ));
        assert!(bad_host.entries.is_empty());
        assert_eq!(bad_host.skipped, 1);

        // vmess JSON carries the same risk through `add` and `id`
        let json = r#"{"v":"2","ps":"x","add":"h.example.com","port":"443","id":"u\nvless://Y@8.8.8.8:443#inj"}"#;
        let b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            json.as_bytes(),
        );
        assert!(matches!(
            parse_line(&format!("vmess://{b64}")),
            LineOutcome::Unrecognized
        ));
    }

    /// Every alias shape a feed can carry is refused; `key:*a` is a plain
    /// scalar in block context, but the boundary set is deliberately wide.
    #[test]
    fn yaml_alias_forms_are_rejected() {
        for payload in [
            "proxies: &a [*a]",
            "proxies:\n  - *a\n",
            "a: [*b, {c: *d}]\n",
            "*anchor: value\n",
            "key:*a\n",
            "x: &a 1\ny: *a\n",
            "folded: >\n  text\nnext: *a\n",
            // libyaml scans `?*a` in flow context as an alias even without a
            // space, so a bomb hides behind a `?` from whitespace-only checks
            "a: [?*a, ?*b]\n",
            // `x: a |` is a plain scalar ending in `|`, not a block header;
            // the alias-shaped line after it must still be caught
            "x: a |\n *b",
        ] {
            assert!(
                reject_yaml_aliases(payload).is_err(),
                "must reject: {payload:?}"
            );
        }
    }

    /// Quoted scalars, comments, block-scalar content and stars inside
    /// plain scalars are literal text: real configs carrying them must keep
    /// parsing. The two-line quoted scalar carries its state across lines.
    #[test]
    fn yaml_without_alias_references_still_parses() {
        for payload in [
            "name: \"*HK 01\"\n",
            "password: pass*word\n",
            "password: 'p*w'\n",
            "# *a comment\nkey: v\n",
            "script: |\n  echo *alias\nend: 1\n",
            "folded: >-\n  a *b\n",
            "- plain\n- list\n",
            "a: \"line1\n  line2 *b\"\n",
            "proxies:\n  - {name: n, type: trojan, server: h, port: 443, password: 'p*w'}\n",
            // Block-scalar headers with an explicit indentation indicator, a
            // sequence-entry header and a folded header with a comment: the
            // content lines are literal text, alias-shaped or not
            "s: |2\n text *x",
            "- |\n *a",
            "s: >2- # c\n a *b",
        ] {
            assert!(
                reject_yaml_aliases(payload).is_ok(),
                "must accept: {payload:?}"
            );
        }
    }

    /// A quote inside a plain scalar is an ordinary character, not a
    /// quoting delimiter.
    #[test]
    fn a_quote_inside_a_plain_scalar_does_not_hide_an_alias() {
        for payload in [
            "name: foo \" *a\n",
            "name: foo ' *a\n",
            "name: foo \" *a\nother: 1\n",
        ] {
            assert!(
                reject_yaml_aliases(payload).is_err(),
                "must reject: {payload:?}"
            );
        }
    }

    #[test]
    fn parse_error_kinds_render_their_wire_names() {
        for (kind, expected) in [
            (ParseErrorKind::MalformedPayload, "malformed-payload"),
            (ParseErrorKind::MissingField, "missing-field"),
            (ParseErrorKind::InvalidField, "invalid-field"),
            (ParseErrorKind::OverCap, "over-cap"),
        ] {
            assert_eq!(kind.as_str(), expected);
        }
    }

    /// The `tls` toggle has one target spelling per scheme family and no
    /// meaning outside it: a wrong target leaves the node on plaintext.
    #[test]
    fn clash_tls_toggle_translates_by_scheme() {
        let vless = |tls: &str| {
            serialize(
                &clash_entries(&format!(
                    "proxies:\n  - {{name: n, type: vless, server: h.example.com, port: 443, uuid: u, tls: {tls}}}\n"
                ))[0],
            )
        };
        for on in ["true", "TLS"] {
            let line = vless(on);
            assert_eq!(entry_for(&line).param("security"), Some("tls"), "{line}");
        }
        assert_eq!(vless("false"), "vless://u@h.example.com:443#n");

        let trojan = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: trojan, server: h.example.com, port: 443, password: p, tls: true}\n",
            )[0],
        );
        assert_eq!(entry_for(&trojan).param("security"), Some("tls"));

        // vmess JSON spells the same state as the string `tls`
        let vmess = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: vmess, server: h.example.com, port: 443, uuid: u, tls: true}\n",
            )[0],
        );
        assert_eq!(entry_for(&vmess).param("tls"), Some("tls"));

        // A scheme without a toggle spelling passes the field through
        let hy2 = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: hysteria2, server: h.example.com, port: 443, password: p, tls: true}\n",
            )[0],
        );
        assert_eq!(entry_for(&hy2).param("tls"), Some("true"));
    }

    /// `skip-cert-verify` splits into two URI spellings by scheme; on any
    /// other scheme a truthy value emits nothing at all.
    #[test]
    fn clash_skip_cert_verify_translates_by_scheme() {
        let serialized = |item: &str| serialize(&clash_entries(item)[0]);

        for item in [
            "proxies:\n  - {name: n, type: vless, server: h.example.com, port: 443, uuid: u, skip-cert-verify: true}\n",
            "proxies:\n  - {name: n, type: vmess, server: h.example.com, port: 443, uuid: u, skip-cert-verify: true}\n",
            "proxies:\n  - {name: n, type: trojan, server: h.example.com, port: 443, password: p, skip-cert-verify: true}\n",
        ] {
            let back = entry_for(&serialized(item));
            assert_eq!(back.param("allowInsecure"), Some("1"), "{item}");
        }
        for item in [
            "proxies:\n  - {name: n, type: hysteria2, server: h.example.com, port: 443, password: p, skip-cert-verify: true}\n",
            "proxies:\n  - {name: n, type: anytls, server: h.example.com, port: 443, password: p, skip-cert-verify: true}\n",
        ] {
            let back = entry_for(&serialized(item));
            assert_eq!(back.param("insecure"), Some("1"), "{item}");
        }

        let socks = serialized(
            "proxies:\n  - {name: n, type: socks5, server: h.example.com, port: 443, skip-cert-verify: true}\n",
        );
        let back = entry_for(&socks);
        assert_eq!(back.param("insecure"), None, "{socks}");
        assert_eq!(back.param_ignore_case("skip-cert-verify"), None, "{socks}");

        assert_eq!(
            serialized(
                "proxies:\n  - {name: n, type: vless, server: h.example.com, port: 443, uuid: u, skip-cert-verify: false}\n",
            ),
            "vless://u@h.example.com:443#n"
        );
    }

    /// Every structured block has its URI scalar pair, including the
    /// snake_case and camelCase aliases a feed may use instead of mihomo's
    /// hyphenated spelling.
    #[test]
    fn clash_block_params_flatten_onto_uri_scalars() {
        let vless = |extra: &str| {
            serialize(
                &clash_entries(&format!(
                    "proxies:\n  - {{name: n, type: vless, server: h.example.com, port: 443, uuid: u, {extra}}}\n"
                ))[0],
            )
        };

        let line = vless("network: ws, ws-headers: {Host: wh.example.com}");
        assert_eq!(entry_for(&line).param("host"), Some("wh.example.com"));

        // ws-opts carries the same header mapping under its own key
        let line = vless("network: ws, ws-opts: {path: /wp, headers: {Host: hw.example.com}}");
        let back = entry_for(&line);
        assert_eq!(back.param("path"), Some("/wp"));
        assert_eq!(back.param("host"), Some("hw.example.com"));

        // grpc: mihomo hyphen, then the camelCase alias
        let line = vless("network: grpc, grpc-opts: {grpc-service-name: svc}");
        assert_eq!(entry_for(&line).param("servicename"), Some("svc"));
        let line = vless("network: grpc, grpc-opts: {serviceName: svc9}");
        assert_eq!(entry_for(&line).param("servicename"), Some("svc9"));

        // reality: the snake_case aliases exercise the fallback lookup of the
        // block below (the forced `security=reality` rewrite keys off the
        // hyphen spelling only, pinned by the hyphen test above)
        let line = vless("reality-opts: {public_key: PBK9, short_id: zz}");
        let back = entry_for(&line);
        assert_eq!(back.param("pbk"), Some("PBK9"));
        assert_eq!(back.param("sid"), Some("zz"));

        let line = vless("network: h2, h2-opts: {host: [a.com], path: /p9}");
        let back = entry_for(&line);
        assert_eq!(back.param("host"), Some("a.com"));
        assert_eq!(back.param("path"), Some("/p9"));

        // http-opts: headers nest one level deeper, and without them only
        // the path is emitted
        let line = vless("network: http, http-opts: {path: /x, headers: {Host: hh}}");
        let back = entry_for(&line);
        assert_eq!(back.param("path"), Some("/x"));
        assert_eq!(back.param("host"), Some("hh"));
        let line = vless("network: http, http-opts: {path: /y}");
        let back = entry_for(&line);
        assert_eq!(back.param("path"), Some("/y"));
        assert_eq!(back.param("host"), None);

        let snell = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: snell, server: 1.2.3.4, port: 44046, psk: p, obfs-opts: {mode: http, host: bing.com}}\n",
            )[0],
        );
        let back = entry_for(&snell);
        assert_eq!(back.param("obfs"), Some("http"));
        assert_eq!(back.param("obfs-host"), Some("bing.com"));
    }

    /// A block holding a plain scalar (not a mapping) has no URI spelling
    /// and is dropped instead of leaking its text into the query.
    #[test]
    fn clash_scalar_blocks_are_dropped() {
        let line = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: vless, server: h.example.com, port: 443, uuid: u, network: ws, ws-opts: 5, ws-headers: nope}\n",
            )[0],
        );
        let back = entry_for(&line);
        assert_eq!(back.param("path"), None, "{line}");
        assert_eq!(back.param("host"), None, "{line}");
        assert!(!line.contains("ws-opts"), "{line}");
        assert!(!line.contains("ws-headers"), "{line}");
    }

    /// A parameter that translates to nothing (empty value) is dropped
    /// rather than emitted as `key=`; an untranslated key passes through.
    #[test]
    fn clash_empty_translation_is_dropped_and_unknown_keys_pass_through() {
        let line = serialize(
            &clash_entries(
                "proxies:\n  - {name: n, type: vless, server: h.example.com, port: 443, uuid: u, servername: '', ws-path: '', note: hello}\n",
            )[0],
        );
        let back = entry_for(&line);
        assert_eq!(back.param_ignore_case("servername"), None, "{line}");
        assert_eq!(back.param("path"), None, "{line}");
        assert_eq!(back.param_ignore_case("note"), Some("hello"), "{line}");
    }

    /// End to end: an alias bomb is refused before it reaches the YAML
    /// parser instead of amplifying.
    #[test]
    fn alias_bomb_is_rejected_at_parse_time() {
        let bomb = "proxies: &a [0,0,0,0,0,0,0,0]\n".to_string() + &"*a, ".repeat(200) + "*a\n";
        let err =
            parse_subscription(&bomb, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap_err();
        assert!(matches!(err, crate::Error::Parse(_)));
    }

    /// Defence in depth for rows that predate the parser check or were
    /// written straight into SQLite: the serializer must still emit one line.
    #[test]
    fn serialize_sanitizes_line_breaks_it_is_handed() {
        let entry = ProxyEntry {
            scheme: Scheme::Trojan,
            name: "n\n# forged".into(),
            host: "h.example.com\nvless://X@9.9.9.9:443#inj".into(),
            port: 443,
            credential: "pw\nsmuggled".into(),
            params: vec![crate::models::Param {
                key: "sni".into(),
                value: "a\n# profile-title: FORGED".into(),
                known: true,
                bare: false,
            }],
            raw_path: String::new(),
            raw_line: String::new(),
            canonical: None,
        };
        let line = serialize(&entry);
        assert_eq!(line.lines().count(), 1, "{line:?}");
        assert!(!line.contains('\n') && !line.contains('\r'));
        // The name rode percent-encoded, so the forged `#` comment cannot
        // split it off the line
        assert!(line.contains("%0A%23"), "{line}");
        assert_eq!(entry_for(&line).name, "n\n# forged");
    }

    #[test]
    fn unknown_scheme_is_unrecognized() {
        assert!(matches!(
            parse_line("wireguard://abc"),
            LineOutcome::Unrecognized
        ));
        assert!(matches!(
            parse_line("just some text"),
            LineOutcome::Unrecognized
        ));
    }

    /// Port 0 is not a dialable endpoint, so `vless://uuid@host:0` is
    /// dropped at parse time: no record with it reaches the database and a
    /// subscription built from stored proxies can never carry it. The schema
    /// CHECK (migration 0018) is the second gate behind this one.
    #[test]
    fn a_zero_port_uri_produces_no_entry() {
        assert!(matches!(
            parse_line("vless://uuid@host:0#name"),
            LineOutcome::Unrecognized
        ));
        let result =
            parse_subscription("vless://uuid@host:0#name\n", Encoding::Plain, None).unwrap();
        assert_eq!(result.entries.len(), 0);
    }

    /// Scheme matching is on the lower-cased spelling: real feeds write
    /// `VLESS://` and `Trojan://` just as often as the canonical form.
    #[test]
    fn mixed_case_scheme_spellings_parse() {
        assert_eq!(entry_for("VLESS://u@h:1#n").scheme, Scheme::Vless);
        assert_eq!(entry_for("Trojan://p@h:1#n").scheme, Scheme::Trojan);
        assert_eq!(
            entry_for("hysteria2://p@h:1?sni=h#n").scheme,
            Scheme::Hysteria2
        );
    }

    #[test]
    fn hy2_alias_parses_to_hysteria2() {
        let entry = entry_for("hy2://pass@host:443?sni=host#n");
        assert_eq!(entry.scheme, Scheme::Hysteria2);
    }

    #[test]
    fn auto_detects_base64_wrapped_uri_list() {
        use base64::Engine;
        let inner = "vless://uuid@1.2.3.4:443?security=reality#A\n# comment\ntrojan://pw@h:443#B\n";
        let wrapped = base64::engine::general_purpose::STANDARD.encode(inner);
        let result = parse_subscription(&wrapped, Encoding::Auto, None).unwrap();
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.format, InputFormat::UriList);
    }

    /// Real producers wrap the payload at 76 columns (email-style) or add
    /// blank lines; interior whitespace is not base64 and would otherwise
    /// make the whole payload fall back to plain-text parsing, silently
    /// yielding zero entries.
    #[test]
    fn line_wrapped_base64_payload_decodes() {
        use base64::Engine;
        let inner = "vless://uuid@1.2.3.4:443?security=reality#A\nvless://uuid2@5.6.7.8:8443#B\n";
        let compact = base64::engine::general_purpose::STANDARD.encode(inner);
        let wrapped: String = compact
            .chars()
            .collect::<Vec<_>>()
            .chunks(16)
            .map(|chunk| chunk.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");

        let result = parse_subscription(&wrapped, Encoding::Auto, None).unwrap();
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.format, InputFormat::UriList);
        // The pinned encoding takes the wrapped form too
        let result = parse_subscription(&wrapped, Encoding::Base64, None).unwrap();
        assert_eq!(result.entries.len(), 2);
    }

    #[test]
    fn auto_detects_clash_yaml() {
        let yaml = "proxies:\n  - {name: n, type: trojan, server: h, port: 443, password: p}\n";
        let result = parse_subscription(yaml, Encoding::Auto, None).unwrap();
        assert_eq!(result.format, InputFormat::ClashYaml);
        assert_eq!(result.entries.len(), 1);
    }

    #[test]
    fn auto_detects_sing_box_json() {
        let json = r#"{"outbounds":[{"type":"trojan","tag":"t","server":"h","server_port":443,"password":"p"}]}"#;
        let result = parse_subscription(json, Encoding::Auto, None).unwrap();
        assert_eq!(result.format, InputFormat::SingBoxJson);
        assert_eq!(result.entries.len(), 1);

        // The v2rayN share format is a bare array of configs
        let array = r#"[{"outbounds":[{"type":"trojan","tag":"t","server":"h","server_port":443,"password":"p"}]}]"#;
        let result = parse_subscription(array, Encoding::Auto, None).unwrap();
        assert_eq!(result.format, InputFormat::SingBoxJson);
        assert_eq!(result.entries.len(), 1);
    }

    #[test]
    fn auto_detects_base64_wrapped_sing_box_json() {
        use base64::Engine;
        let inner = r#"{"outbounds":[{"type":"trojan","tag":"t","server":"h","server_port":443,"password":"p"}]}"#;
        let wrapped = base64::engine::general_purpose::STANDARD.encode(inner);
        let result = parse_subscription(&wrapped, Encoding::Auto, None).unwrap();
        assert_eq!(result.format, InputFormat::SingBoxJson);
        assert_eq!(result.entries.len(), 1);
    }

    /// A base64-wrapped payload carrying the `proxies:` marker decodes and
    /// parses as Clash, instead of falling back to a URI-list parse that
    /// recognizes nothing.
    #[test]
    fn auto_detects_base64_wrapped_clash_yaml() {
        use base64::Engine;
        let inner = "proxies:\n  - {name: n, type: trojan, server: h, port: 443, password: p}\n";
        let wrapped = base64::engine::general_purpose::STANDARD.encode(inner);
        let result = parse_subscription(&wrapped, Encoding::Auto, None).unwrap();
        assert_eq!(result.format, InputFormat::ClashYaml);
        assert_eq!(result.entries.len(), 1);
        // The pinned encoding takes the wrapped form too
        let result = parse_subscription(&wrapped, Encoding::Base64, None).unwrap();
        assert_eq!(result.format, InputFormat::ClashYaml);
        assert_eq!(result.entries.len(), 1);
    }

    #[test]
    fn parse_subscription_counts_each_skip_kind() {
        let payload = "vless://u@h:1#A\nhapp://x\ngarbage without a scheme\n";
        let result = parse_subscription(payload, Encoding::Plain, None).unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.discarded, 1);
        assert_eq!(result.unrecognized, 1);
        assert_eq!(
            result.unrecognized_samples,
            vec!["garbage without a scheme"]
        );
    }

    #[test]
    fn sing_box_json_without_outbounds_is_an_error() {
        let err = parse_subscription(r#"{"dns":{}}"#, Encoding::Auto, None).unwrap_err();
        assert!(matches!(err, crate::Error::Parse(_)));
    }

    #[test]
    fn pinned_base64_must_decode() {
        let err = parse_subscription("not base64 !!!", Encoding::Base64, None).unwrap_err();
        assert!(matches!(err, crate::Error::Parse(_)));
    }

    #[test]
    fn comments_and_blanks_are_ignored() {
        let payload = "# title\n\nvless://u@h:1#A\n   \n# another comment\n";
        let result = parse_subscription(payload, Encoding::Plain, None).unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.unrecognized, 0);
    }

    // Fixture-driven tests against the real subscription sample in
    // `test.txt`. The fixture is gitignored (it may contain non-public
    // data) and is never committed; these tests skip themselves when it
    // is absent. Thresholds below are calibrated for a ~390-line sample
    // (Sept 2026); they guard against regressions, not exact sizes

    #[test]
    fn fixture_authority_and_query_round_trip_byte_exact() {
        // Hard invariant for the URI schemes: everything before the fragment
        // serializes back byte-for-byte. vmess/ss are excluded, they
        // normalize their transport encoding by design (see module docs)
        let mut checked = 0usize;
        let Some(lines) = fixture_lines() else {
            eprintln!("skipped: test.txt fixture is absent (gitignored debug file)");
            return;
        };
        for line in lines {
            let line = line.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("vmess://") || line.starts_with("ss://") {
                continue;
            }
            let LineOutcome::Parsed(entry) = parse_line(&line) else {
                continue;
            };
            let serialized = serialize(&entry);
            let orig_prefix = line.split_once('#').map(|(p, _)| p).unwrap_or(&line);
            let ser_prefix = serialized
                .split_once('#')
                .map(|(p, _)| p)
                .unwrap_or(&serialized);
            assert_eq!(ser_prefix, orig_prefix, "authority/query round-trip broken");
            checked += 1;
        }
        assert!(checked > 300, "suspiciously few checked lines: {checked}");
    }

    fn fixture_path() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test.txt")
    }

    /// The fixture is a gitignored debug-only file, not part of the
    /// repository; `None` tells the fixture tests to skip themselves.
    fn fixture_lines() -> Option<Vec<String>> {
        std::fs::read_to_string(fixture_path())
            .ok()
            .map(|content| content.lines().map(str::to_string).collect())
    }

    #[test]
    fn fixture_recognition_rate() {
        let mut parsed = 0usize;
        let mut discarded = 0usize;
        let mut unrecognized: Vec<String> = Vec::new();
        let Some(lines) = fixture_lines() else {
            eprintln!("skipped: test.txt fixture is absent (gitignored debug file)");
            return;
        };
        for line in lines {
            let line = line.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_line(&line) {
                LineOutcome::Parsed(_) => parsed += 1,
                LineOutcome::Discarded => discarded += 1,
                LineOutcome::Unrecognized => unrecognized.push(line.chars().take(80).collect()),
            }
        }
        let total = parsed + discarded + unrecognized.len();
        eprintln!(
            "fixture: total={total} parsed={parsed} discarded={discarded} unrecognized={}",
            unrecognized.len()
        );
        for line in &unrecognized[..unrecognized.len().min(5)] {
            eprintln!("  unrecognized: {line}");
        }
        // Goal: at least 99% of lines recognized. The current
        // sample (Sept 2026) parses at 100% minus one ss2022 line whose
        // userinfo is plain text rather than base64 (SIP002 requires base64);
        // happ:// lines, when present, are deliberately discarded
        assert!(
            parsed + discarded >= (total * 99).div_ceil(100),
            "recognition rate below 99%: {parsed}+{discarded} of {total}"
        );
        assert!(parsed > 350, "suspiciously few parsed lines: {parsed}");
        assert!(discarded <= 1, "unexpected discards: {discarded}");
    }

    #[test]
    fn fixture_semantic_round_trip_for_every_line() {
        let mut checked = 0usize;
        let Some(lines) = fixture_lines() else {
            eprintln!("skipped: test.txt fixture is absent (gitignored debug file)");
            return;
        };
        for line in lines {
            let line = line.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let LineOutcome::Parsed(first) = parse_line(&line) else {
                continue;
            };
            let serialized = serialize(&first);
            let LineOutcome::Parsed(second) = parse_line(&serialized) else {
                panic!("serialized line no longer parses:\n{serialized}");
            };
            assert_semantically_equal(&first, &second);
            checked += 1;
        }
        assert!(
            checked > 350,
            "suspiciously few round-tripped lines: {checked}"
        );
    }

    #[test]
    fn fixture_byte_round_trip_rate() {
        // Observational guard. Full-line byte-exact round-trip holds for
        // percent-encoded lines; it intentionally does NOT hold when the
        // original fragment was raw UTF-8 (the serializer emits the
        // canonical percent-encoded form, which decodes to the identical
        // name) or for vmess/ss lines (their transport encoding, JSON field
        // order and base64 padding, is normalized by design). Authority/
        // query fidelity is asserted strictly by
        // `fixture_authority_and_query_round_trip_byte_exact`; here we only
        // make sure the overall rate does not regress silently
        let mut exact = 0usize;
        let mut total = 0usize;
        let Some(lines) = fixture_lines() else {
            eprintln!("skipped: test.txt fixture is absent (gitignored debug file)");
            return;
        };
        for line in lines {
            let line = line.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let LineOutcome::Parsed(entry) = parse_line(&line) else {
                continue;
            };
            total += 1;
            if serialize(&entry) == line {
                exact += 1;
            }
        }
        let rate = exact as f64 / total as f64;
        eprintln!(
            "fixture byte round-trip: {exact}/{total} = {:.1}%",
            rate * 100.0
        );
        // Floor for the current sample: 51/387 ≈ 13%, dominated by
        // raw-UTF-8 names and vmess/ss normalization (all semantically
        // verified). Keep a margin: 0.10 for this sample shape, 0.40 held
        // for the previous percent-encoded-heavy sample
        assert!(rate >= 0.10, "byte round-trip rate regressed: {rate:.3}");
    }

    #[test]
    fn fixture_fingerprints_are_unique_per_server() {
        use std::collections::HashSet;
        let mut fingerprints = HashSet::new();
        let mut parsed = 0usize;
        let Some(lines) = fixture_lines() else {
            eprintln!("skipped: test.txt fixture is absent (gitignored debug file)");
            return;
        };
        for line in lines {
            let line = line.trim().to_string();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let LineOutcome::Parsed(entry) = parse_line(&line) {
                parsed += 1;
                fingerprints.insert(entry.fingerprint());
            }
        }
        eprintln!(
            "fixture dedup: {} lines -> {} fingerprints",
            parsed,
            fingerprints.len()
        );
        // Different servers must never collapse into one fingerprint. Some
        // earlier samples carried name-only duplicates that legitimately
        // collapsed (covered by the fingerprint unit tests in
        // fingerprint.rs); this guard pins the no-false-merge side against
        // the real-world data
        assert!(
            fingerprints.len() > parsed / 2,
            "suspiciously few distinct fingerprints: {} of {parsed}",
            fingerprints.len()
        );
    }
    // ---- mutation-triage regression tests (unit c00de417f662586a) ----

    /// An escaped backslash inside a double-quoted scalar is consumed as
    /// part of the escape: the quote it precedes does NOT close the scalar,
    /// so a `*`-shaped line behind it stays literal text. A doubled
    /// backslash, by contrast, leaves the closing quote live.
    #[test]
    fn escaped_backslash_in_double_quotes_does_not_blind_the_scanner() {
        // `key: "a\"` : the escaped quote keeps the scalar open, the
        // multi-line quoted scalar swallows the alias-shaped line (valid
        // YAML, the alias is never re-materialized)
        assert!(
            reject_yaml_aliases("key: \"a\\\"\n *a\n").is_ok(),
            "escaped quote must keep the scalar open"
        );
        // `key: "a\\"` : the doubled backslash is consumed, the final
        // quote closes, the alias on the next line is visible
        assert!(
            reject_yaml_aliases("key: \"a\\\\\"\nnext: *a\n").is_err(),
            "doubled backslash must leave the closing quote live"
        );
    }

    /// A closing double quote returns the scanner to plain-text mode: an
    /// alias after the quoted scalar is still an alias.
    #[test]
    fn closing_double_quote_does_not_blind_the_scanner() {
        for payload in ["key: \"v\"\nnext: *a\n", "key: \"v\" *a\n"] {
            assert!(
                reject_yaml_aliases(payload).is_err(),
                "must reject: {payload:?}"
            );
        }
    }

    /// A single-quoted scalar closes on its own closing quote even when
    /// plain bytes precede it, and stays open across a `''` escape pair;
    /// an alias behind the real close is visible, an alias inside the
    /// scalar is literal text.
    #[test]
    fn single_quoted_scalar_closes_on_its_quote() {
        for payload in ["key: 'x'\nnext: *a\n", "key: 'x' *a\n"] {
            assert!(
                reject_yaml_aliases(payload).is_err(),
                "must reject: {payload:?}"
            );
        }
        // the `*` sits after a space (token boundary) but inside the
        // scalar: literal text, the payload must keep parsing
        assert!(
            reject_yaml_aliases("password: 'a *b'\n").is_ok(),
            "quoted star must stay literal"
        );
    }

    /// A doubled quote inside a single-quoted scalar is an escape pair:
    /// the scanner skips both bytes and only the final quote closes the
    /// scalar, so an alias behind it is still caught, and a scalar that
    /// never closes swallows the lines behind it.
    #[test]
    fn doubled_quote_escape_looks_forward() {
        for payload in ["key: 'it''s' *a\n", "key: 'it''s'\nnext: *a\n"] {
            assert!(
                reject_yaml_aliases(payload).is_err(),
                "must reject: {payload:?}"
            );
        }
        // `'x\'` : the backslash is an ordinary character in a
        // single-quoted scalar, so the following quote CLOSES the scalar;
        // the next line's alias is visible and must be rejected
        assert!(
            reject_yaml_aliases("key: 'x\\'\nnext: *a\n").is_err(),
            "backslash does not escape the closing quote"
        );
        // `'x''` (no backslash): the pair is the escape, the scalar stays
        // open, the alias behind it is literal text
        assert!(
            reject_yaml_aliases("key: 'x''\nnext: *a\n").is_ok(),
            "escape pair keeps the scalar open"
        );
        // `'a''b` never closes: the multi-line scalar swallows the
        // alias-shaped line (valid YAML, no re-materialization)
        assert!(
            reject_yaml_aliases("key: 'a''b\nnext: *x\n").is_ok(),
            "unclosed scalar must keep swallowing"
        );
        // `'x''y''z'` : one escape pair, then the final quote closes; the
        // alias behind the close is visible
        assert!(
            reject_yaml_aliases("key: 'x''y''z' *a\n").is_err(),
            "alias after a doubled quote inside a scalar"
        );
        // `'x' 'y'` : two independent scalars; the alias after the second
        // close is visible
        assert!(
            reject_yaml_aliases("key: 'x' 'y' *a\n").is_err(),
            "alias after a closed scalar"
        );
    }

    /// Two indentation digits are not a valid block-scalar header (the
    /// indicator is one digit); the alias-bearing line after it must not
    /// be swallowed as block content.
    #[test]
    fn two_digit_block_scalar_indent_is_not_a_header() {
        let payload = "s: |24\n *a\n";
        assert!(
            reject_yaml_aliases(payload).is_err(),
            "must reject: {payload:?}"
        );
    }

    /// Two chomping indicators are not a valid block-scalar header either.
    #[test]
    fn double_chomp_indicator_is_not_a_header() {
        let payload = "s: |+-\n *a\n";
        assert!(
            reject_yaml_aliases(payload).is_err(),
            "must reject: {payload:?}"
        );
    }

    /// A float port with a zero fraction (`443.0`) is accepted through the
    /// norway backend like through the JSON one.
    #[test]
    fn clash_float_port_with_zero_fraction_is_accepted() {
        let result = parse_payload_ok(
            "proxies:\n  - {name: n, type: trojan, server: h, port: 443.0, password: p}\n",
        );
        assert_eq!(result.entries.len(), 1, "443.0 must parse");
        assert_eq!(result.entries[0].port, 443);
        assert_eq!(result.invalid, 0);
    }

    /// A fractional or out-of-range float port is rejected: the fraction
    /// must be zero and the value must fit u16.
    #[test]
    fn fractional_port_is_rejected() {
        for port in ["443.5", "70000.0", "-1.0"] {
            let yaml = format!(
                "proxies:\n  - {{name: n, type: trojan, server: h, port: {port}, password: p}}\n"
            );
            let result = parse_payload_ok(&yaml);
            assert_eq!(result.entries.len(), 0, "port {port} must not parse");
            assert_eq!(result.invalid, 1, "port {port} must be invalid");
        }
    }

    /// The port error echoes the offending number in both backends; a junk
    /// port must not be reported as empty text or as a constant.
    #[test]
    fn port_error_message_echoes_the_number() {
        let yaml_num: serde_norway::Value = serde_norway::from_str("70000").unwrap();
        let serde_norway::Value::Number(n) = yaml_num else {
            panic!("expected a number")
        };
        let err = port_from_number(&n, "clash").unwrap_err();
        assert!(err.contains("70000"), "{err}");

        let json_num: serde_json::Value = serde_json::from_str("65536").unwrap();
        let serde_json::Value::Number(n) = json_num else {
            panic!("expected a number")
        };
        let err = port_from_number(&n, "vmess").unwrap_err();
        assert!(err.contains("65536"), "{err}");
    }

    /// The parameter caps are inclusive at the limit: exactly
    /// MAX_QUERY_PARAMS parameters of exactly MAX_PARAM_BYTES are accepted,
    /// one more is rejected.
    #[test]
    fn param_caps_allow_the_exact_limit() {
        let ok_params: Vec<Param> = (0..uri::MAX_QUERY_PARAMS)
            .map(|i| Param {
                key: format!("k{i}"),
                value: "v".repeat(uri::MAX_PARAM_BYTES),
                known: true,
                bare: false,
            })
            .collect();
        assert!(validate_params("t", &ok_params).is_ok());
        let mut over_count = ok_params.clone();
        over_count.push(Param {
            key: "extra".into(),
            value: "v".into(),
            known: true,
            bare: false,
        });
        assert!(validate_params("t", &over_count).is_err());
        let long_value = vec![Param {
            key: "k".into(),
            value: "v".repeat(uri::MAX_PARAM_BYTES + 1),
            known: true,
            bare: false,
        }];
        assert!(validate_params("t", &long_value).is_err());
        let long_key = vec![Param {
            key: "k".repeat(uri::MAX_PARAM_BYTES + 1),
            value: "v".into(),
            known: true,
            bare: false,
        }];
        assert!(validate_params("t", &long_key).is_err());
    }

    /// Numeric and boolean scalars keep their text form: the clash block
    /// translation must see `5` and `true`, not a silently dropped block.
    #[test]
    fn numeric_and_boolean_scalars_keep_their_text() {
        let map: serde_norway::Mapping = serde_norway::from_str("a: 5\nb: true\n").unwrap();
        assert_eq!(
            block_string(&map, "a").as_deref(),
            Some("5"),
            "numeric scalar must keep its text form"
        );
        assert_eq!(
            block_string(&map, "b").as_deref(),
            Some("true"),
            "boolean scalar must keep its text form"
        );
    }

    /// The unrecognized-sample buffer holds at most UNRECOGNIZED_SAMPLES
    /// lines, never one more.
    #[test]
    fn unrecognized_samples_are_capped() {
        let payload = (0..UNRECOGNIZED_SAMPLES + 52)
            .map(|i| format!("junk{i} without a scheme\n"))
            .collect::<String>();
        let result = parse_subscription(&payload, Encoding::Plain, None).unwrap();
        assert_eq!(result.unrecognized, UNRECOGNIZED_SAMPLES + 52);
        assert_eq!(result.unrecognized_samples.len(), UNRECOGNIZED_SAMPLES);
    }

    /// A line of exactly MAX_LINE_BYTES is within the cap and parses; only
    /// a strictly longer line is skipped.
    #[test]
    fn line_at_the_size_cap_is_not_rejected() {
        let mut line = format!("vless://u@h:{}#n", 443);
        let pad = uri::MAX_LINE_BYTES - line.len();
        line.push_str(&"a".repeat(pad));
        assert_eq!(line.len(), uri::MAX_LINE_BYTES);
        assert!(matches!(parse_line(&line), LineOutcome::Parsed(_)));
        let over = format!("{line}x");
        assert!(matches!(parse_line(&over), LineOutcome::Unrecognized));
    }

    /// The aggregate `skipped` counts every class: a payload carrying both
    /// unsupported types and invalid items must report the sum, not a
    /// difference.
    #[test]
    fn skipped_counts_every_class() {
        let yaml = "proxies:\n  - {name: a, type: bogus, server: h, port: 443}\n  - {name: b, type: trojan, server: h, port: 0, password: p}\n";
        let result =
            parse_subscription(yaml, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap();
        assert_eq!(result.skipped, 2, "unsupported + invalid must sum");
    }

    /// The output sanitizer fires when ANY single field carries a line
    /// break: host-only, credential-only, raw-path-only and param-key-only
    /// cases all must come out single-line.
    #[test]
    fn sanitize_fixes_line_breaks_in_every_field() {
        let base = || ProxyEntry {
            scheme: Scheme::Trojan,
            name: "n".into(),
            host: "h.example.com".into(),
            port: 443,
            credential: "pw".into(),
            params: vec![],
            raw_path: String::new(),
            raw_line: String::new(),
            canonical: None,
        };
        let cases: Vec<(&str, ProxyEntry)> = vec![
            (
                "host",
                ProxyEntry {
                    host: "h.example.com\ninj".into(),
                    ..base()
                },
            ),
            (
                "credential",
                ProxyEntry {
                    credential: "pw\ninj".into(),
                    ..base()
                },
            ),
            (
                "raw_path",
                ProxyEntry {
                    raw_path: "/p\ninj".into(),
                    ..base()
                },
            ),
            (
                "param key",
                ProxyEntry {
                    params: vec![crate::models::Param {
                        key: "k\ninj".into(),
                        value: "v".into(),
                        known: true,
                        bare: false,
                    }],
                    ..base()
                },
            ),
        ];
        for (field, entry) in cases {
            let line = serialize(&entry);
            assert_eq!(line.lines().count(), 1, "{field}: {line:?}");
            assert!(
                !line.contains('\n') && !line.contains('\r'),
                "{field}: {line}"
            );
        }
    }

    /// A parameter key of exactly MAX_PARAM_BYTES is within the cap: the
    /// byte cap is inclusive, the same way the count cap is.
    #[test]
    fn param_key_at_the_cap_is_accepted() {
        let params = vec![Param {
            key: "k".repeat(uri::MAX_PARAM_BYTES),
            value: "v".into(),
            known: true,
            bare: false,
        }];
        assert!(
            validate_params("t", &params).is_ok(),
            "a key of exactly the cap must be accepted"
        );
    }

    /// The items the entry cap drops are part of the aggregate skip count:
    /// a payload past the cap reports them, not zero.
    #[test]
    fn dropped_items_are_counted_in_skipped() {
        let items: String = (0..MAX_ENTRIES + 5)
            .map(|i| {
                format!(
                    "  - {{name: n{i}, type: trojan, server: h{i}.example.com, port: 443, password: p}}\n"
                )
            })
            .collect();
        let yaml = format!("proxies:\n{items}");
        let result =
            parse_subscription(&yaml, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap();
        assert_eq!(result.entries.len(), MAX_ENTRIES);
        assert_eq!(result.skipped, 5, "the dropped items must be counted");
    }

    /// A parameter value carrying a line break is replaced by a space
    /// before it is emitted, so the query carries the space encoded
    /// (`%20`) and never the raw break (`%0A`).
    #[test]
    fn dirty_param_value_becomes_a_space() {
        let entry = ProxyEntry {
            scheme: Scheme::Trojan,
            name: "n".into(),
            host: "h.example.com".into(),
            port: 443,
            credential: "pw".into(),
            params: vec![Param {
                key: "k".into(),
                value: "v\ninj".into(),
                known: true,
                bare: false,
            }],
            raw_path: String::new(),
            raw_line: String::new(),
            canonical: None,
        };
        let line = serialize(&entry);
        assert!(
            line.contains("%20"),
            "the break must become a space: {line}"
        );
        assert!(!line.contains("%0A"), "the break must not survive: {line}");
    }

    /// The per-payload skip warning fires exactly when the payload
    /// produced no entry: a clean payload stays silent, a payload with a
    /// skipped item warns.
    #[test]
    fn skip_warning_is_logged_only_when_items_were_skipped() {
        let clean = "proxies:\n  - {name: a, type: trojan, server: h, port: 443, password: p}\n";
        let (make_writer, captured) = crate::logging::capture::captured_writer();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(make_writer)
            .finish();
        crate::logging::capture::with_default(subscriber, || {
            parse_subscription(clean, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap();
        });
        let log = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            !log.contains("items produced no entry"),
            "a clean payload must stay silent: {log}"
        );

        let skipped = "proxies:\n  - {name: a, type: bogus, server: h, port: 443}\n";
        let (make_writer, captured) = crate::logging::capture::captured_writer();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(make_writer)
            .finish();
        crate::logging::capture::with_default(subscriber, || {
            parse_subscription(skipped, Encoding::Plain, Some(InputFormat::ClashYaml)).unwrap();
        });
        let log = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("items produced no entry"),
            "a skipped item must be reported: {log}"
        );
    }

    /// A doubled quote that opens a continuation line inside an open
    /// single-quoted scalar is an escape pair there too: the scanner steps
    /// forward over the pair, never back over the line start.
    #[test]
    fn doubled_quote_at_the_start_of_a_line_does_not_underflow() {
        assert!(
            reject_yaml_aliases("key: 'x\n''y\n").is_ok(),
            "the escape pair inside an open scalar stays literal text"
        );
    }

    /// Helper: parse a clash payload that must parse at the document level.
    fn parse_payload_ok(yaml: &str) -> crate::parsers::clash::ClashParseResult {
        crate::parsers::clash::parse_payload(yaml).unwrap()
    }
}
