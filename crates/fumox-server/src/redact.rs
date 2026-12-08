//! Redaction of the secrets that live inside URLs.
//!
//! A feed URL carries credentials in two places: the userinfo
//! (`https://user:pass@host/sub`) and the query string (`?token=…`).
//! Both reach the tracing log, the persisted fetch errors and the admin
//! panel, so the rules live here and every caller uses them: the log
//! line, `sources.last_error` and the panel cannot drift apart.
//!
//! Two audiences, two shapes: the log line and the persisted error keep
//! nothing (the userinfo dropped whole, the secret query values replaced
//! by [`REDACTED`]); the panel keeps the username (it tells the operator
//! which account the feed belongs to) and masks the password instead.

use url::Url;

/// The stems of the query-parameter names that carry a credential.
///
/// The stems cover the shapes the feeds in the wild use: a bearer token,
/// an API key, an authorization header, a client secret, a password, a
/// signature (`sig`, `X-Amz-Signature`), a session id (`session`,
/// `jsessionid`) and a credential carried as a parameter of its own.
pub const SENSITIVE_QUERY_PARAMS: [&str; 8] = [
    "token",
    "key",
    "auth",
    "secret",
    "pass",
    "sig",
    "session",
    "credential",
];

/// The marker that stands in for a secret value.
pub const REDACTED: &str = "[redacted]";

/// Whether a query-parameter name looks credential-bearing (see
/// [`SENSITIVE_QUERY_PARAMS`]).
pub fn is_sensitive_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_QUERY_PARAMS
        .iter()
        .any(|stem| lower.contains(stem))
}

/// Mask the value of every credential-bearing pair of a raw query string,
/// keeping the harmless pairs verbatim; they are the diagnostics. The
/// raw string is edited in place rather than round-tripped through
/// `query_pairs_mut`, whose form-encoding would rewrite benign values
/// (`%20` → `+`) while "fixing" them.
pub fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            // A bare name (`?token` without `=`) carries no value to leak
            Some((name, _)) if is_sensitive_param(name) => format!("{name}={REDACTED}"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Strip userinfo (`user:pass@`) and mask the value of every
/// credential-bearing query pair from a URL string. Applied on every path
/// where a URL, or an error text embedding one, reaches the tracing log,
/// `fetch_log` or `sources.last_error`.
///
/// Total by construction: whatever the input looks like, no credential
/// reaches the output. The parsed form is used only once both setters
/// reported success, because they refuse with `Err(())` on every shape
/// without an authority (`mailto:`) and on `file:`, and a refusal leaves
/// the credentials in place. The shapes `Url::parse` rejects (`file://`
/// with an `@` in the host, a hostless `http://user:pass@/path`, a stray
/// space in the host) and the refused ones take the textual path instead,
/// which keeps the rest of the string as the diagnostics.
pub fn redact_url(url: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return redact_unparsed(url);
    };
    if parsed.set_username("").is_err() || parsed.set_password(None).is_err() {
        return redact_unparsed(url);
    }
    if let Some(query) = parsed.query() {
        parsed.set_query(Some(&redact_query(query)));
    }
    parsed.to_string()
}

/// Redaction of a URL-shaped string whose structure cannot be trusted:
/// the userinfo-looking head is dropped and the credential-bearing query
/// values are masked, the rest is kept byte for byte.
fn redact_unparsed(url: &str) -> String {
    mask_query(&strip_text_userinfo(url))
}

/// The offset just after the colon of the scheme `text` starts with, or
/// `None` when it does not start with one (RFC 3986: `ALPHA *( ALPHA /
/// DIGIT / "+" / "-" / "." )`).
fn scheme_end(text: &str) -> Option<usize> {
    let colon = text.find(':')?;
    let mut scheme = text[..colon].chars();
    if !scheme.next()?.is_ascii_alphabetic() {
        return None;
    }
    scheme
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        .then_some(colon + 1)
}

/// Drop everything between `start` and the `@` that closes the head of a
/// URL-shaped string, when that head carries one. The head ends at the
/// first path, query or fragment delimiter.
fn strip_head(text: &str, start: usize) -> String {
    let head = &text[start..];
    let head_end = head.find(['/', '?', '#']).unwrap_or(head.len());
    let Some(at) = head[..head_end].rfind('@') else {
        return text.to_string();
    };
    format!("{}{}", &text[..start], &text[start + at + 1..])
}

/// Drop the userinfo-looking head of a URL-shaped string.
///
/// Textual on purpose: the shapes that reach this path are the ones
/// `Url::parse` rejects or whose setters refuse, so there is no parsed
/// form to edit. Two heads can carry a credential, and both are stripped:
/// the one after a `://` (which covers a URL embedded in an error text as
/// well as one at the start of the string) and the one after the colon of
/// an opaque scheme (`mailto:`), which has no `//` to anchor on. The two
/// never fight: the slashes of a `scheme://` URL close the second head
/// before any `@`.
fn strip_text_userinfo(text: &str) -> String {
    let mut stripped = text.to_string();
    if let Some(idx) = stripped.find("://") {
        stripped = strip_head(&stripped, idx + 3);
    }
    if let Some(after_colon) = scheme_end(&stripped) {
        stripped = strip_head(&stripped, after_colon);
    }
    stripped
}

/// The span of a URL's userinfo: the byte range of the `user:pass` part
/// and the index of the `@` that closes it.
pub fn userinfo_span(url: &str) -> Option<(usize, usize)> {
    let scheme_end = url.find("://")? + 3;
    let rest = &url[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    Some((scheme_end, scheme_end + at))
}

/// The span of a URL's query string: the byte range without the `?` and
/// without the fragment that may follow it.
pub fn query_span(url: &str) -> Option<(usize, usize)> {
    let start = url.find('?')? + 1;
    let end = url[start..]
        .find('#')
        .map(|offset| start + offset)
        .unwrap_or(url.len());
    Some((start, end))
}

/// The query of a URL-shaped string with the value of every
/// credential-bearing pair replaced by the redaction marker; the rest of
/// the string is kept byte for byte.
pub fn mask_query(url: &str) -> String {
    let Some((start, end)) = query_span(url) else {
        return url.to_string();
    };
    let query = &url[start..end];
    let masked = redact_query(query);
    if masked == query {
        return url.to_string();
    }
    format!("{}{}{}", &url[..start], masked, &url[end..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_strips_userinfo_and_secret_query_values() {
        assert_eq!(
            redact_url("https://user:pass@example.com/sub?a=1"),
            "https://example.com/sub?a=1"
        );
        assert_eq!(
            redact_url("http://user@example.com/"),
            "http://example.com/"
        );
        // Without userinfo the URL is untouched; non-URLs pass through
        assert_eq!(redact_url("https://example.com/"), "https://example.com/");
        assert_eq!(redact_url("not a url"), "not a url");

        // Credential-bearing query pairs are masked, benign pairs survive:
        // the query is where a subscription token travels, and the
        // redacted URL reaches tracing output and fetch_log verbatim
        assert_eq!(
            redact_url("https://example.com/sub?token=SECRET&page=2"),
            "https://example.com/sub?token=[redacted]&page=2"
        );
        // Case-insensitive, and the stem match covers compound names
        assert_eq!(
            redact_url("https://example.com/sub?API_KEY=x&ok=1"),
            "https://example.com/sub?API_KEY=[redacted]&ok=1"
        );
        // A bare name carries no value, so it survives untouched
        assert_eq!(
            redact_url("https://example.com/sub?token&ok=1"),
            "https://example.com/sub?token&ok=1"
        );
    }

    /// `redact_url` is total: whatever the input looks like, no credential
    /// survives into the output. The shapes below are the ones that used
    /// to leak, because neither path of the old body verified that the
    /// userinfo was gone:
    ///
    /// * `Url::parse` rejects them, and the `Err` arm returned the input
    ///   verbatim — `file://user:pass@host/x` trips idna on the `@` in the
    ///   host, `http://user:pass@/path` has an empty host, a stray space
    ///   breaks the host;
    /// * the setters refuse them with `Err(())` (`mailto:` has no
    ///   authority, so `has_host()` is false) and the parsed form kept the
    ///   credentials.
    ///
    /// The rest of the string is kept, because the redacted URL is what
    /// tells the operator which mirror or feed failed.
    #[test]
    fn redact_url_never_returns_the_credentials_whatever_the_shape() {
        for (input, secrets) in [
            ("mailto:user:SECRET@example.com", &["SECRET"][..]),
            ("file://user:SECRET@host/x", &["SECRET"][..]),
            ("http://user:SECRET@/path", &["SECRET"][..]),
            (
                "http://user:SECRET@exa mple.com/x?token=TOPSECRET",
                &["SECRET", "TOPSECRET"][..],
            ),
            // A credential in the head of an opaque scheme that has no
            // query, and one that does
            (
                "mailto:user:SECRET@example.com?token=TOPSECRET",
                &["SECRET", "TOPSECRET"][..],
            ),
            // An opaque scheme whose query carries a URL of its own: the
            // head of the opaque scheme is not the head of that URL
            (
                "mailto:user:SECRET@example.com?next=http://a:TOPSECRET@host/x",
                &["SECRET", "TOPSECRET"][..],
            ),
            // A URL embedded in an error text, with and without a
            // scheme-shaped word in front of it
            ("error for url (http://user:SECRET@host/x)", &["SECRET"][..]),
            (
                "Note: fetch http://user:SECRET@host/x failed",
                &["SECRET"][..],
            ),
            // The password without a username
            ("http://:SECRET@example.com/x", &["SECRET"][..]),
        ] {
            let redacted = redact_url(input);
            for secret in secrets {
                assert!(
                    !redacted.contains(secret),
                    "{input} leaked {secret}: {redacted}"
                );
            }
        }

        // The diagnostics survive: the host and the parameter names stay,
        // only the credential-bearing values are dropped
        assert_eq!(
            redact_url("http://user:SECRET@exa mple.com/x?token=TOPSECRET&page=2"),
            "http://exa mple.com/x?token=[redacted]&page=2"
        );
        assert_eq!(redact_url("file://user:SECRET@host/x"), "file://host/x");
        assert_eq!(redact_url("http://user:SECRET@/path"), "http:///path");
        assert_eq!(
            redact_url("mailto:user:SECRET@example.com"),
            "mailto:example.com"
        );
        // A non-URL that carries no credential is still untouched
        assert_eq!(redact_url("not a url"), "not a url");
    }

    /// The spans the admin handlers splice on: the userinfo is the part
    /// between the scheme and the `@`, the query is the part between the
    /// `?` and the fragment.
    #[test]
    fn the_spans_cover_the_userinfo_and_the_query() {
        let url = "https://user:pass@example.com/sub?token=x#frag";
        let (start, end) = userinfo_span(url).unwrap();
        assert_eq!(&url[start..end], "user:pass");
        let (start, end) = query_span(url).unwrap();
        assert_eq!(&url[start..end], "token=x");

        // No query, no userinfo: nothing to splice on
        assert!(query_span("https://example.com/sub").is_none());
        assert!(userinfo_span("https://example.com/sub").is_none());
    }
}
