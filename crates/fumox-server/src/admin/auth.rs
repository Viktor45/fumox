//! Admin panel protection: HMAC-signed session cookies, CSRF tokens and
//! per-IP rate limiting.
//!
//! The session key is derived from `[admin].token`, so rotating the token
//! across a restart instantly revokes every session. On top of it, a
//! server-side revocation epoch (a counter in the `meta` table) is mixed
//! into every session MAC and bumped on logout, so a copied cookie dies
//! there too instead of working until the TTL. The
//! panel is single-user by design; there is no user table.

use crate::admin::AdminState;
use crate::admin::i18n::{self, Lang};
use crate::admin::theme::{self, Theme};
use crate::security::{ClientKeySource, RateLimiter, client_key, ct_eq};
use askama::Template;
use axum::extract::{ConnectInfo, Form, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

pub const SESSION_COOKIE: &str = "fumox_session";

/// Upper bound for buffered POST bodies (CSRF inspection) and the
/// router-wide `DefaultBodyLimit` (see `admin::router`): one constant, so
/// the two limits cannot drift apart.
pub(crate) const MAX_BODY_BYTES: usize = 1 << 20;

/// Derive a 32-byte key from the admin token and a purpose tag. The fixed
/// size is what lets [`mac_hex`] build its HMAC without a failure branch:
/// a SHA-256 digest always fits the hash's block by zero-padding.
pub fn derive_key(purpose: &[u8], token: &str) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(purpose);
    hasher.update(b"|");
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// The HMAC block key. A key here is always a [`derive_key`] output — a
/// SHA-256 digest, typed as `[u8; 32]` above — and RFC 2104 schedules a key
/// shorter than the hash's block by zero-padding it, which is exactly what
/// `new_from_slice` computes for keys of at most the block size. Building
/// the block here constructs the MAC with the infallible [`KeyInit::new`]:
/// HMAC is defined for any key length, so the `InvalidLength` error
/// `new_from_slice` returns has no honest failure branch.
fn block_key(key: &[u8; 32]) -> hmac::digest::Key<Hmac<Sha256>> {
    let mut block = hmac::digest::Key::<Hmac<Sha256>>::default();
    block[..key.len()].copy_from_slice(key);
    block
}

fn mac_hex(key: &[u8; 32], message: &str) -> String {
    use std::fmt::Write as _;
    let mut mac = Hmac::<Sha256>::new(&block_key(key));
    mac.update(message.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `meta` key holding the session-revocation epoch, written by
/// [`revoke_all_sessions`].
const SESSION_EPOCH_KEY: &str = "admin_session_epoch";

/// The current session-revocation epoch, persisted in `meta`. Session
/// cookies are MACed over this value ([`epoch_session_key`]), so bumping
/// it invalidates every cookie minted before the bump without touching
/// `[admin].token`. 0 until the first bump.
///
/// Read per session check instead of cached: one indexed SELECT on the
/// tiny `meta` table is noise, and a per-process cache would go stale the
/// moment anything but this process writes the row. A read error is an
/// error, not a zero: zero is the pre-bump epoch a cookie minted back then
/// would verify under, exactly what the epoch exists to prevent. The
/// caller rejects the request instead; the panel is unusable with the
/// database down anyway, and a session must not outlive a revocation.
async fn session_epoch(pool: &fumox_core::db::DbPool) -> Result<u64, fumox_core::Error> {
    match fumox_core::repo::meta_get(pool, SESSION_EPOCH_KEY).await {
        Ok(Some(value)) => value.trim().parse::<u64>().map_err(|err| {
            fumox_core::Error::Database(format!(
                "the session epoch in `meta` is not a number ({value:?}): {err}"
            ))
        }),
        Ok(None) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Bump the session-revocation epoch in `meta`: every cookie minted before
/// this call stops verifying. Called on logout and when the settings screen
/// rotates `[admin].token` (the rotation already changes the effective key,
/// but the epoch ends the sessions of the other browsers too, and is what a
/// logout can do without touching the credential). Returns `false` when the
/// bump could not be persisted; the caller still clears the cookie, but a
/// copy of it keeps working until the TTL or the next successful bump.
pub(crate) async fn revoke_all_sessions(pool: &fumox_core::db::DbPool) -> bool {
    match fumox_core::repo::meta_increment(pool, SESSION_EPOCH_KEY).await {
        Ok(_) => true,
        Err(err) => {
            tracing::error!(
                error = %err,
                "cannot persist the session-epoch bump; cleared-cookie copies may stay valid"
            );
            false
        }
    }
}

/// Mix the revocation epoch into the effective session key with
/// `HMAC(session_key, epoch_be_bytes)`: a bump changes the effective key,
/// so every cookie minted before it stops verifying even though
/// `[admin].token`, and with it the stored session key, did not change.
/// This also rejects pre-epoch cookies, which MACed the bare session key:
/// they match no epoch, so upgrading costs one re-login.
fn epoch_session_key(key: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new(&block_key(key));
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Version tag of the current session-cookie format. The cookie value
/// carries it, so a future format change can accept the formats it means
/// to keep and reject the ones it does not, instead of guessing from the
/// shape of the value.
const COOKIE_VERSION: &str = "v2";

/// Mint a session cookie value: `{version}.{expires_unix}.{hmac}` over
/// the epoch-mixed session key. `epoch` must be the value
/// [`session_epoch`] returned for the request that issues the cookie.
pub fn issue_session(key: &[u8; 32], ttl: Duration, epoch: u64) -> String {
    let expires = fumox_core::models::now_ts() + ttl.as_secs() as i64;
    let epoch_key = epoch_session_key(key, epoch);
    format!(
        "{COOKIE_VERSION}.{expires}.{}",
        mac_hex(&epoch_key, &format!("{COOKIE_VERSION}.{expires}"))
    )
}

/// Verify a session cookie value; returns the expiry timestamp when valid.
/// `epoch` must be the current server-side epoch: a cookie minted under an
/// older one (before a logout bump) is rejected here.
///
/// Two formats are accepted:
///
/// * `v2.{expires}.{mac}` — the current one, issued by this build.
/// * `{expires}.{mac}` — the previous build's format, accepted through the
///   upgrade transition. Its MAC covers the epoch-mixed key exactly like
///   the current one, so it is no weaker.
///
/// The pre-epoch format (a MAC over the bare session key) is not accepted:
/// it matches no epoch, and honoring it would hand a copied cookie back
/// the lifetime the epoch exists to cut short. It never shipped in a
/// published image, so no upgrade pays for that rejection.
pub fn verify_session(key: &[u8; 32], value: &str, epoch: u64) -> Option<i64> {
    let epoch_key = epoch_session_key(key, epoch);
    let (version, rest) = match value.strip_prefix(COOKIE_VERSION) {
        Some(rest) => (COOKIE_VERSION, rest.strip_prefix('.')?),
        None => ("", value),
    };
    let (expires, provided) = rest.split_once('.')?;
    let expires_ts: i64 = expires.parse().ok()?;
    if expires_ts <= fumox_core::models::now_ts() {
        return None;
    }
    let message = if version.is_empty() {
        expires.to_string()
    } else {
        format!("{version}.{expires}")
    };
    ct_eq(&mac_hex(&epoch_key, &message), provided).then_some(expires_ts)
}

/// CSRF token bound to the session cookie value; deterministic, so no
/// server-side storage is needed.
pub fn csrf_token(csrf_key: &[u8; 32], session_value: &str) -> String {
    mac_hex(csrf_key, session_value)
}

/// Extract the session cookie from `Cookie` headers: the one cookie
/// scanner of the panel ([`super::cookie_value`]) read for the session
/// name.
pub fn session_cookie_value(headers: &axum::http::HeaderMap) -> Option<String> {
    super::cookie_value(headers, SESSION_COOKIE).map(str::to_string)
}

/// `Set-Cookie` value of the session cookie: the attributes shared by the
/// minting login and the clearing logout — scoped to the panel, closed to
/// scripts and other sites, valid for `max_age` seconds. The `Secure` flag
/// follows the caller's `[admin].secure_cookies`: a plain-http panel would
/// never see its own cookie back otherwise.
fn session_cookie(value: &str, max_age: u64, secure: bool) -> String {
    let mut cookie =
        format!("{SESSION_COOKIE}={value}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Trimmed header value as UTF-8, or nothing. Empty values carry no
/// signal either way.
fn header_str<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// `(host, port)` of a `host[:port]` authority, IPv6-bracket aware.
/// `None` for anything outside that grammar: unparsable means "cannot
/// establish same-origin", which callers treat as the cross-site direction.
fn authority_parts(authority: &str) -> Option<(&str, Option<u16>)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let (host, after) = (&rest[..end], &rest[end + 1..]);
        let port = after.strip_prefix(':').and_then(|p| p.parse().ok());
        return Some((host, port));
    }
    match authority.rsplit_once(':') {
        // host:port; the port side must be digits, else this is a bare
        // (unbracketed, technically illegal) IPv6 literal
        Some((host, port))
            if !host.is_empty()
                && !host.contains(':')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some((host, Some(port.parse::<u16>().ok()?)))
        }
        _ => Some((authority, None)),
    }
}

/// Ports match when equal, or when one side is absent and the other spells
/// the scheme default: origin serialization omits default ports while a
/// proxy-written `Host` may spell them out.
fn same_port(a: Option<u16>, b: Option<u16>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        (None, None) => true,
        (None, Some(p)) | (Some(p), None) => p == 80 || p == 443,
    }
}

/// Same request authority, comparing host names case-insensitively. An
/// unparsable authority on either side cannot establish same-origin.
fn same_authority(a: &str, b: &str) -> bool {
    match (authority_parts(a), authority_parts(b)) {
        (Some((host_a, port_a)), Some((host_b, port_b))) => {
            host_a.eq_ignore_ascii_case(host_b) && same_port(port_a, port_b)
        }
        _ => false,
    }
}

/// Positive evidence that the request was issued from a cross-site context:
/// a web page on another origin driving the operator's browser.
///
/// Primary signal: the Fetch Metadata `Sec-Fetch-Site` header, set by the
/// browser itself and not forgeable from page scripts. Any value that is
/// not positively `cross-site` (same-origin, same-site, none, absent)
/// keeps the count-everything behavior. A cross-site *top-level GET
/// navigation* (`Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`)
/// is the one cross-site shape that is not hostile: the operator following
/// a link from another page, cookie attached via SameSite=Lax, ending up
/// on the panel. It is processed and counted like a same-origin request.
///
/// Without Fetch Metadata (older browsers) the `Origin` header decides:
/// cross-origin GET navigations carry no Origin, so an Origin here is a
/// POST or a CORS-mode fetch, never a plain link click. `Origin: null`
/// (sandboxed frame, opaque origin) and an unparsable mismatch count as
/// cross-site. The comparison inherits the panel's existing assumption
/// that any reverse proxy preserves the `Host` header (`host_gate`,
/// `serve_base` build on it).
///
/// Absence of all signals (curl, health checks, monitoring) is not
/// evidence and never rejects.
fn cross_site_context(method: &Method, headers: &HeaderMap) -> bool {
    if let Some(site) = header_str(headers, "sec-fetch-site") {
        if !site.eq_ignore_ascii_case("cross-site") {
            return false;
        }
        return !(method == Method::GET
            && header_str(headers, "sec-fetch-mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("navigate"))
            && header_str(headers, "sec-fetch-dest")
                .is_some_and(|d| d.eq_ignore_ascii_case("document")));
    }
    let Some(origin) = header_str(headers, "origin") else {
        return false;
    };
    if origin.eq_ignore_ascii_case("null") {
        return true;
    }
    // Origin is scheme://host[:port] only; scheme is not comparable against
    // the scheme-less Host header and a scheme mismatch alone never makes a
    // same-host request hostile
    let Some((_, authority)) = origin.split_once("://") else {
        return true;
    };
    let authority = authority.split(['/', '?']).next().unwrap_or(authority);
    match header_str(headers, "host") {
        Some(host) => !same_authority(authority, host),
        None => true,
    }
}

/// The per-IP key the request is attributed to, plus the warning of a key
/// that degraded to the peer despite a declared header and a trusted proxy
/// ([`ClientKeySource::PeerFallback`]): everything behind that peer lands
/// in one bucket, so say so once per window — the condition holds for
/// every request the window covers.
fn client_ip(state: &AdminState, addr: SocketAddr, headers: &HeaderMap) -> String {
    let (key, source) = client_key(addr, headers, &state.trusted_cidrs, state.trusted_header);
    let ip = key.to_string();
    if source == ClientKeySource::PeerFallback {
        crate::security::warn_shared_peer_bucket(&ip, state.admin_limiter.window());
    }
    ip
}

/// Positive cross-site evidence is rejected *without counting* against any
/// window (see [`rate_limit`] for why): the answer is the localized 403 and
/// the warn is the audit line. `None` is "same-origin, or the signals
/// cannot establish cross-site — process and count the request".
fn cross_site_rejection(
    state: &AdminState,
    req: &Request,
    ip: &str,
    path: &str,
) -> Option<Response> {
    if !cross_site_context(req.method(), req.headers()) {
        return None;
    }
    tracing::warn!(
        ip = %ip,
        path = %path,
        "cross-site admin request rejected without counting"
    );
    let lang = state.locales.lang_from_headers(req.headers());
    Some(plain(StatusCode::FORBIDDEN, lang.t("err.cross_site")))
}

/// The 429 of an exhausted window: the localized text plus the window's
/// remaining seconds in `Retry-After`, so a well-behaved client waits
/// instead of burning the quota again on the next attempt.
fn rate_limited_response(lang: &Lang, retry_after: u64) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{}\n", lang.t("err.rate_limited")),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry_after.into());
    response
}

/// The login-window accounting of the response the handler produced. The
/// window counts *failed* attempts: a successful login refunds its slot
/// without resetting the window, so the failures that filled it stay
/// counted and a successful login between two wrong guesses does not hand
/// the attacker a fresh window. A failed login is the panel's primary
/// brute-force audit signal, attributed here, in the one layer that holds
/// the per-IP key, so a grep over the event yields exactly one record per
/// attempt (the success line is the handler's, with the same key; the 429
/// warn covers only the exhausted-window case).
async fn attribute_login_attempt(
    limiter: &RateLimiter,
    ip: &str,
    is_login: bool,
    method: &Method,
    path: &str,
    status: StatusCode,
) {
    if !is_login {
        return;
    }
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        tracing::warn!(ip = %ip, method = %method, path = %path, "failed admin login attempt");
    } else {
        limiter.refund(ip).await;
    }
}

/// Per-IP rate limiting, layered under the host gate: the outermost admin
/// middleware is `enforce_allowed_hosts` (`mod.rs`), which rejects a Host
/// outside the allowlist before it can burn a rate-limit window. Login
/// gets the hard limit, everything else the soft one.
///
/// The login window counts failed attempts: a successful login returns
/// the slot it took, so the operator's own sign-in never eats the
/// brute-force budget of the address the panel is reached on.
///
/// `/admin/static/*` (the vendored CSS/htmx assets) is exempt: it carries
/// no state and answers identically for everyone, but it would otherwise
/// burn the same per-IP window as a panel action, a page referencing them
/// re-opens after a burst of fragment loads could be pushed to 429 by asset
/// fetches alone, and an anonymous passer-by could exhaust someone else's
/// NAT-shared window with cheap GETs of the CSS. Every other path counts,
/// `HEAD` included: a HEAD is a request for a resource just like the GET
/// is, and exempting it would hand an attacker a free window on the paths
/// that matter.
///
/// Cross-site requests are rejected *without counting*: the windows exist
/// to cap the operator's own panel usage and login brute-force, and before
/// this gate any web page the operator visited could pin their IP at the
/// 429 ceiling with auto-issued cross-site requests. Same-site and
/// same-origin requests keep counting.
pub async fn rate_limit(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path.starts_with("/admin/static/") {
        return next.run(req).await;
    }
    let ip = client_ip(&state, addr, req.headers());
    if let Some(rejection) = cross_site_rejection(&state, &req, &ip, path) {
        return rejection;
    }
    let is_login = req.method() == Method::POST && path == "/admin/login";
    let limiter = if is_login {
        state.login_limiter.clone()
    } else {
        state.admin_limiter.clone()
    };
    if let Err(retry_after) = limiter.check(&ip).await {
        tracing::warn!(ip = %ip, path = %path, "admin rate limit exceeded");
        return rate_limited_response(&state.locales.lang_from_headers(req.headers()), retry_after);
    }
    // The failed-login attribution runs after `req` is consumed; keep
    // owned copies of the request identity for it
    let method = req.method().clone();
    let path = path.to_owned();
    let response = next.run(req).await;
    attribute_login_attempt(&limiter, &ip, is_login, &method, &path, response.status()).await;
    response
}

/// Whether a request carries the configured admin token in the
/// `Authorization: Bearer …` header. The diagnostics JSON scrape uses this
/// for read-only external monitoring; the regular panel stays cookie-only.
fn diagnostics_bearer_authorized(state: &AdminState, headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    let admin = state.admin();
    !admin.token.is_empty() && !admin.uses_placeholder_token() && ct_eq(provided, &admin.token)
}

/// The path suffix of the read-only diagnostics JSON endpoint. Axum's
/// nested router may strip `/admin` from the URI a middleware sees, so the
/// check deliberately matches the suffix instead of the full path.
fn is_diagnostics_json_path(req: &Request) -> bool {
    req.uri().path().ends_with("/diagnostics.json")
}

/// Authentication gate for `/admin/*` (except login/static). Browsers are
/// redirected; HTMX requests get an `HX-Redirect` so the whole page
/// transitions to the login screen. The read-only diagnostics JSON also
/// accepts `Authorization: Bearer <admin token>` and answers 401 JSON
/// instead of the login redirect when unauthenticated.
///
/// The session key is derived from the *live* admin token, so a token
/// rotated through the settings screen changes the effective key at once
/// and every cookie minted under the old one stops verifying.
pub async fn require_auth(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    let diagnostics_json = is_diagnostics_json_path(&req);
    if diagnostics_json && diagnostics_bearer_authorized(&state, req.headers()) {
        return next.run(req).await;
    }
    // The epoch read is a database round trip: make it only for a request
    // that carries a session cookie to verify, the same order
    // `login_submit` follows. A request without the cookie has no session
    // to check and goes straight to the redirect below
    let authenticated = match session_cookie_value(req.headers()) {
        Some(value) => match session_epoch(&state.pool).await {
            Ok(epoch) => verify_session(&state.session_key(), &value, epoch).is_some(),
            Err(err) => {
                // The epoch is the revocation state: without it a session
                // could outlive the revocation it was supposed to die in
                tracing::error!(
                    error = %err,
                    "cannot read the session epoch; rejecting the request"
                );
                // A user-facing answer, so from the catalog like every
                // other panel text
                let lang = state.locales.lang_from_headers(req.headers());
                return plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    lang.t("err.epoch_unavailable"),
                );
            }
        },
        None => false,
    };
    if authenticated {
        return next.run(req).await;
    }
    if diagnostics_json {
        return (
            StatusCode::UNAUTHORIZED,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::WWW_AUTHENTICATE, "Bearer"),
            ],
            r#"{"error":"unauthorized"}"#,
        )
            .into_response();
    }
    if req.headers().get("HX-Request").is_some() {
        return (StatusCode::UNAUTHORIZED, [("HX-Redirect", "/admin/login")]).into_response();
    }
    Redirect::to("/admin/login").into_response()
}

/// CSRF protection for every admin POST: the `_csrf` form field must match
/// the token derived from the session cookie. The body is buffered,
/// inspected and re-attached so handlers still see it.
pub async fn csrf_protect(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    if req.method() != Method::POST {
        return next.run(req).await;
    }
    let lang = state.locales.lang_from_headers(req.headers());
    // The per-IP key for the audit log below, the same key the rate
    // limiter counts (see `rate_limit`): a CSRF failure is a forgery
    // signal and has to name its source
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| {
            client_key(
                info.0,
                req.headers(),
                &state.trusted_cidrs,
                state.trusted_header,
            )
            .0
            .to_string()
        });
    let session = session_cookie_value(req.headers()).unwrap_or_default();
    let expected = csrf_token(&state.csrf_key(), &session);

    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err)
            if std::error::Error::source(&err)
                .is_some_and(|src| src.is::<http_body_util::LengthLimitError>()) =>
        {
            return plain(StatusCode::BAD_REQUEST, lang.t("err.body_too_large"));
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                path = %parts.uri.path(),
                "cannot read the admin request body"
            );
            return plain(StatusCode::BAD_REQUEST, lang.t("err.body_unreadable"));
        }
    };
    let provided = form_field(&bytes, "_csrf").unwrap_or_default();
    let req = Request::from_parts(parts, axum::body::Body::from(bytes));

    if !ct_eq(&expected, &provided) {
        tracing::warn!(
            path = %req.uri(),
            ip = ip.as_deref().unwrap_or("unknown"),
            "CSRF check failed"
        );
        // An HTMX request swaps only the fragment it targeted: a 403 body
        // would land inside the already-rendered page and leave the
        // operator stuck. Send the whole page to the login screen — a
        // session that ended (logout, token rotation) is the common cause,
        // and a fresh page re-mints the CSRF token with it
        if req.headers().contains_key("HX-Request") {
            return (StatusCode::FORBIDDEN, [("HX-Redirect", "/admin/login")]).into_response();
        }
        let body = format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>403</title>\
             </head><body><h1>403</h1><p>{}</p><p><a href=\"/admin\">{}</a></p></body></html>",
            lang.code(),
            lang.t("err.csrf_stale"),
            lang.t("nav.dashboard"),
        );
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response();
    }
    next.run(req).await
}

#[derive(serde::Deserialize)]
pub struct LoginForm {
    #[serde(default)]
    token: String,
    /// Where to redirect after a successful login, the hidden field the
    /// login form carried (validated by [`super::admin_next_value`], so a
    /// forged value degrades to `/admin`).
    next: Option<String>,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    lang: Lang,
    /// `(code, native name)` pairs for the language switcher.
    langs: Vec<(String, String)>,
    /// Active interface theme (rendered as `data-theme` on `<html>`).
    theme: Theme,
    error: Option<String>,
    /// Set when the previous logout could not revoke the sessions (the
    /// database refused the epoch bump): the operator has to know that
    /// the cookie they hold may still work.
    notice: Option<String>,
    /// Where the successful login redirects to, carried through the form
    /// as a hidden field and re-validated on submit
    /// ([`super::admin_next_value`], admin-surface paths only).
    next: String,
}

i18n::impl_i18n!(LoginTemplate);

impl LoginTemplate {
    /// The `?lang=` switch link of one language choice. The code is
    /// percent-encoded before it rides in the href: the choices come from
    /// the locales directory, and a crafted file name must not be able to
    /// add a query parameter (or close the attribute) through the link.
    fn lang_href(&self, code: &str) -> String {
        format!(
            "/admin/login?lang={}",
            percent_encoding::utf8_percent_encode(code, percent_encoding::NON_ALPHANUMERIC)
        )
    }

    /// The `aria-describedby` targets of the token field: the error
    /// message of the failed attempt (when one is shown) and the hint
    /// below the field (login.html).
    #[allow(dead_code)]
    fn token_describedby(&self) -> &'static str {
        if self.error.is_some() {
            "login-error token-hint"
        } else {
            "token-hint"
        }
    }

    /// Whether the previous attempt failed: the field is marked invalid
    /// so screen readers announce the error with it.
    #[allow(dead_code)]
    fn has_error(&self) -> bool {
        self.error.is_some()
    }
}

/// Login screen. The `?lang=` query parameter selects the UI language and
/// persists it in the `fumox_lang` cookie; without it the cookie decides
/// (Russian by default). `?theme=` pins the theme the same way
/// (`fumox_theme` cookie) — the pre-auth equivalent of the topbar's
/// `/admin/set-theme` POST, which needs a session the login screen does
/// not have. `?next=` is the page to land on after the login, validated
/// and passed through the form as a hidden field.
pub async fn login_form(
    State(state): State<AdminState>,
    headers: axum::http::HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let mut set_cookies: Vec<String> = Vec::new();
    let lang = match params.get("lang") {
        Some(value) => {
            let lang = state.locales.resolve(value);
            set_cookies.push(i18n::lang_cookie(lang.code()));
            lang
        }
        None => state.locales.lang_from_headers(&headers),
    };
    let theme = match params.get("theme") {
        Some(value) => {
            let theme = Theme::parse(value);
            set_cookies.push(theme::theme_cookie(theme));
            theme
        }
        None => theme::from_headers(&headers),
    };
    // `?revoked=0` is the logout's answer when the revocation did not
    // happen: the session the browser held may still work, and the
    // operator has to hear it instead of a silent redirect. `?logout=1`
    // is the regular logout's answer, naming the side effect a
    // single-session panel has: every other browser was logged out too
    let notice = match params.get("revoked").map(String::as_str) {
        Some("0") => Some(lang.t("login.not_revoked").to_string()),
        _ => params
            .get("logout")
            .map(|_| lang.t("login.logged_out").to_string()),
    };
    let template = LoginTemplate {
        langs: state.locales.choices().to_vec(),
        theme,
        lang,
        error: None,
        notice,
        next: super::admin_next(&params),
    };
    let mut response = crate::admin::render_html(
        template.lang.clone(),
        "login.html",
        &template,
        StatusCode::OK,
    );
    // Both preferences can be chosen at once, so the cookies append
    for cookie in set_cookies {
        if let Ok(value) = cookie.parse() {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

pub async fn login_submit(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    // The failed attempt is attributed by the rate-limit middleware (the
    // only layer that sees the client key); the handler renders the 422
    // and stays out of the log
    let next = super::admin_next_value(form.next.as_deref());
    // The empty token disables the panel entirely; never match it. The
    // historical "change-me" placeholder is not a credential either: it
    // means "no token configured", so it must never open a session. The
    // token comes from the live config, so a value saved on the settings
    // screen is enforced on the next login without a restart
    let admin = state.admin();
    if !admin.token.is_empty()
        && !admin.uses_placeholder_token()
        && ct_eq(&form.token, &admin.token)
    {
        let ttl = state.session_ttl();
        // Without the epoch there is no key to mint a cookie under: the
        // cookie would carry no revocation state at all
        let epoch = match session_epoch(&state.pool).await {
            Ok(epoch) => epoch,
            Err(err) => {
                tracing::error!(error = %err, "cannot read the session epoch; refusing the login");
                return plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    lang.t("err.epoch_unavailable"),
                );
            }
        };
        let value = issue_session(&state.session_key(), ttl, epoch);
        let cookie = session_cookie(&value, ttl.as_secs(), admin.secure_cookies);
        let ip = client_key(addr, &headers, &state.trusted_cidrs, state.trusted_header).0;
        tracing::info!(ip = %ip, "admin logged in");
        return (
            StatusCode::SEE_OTHER,
            [(header::SET_COOKIE, cookie), (header::LOCATION, next)],
        )
            .into_response();
    }
    let error = lang.t("login.bad_token").to_string();
    let template = LoginTemplate {
        langs: state.locales.choices().to_vec(),
        theme: theme::from_headers(&headers),
        lang,
        error: Some(error),
        notice: None,
        next,
    };
    crate::admin::render_html(
        template.lang.clone(),
        "login.html",
        &template,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
}

/// Log out: clear the cookie *and* bump the server-side session epoch, so
/// the exact cookie value (and every other cookie minted under the same
/// epoch, a stolen copy included) stops verifying immediately instead of
/// working until the TTL. The handler is mounted inside the protected
/// nest, so only an authenticated POST carrying the CSRF token can spend a
/// bump. One global epoch, one bump: logging out in one browser also ends
/// any other browser's session: the accepted cost for a single-user panel
/// whose only alternative is leaving every session irrevocable.
///
/// When the bump could not be persisted the cookie is cleared anyway, but
/// the redirect says so: a copy of it may keep working, and the operator
/// has to know that the revocation did not happen.
pub async fn logout(
    State(state): State<AdminState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_key(addr, &headers, &state.trusted_cidrs, state.trusted_header).0;
    let revoked = revoke_all_sessions(&state.pool).await;
    // Both outcomes are attributed: the regular logout is the audit line
    // for the operator's own action, the failed bump is the case where a
    // cleared-cookie copy may keep working (`revoke_all_sessions` logs the
    // database error itself, this line ties it to the logout and its key)
    if revoked {
        tracing::info!(ip = %ip, "admin logged out; all sessions revoked");
    } else {
        tracing::warn!(
            ip = %ip,
            "admin logout could not revoke the sessions; the cleared cookie's copies may stay valid"
        );
    }
    let cookie = session_cookie("", 0, state.admin().secure_cookies);
    // `?logout=1` renders the sign-out notice on the login screen; the
    // failed revocation adds the not-revoked warning on top of it
    let location = if revoked {
        "/admin/login?logout=1".to_string()
    } else {
        "/admin/login?logout=1&revoked=0".to_string()
    };
    (
        StatusCode::SEE_OTHER,
        [(header::SET_COOKIE, cookie), (header::LOCATION, location)],
    )
        .into_response()
}

/// Find a urlencoded form field in a buffered body.
fn form_field(bytes: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for pair in text.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if percent_decode(key) == name {
            return Some(percent_decode(value));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn plain(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{message}\n"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{cookie_from, request};
    use tower::ServiceExt;

    const TOKEN: &str = "test-admin-token";

    #[test]
    fn session_round_trip_and_expiry() {
        let key = derive_key(b"test", "token");
        let value = issue_session(&key, Duration::from_secs(3600), 0);
        assert!(verify_session(&key, &value, 0).is_some());

        // Expired cookie is rejected
        let expired = format!(
            "{}.{}",
            fumox_core::models::now_ts() - 10,
            mac_hex(
                &epoch_session_key(&key, 0),
                &(fumox_core::models::now_ts() - 10).to_string()
            )
        );
        assert!(verify_session(&key, &expired, 0).is_none());

        // Tampered signature is rejected
        let mut tampered = value.clone();
        tampered.pop();
        assert!(verify_session(&key, &tampered, 0).is_none());

        // A different key (rotated token) revokes the session
        let other = derive_key(b"test", "rotated");
        assert!(verify_session(&other, &value, 0).is_none());
    }

    /// f18: the epoch is server-side revocation state. A bump between issue
    /// and verify kills the cookie even though the token (and with it the
    /// session key) is unchanged, in either direction, and a pre-epoch
    /// cookie (MACed over the bare session key, the format before the epoch
    /// existed) verifies under no epoch at all.
    #[test]
    fn epoch_bump_revokes_the_session_without_a_token_change() {
        let key = derive_key(b"test", "token");
        let value = issue_session(&key, Duration::from_secs(3600), 3);
        assert!(verify_session(&key, &value, 3).is_some());
        assert!(
            verify_session(&key, &value, 4).is_none(),
            "a cookie from before the bump must not verify under the new epoch"
        );
        assert!(
            verify_session(&key, &value, 2).is_none(),
            "an older epoch must not verify either"
        );

        // Pre-epoch cookie shape: HMAC over the bare session key
        let expires = fumox_core::models::now_ts() + 3600;
        let legacy = format!("{expires}.{}", mac_hex(&key, &expires.to_string()));
        assert!(
            verify_session(&key, &legacy, 0).is_none(),
            "pre-epoch cookies must not survive the epoch scheme"
        );
    }

    /// The bare value of a `name=value` cookie pair.
    fn cookie_value(pair: &str) -> &str {
        pair.split_once('=').unwrap().1
    }

    /// f18 end to end: logout bumps the persisted epoch, so the cookie the
    /// browser held (a stolen copy included) stops authenticating, and a
    /// fresh login under the new epoch works again.
    #[tokio::test]
    async fn logout_bumps_the_epoch_and_revokes_the_session() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state.clone());

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = cookie_from(&response);

        // The session authenticates
        let response = app
            .clone()
            .oneshot(request("GET", "/admin", "", Some(&cookie)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Logout, carrying the CSRF token the login form ships
        let csrf = csrf_token(&state.csrf_key(), cookie_value(&cookie));
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/logout",
                &format!("_csrf={csrf}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        // The old cookie no longer authenticates
        let response = app
            .clone()
            .oneshot(request("GET", "/admin", "", Some(&cookie)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/admin/login"
        );

        // The bump is persisted, so it outlives the process that made it
        let stored = fumox_core::repo::meta_get(&state.pool, SESSION_EPOCH_KEY)
            .await
            .unwrap();
        assert_eq!(stored.as_deref(), Some("1"));

        // The login screen announces the sign-out, naming the side effect
        // a single-session panel has: the other browsers were ended too
        use http_body_util::BodyExt;
        let response = app
            .clone()
            .oneshot(request("GET", "/admin/login?logout=1&lang=en", "", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html);
        assert!(
            html.contains("signed out"),
            "the login screen must carry the logout notice: {html:.400}"
        );

        // A fresh login under the bumped epoch authenticates again
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let fresh = cookie_from(&response);
        let response = app
            .oneshot(request("GET", "/admin", "", Some(&fresh)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// L-113: the strict window exists and the login endpoint is the one
    /// it guards. One wrong token is answered with the 422 the login
    /// form renders, the second is refused with 429 before the handler
    /// ever sees the token.
    #[tokio::test]
    async fn the_login_window_refuses_after_the_configured_failures() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                login_rate_limit: fumox_core::config::RateLimit::new(1, Duration::from_secs(60)),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        // The 429 names the wait: the seconds left in the exhausted window,
        // so a client backs off instead of probing the reset itself
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .expect("the exhausted window must carry Retry-After");
        assert!(
            retry_after > 0 && retry_after <= 60,
            "Retry-After must name the remaining window seconds: {retry_after}"
        );
    }

    /// L-099: the login window counts *failed* attempts. A successful
    /// login is not a guess, so it neither takes a slot of its own nor
    /// clears the failures already counted: the failure before it still
    /// counts, and the window still runs out.
    #[tokio::test]
    async fn a_successful_login_neither_takes_a_slot_nor_resets_the_window() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                login_rate_limit: fumox_core::config::RateLimit::new(2, Duration::from_secs(60)),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        // One failure: counted
        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // The operator signs in: the attempt is not a guess, so it must
        // not cost the brute-force budget
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        // The failure before the successful login still counts: the
        // window holds one slot left, not two
        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // And the window is not reset either: the next attempt is out
        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// L-114/L-115: the session cookie is scoped to the panel and
    /// carries the attributes that keep it away from scripts and from
    /// other sites. The `Secure` flag appears only when the operator
    /// asked for it, a panel served over plain http would never get a
    /// cookie back at all.
    #[tokio::test]
    async fn the_session_cookie_is_scoped_to_the_panel_and_hardened() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state.clone());

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let set_cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            set_cookie.contains("Path=/admin"),
            "the cookie must not travel outside the panel: {set_cookie}"
        );
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
        assert!(set_cookie.contains("Max-Age="), "{set_cookie}");
        assert!(
            !set_cookie.contains("; Secure"),
            "a plain-http panel must not demand an https cookie: {set_cookie}"
        );

        // The logout clears the cookie on the same path, with the same
        // attributes and an immediate expiry
        let cookie = cookie_from(&response);
        let csrf = csrf_token(&state.csrf_key(), cookie_value(&cookie));
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/logout",
                &format!("_csrf={csrf}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cleared = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cleared.contains("Path=/admin"), "{cleared}");
        assert!(cleared.contains("HttpOnly"), "{cleared}");
        assert!(cleared.contains("SameSite=Lax"), "{cleared}");
        assert!(cleared.contains("Max-Age=0"), "{cleared}");

        // With `secure_cookies` the flag travels with the cookie
        let (_dir, secure_state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                secure_cookies: true,
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(secure_state);
        let response = app
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let set_cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("; Secure"), "{set_cookie}");
    }

    /// M-012: the cookie value carries the format version, so a future
    /// change can accept the formats it means to keep and reject the
    /// ones it does not, instead of guessing from the shape of the
    /// value. The previous build's format (no version tag, the MAC over
    /// the epoch-mixed key) stays accepted through the transition; the
    /// pre-epoch format (a MAC over the bare session key) does not.
    #[test]
    fn the_cookie_format_is_versioned_and_the_transition_is_accepted() {
        let key = derive_key(b"test", "token");
        let value = issue_session(&key, Duration::from_secs(3600), 0);
        assert!(value.starts_with("v2."), "{value}");
        assert!(verify_session(&key, &value, 0).is_some());

        let expires = fumox_core::models::now_ts() + 3600;
        let epoch_key = epoch_session_key(&key, 0);
        let legacy = format!("{expires}.{}", mac_hex(&epoch_key, &expires.to_string()));
        assert!(
            verify_session(&key, &legacy, 0).is_some(),
            "the previous build's format must keep working through the transition"
        );

        let pre_epoch = format!("{expires}.{}", mac_hex(&key, &expires.to_string()));
        assert!(
            verify_session(&key, &pre_epoch, 0).is_none(),
            "a cookie MACed over the bare key predates the revocation epoch and must not verify"
        );
    }

    /// M-104: a logout whose revocation could not be persisted says so
    /// instead of redirecting silently. The cookie is cleared anyway,
    /// but a copy of it may keep working until the TTL, so the operator
    /// has to learn that the revocation did not happen.
    #[tokio::test]
    async fn a_failed_revocation_is_announced_instead_of_being_silent() {
        use http_body_util::BodyExt;

        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        // The database refuses the epoch bump: every write of that key
        // aborts, so the revocation cannot be persisted
        for trigger in [
            "CREATE TRIGGER block_epoch_insert BEFORE INSERT ON meta
             WHEN NEW.key = 'admin_session_epoch'
             BEGIN SELECT RAISE(ABORT, 'the epoch bump is denied'); END",
            "CREATE TRIGGER block_epoch_update BEFORE UPDATE ON meta
             WHEN OLD.key = 'admin_session_epoch'
             BEGIN SELECT RAISE(ABORT, 'the epoch bump is denied'); END",
        ] {
            sqlx::query(trigger).execute(&state.pool).await.unwrap();
        }

        let app = crate::admin::router(state.clone());

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = cookie_from(&response);

        let csrf = csrf_token(&state.csrf_key(), cookie_value(&cookie));
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/logout",
                &format!("_csrf={csrf}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/admin/login?logout=1&revoked=0",
            "the redirect must say that the revocation did not happen"
        );

        // The login screen turns the flag into a banner the operator
        // cannot miss
        let response = app
            .clone()
            .oneshot(request("GET", "/admin/login?revoked=0&lang=en", "", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html);
        assert!(
            html.contains("not revoked"),
            "the login screen must carry the revocation notice: {html:.400}"
        );
    }

    /// f18 end to end, token-change path: rotating `[admin].token` through
    /// the settings screen bumps the persisted epoch, so the cookie the
    /// browser held (a stolen copy included) stops authenticating even
    /// though the startup-frozen session key did not change, while a save
    /// that leaves the token untouched neither bumps nor logs the
    /// operator out. A fresh login under the rotated token works again.
    #[tokio::test]
    async fn token_rotation_through_settings_bumps_the_epoch_and_revokes_the_session() {
        // The settings editor writes back to this scratch file, and the
        // live config is refreshed from it after every save
        let config_dir = fumox_core::tempdir_lite::TempDir::new("settings-rotate");
        let config_path = config_dir.path().join("app.toml");
        std::fs::write(
            &config_path,
            "[server]\nbind = \"0.0.0.0:8080\"\n[admin]\nenabled = true\ntoken = \"test-admin-token\"\n[probe]\nfail_limit = 3\n",
        )
        .unwrap();
        let (_dir, mut state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        state.config_path = fumox_core::config::ResolvedConfigPath::Loaded(config_path);
        state.config_writable = matches!(
            fumox_core::config_writer::is_writable(config_dir.path()),
            Ok(fumox_core::config_writer::Writability::Writable)
        );
        let app = crate::admin::router(state.clone());

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = cookie_from(&response);

        // A save that leaves the token unchanged must neither bump the
        // epoch nor revoke the session performing it
        let csrf = csrf_token(&state.csrf_key(), cookie_value(&cookie));
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/settings/update",
                &format!("admin.token={TOKEN}&_csrf={csrf}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let stored = fumox_core::repo::meta_get(&state.pool, SESSION_EPOCH_KEY)
            .await
            .unwrap();
        assert_eq!(stored, None, "an unchanged token must not bump the epoch");
        let response = app
            .clone()
            .oneshot(request("GET", "/admin", "", Some(&cookie)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Rotate the token through the settings screen
        const ROTATED: &str = "rotated-admin-token";
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/settings/update",
                &format!("admin.token={ROTATED}&_csrf={csrf}"),
                Some(&cookie),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        // The old cookie no longer authenticates
        let response = app
            .clone()
            .oneshot(request("GET", "/admin", "", Some(&cookie)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "/admin/login"
        );

        // The bump is persisted, so it outlives the process that made it
        let stored = fumox_core::repo::meta_get(&state.pool, SESSION_EPOCH_KEY)
            .await
            .unwrap();
        assert_eq!(stored.as_deref(), Some("1"));

        // The rotation landed in the live config: the old token is dead,
        // the rotated one logs in and the fresh session authenticates
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={ROTATED}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let fresh = cookie_from(&response);
        let response = app
            .oneshot(request("GET", "/admin", "", Some(&fresh)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// f19: the cross-site verdict per header shape. Every "false" counts
    /// and processes the request; every "true" rejects without counting.
    #[test]
    fn cross_site_context_classification() {
        let get = Method::GET;
        let post = Method::POST;
        let none = HeaderMap::new();

        // No signals at all (curl, health checks): not cross-site
        assert!(!cross_site_context(&get, &none));

        // Fetch Metadata, non-cross-site values keep counting
        let site = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert("sec-fetch-site", value.parse().unwrap());
            h
        };
        assert!(!cross_site_context(&get, &site("same-origin")));
        assert!(!cross_site_context(&get, &site("same-site")));
        assert!(!cross_site_context(&get, &site("none")));
        assert!(!cross_site_context(&post, &site("same-origin")));

        // Cross-site fetch/XHR and subresource loads: reject
        let cross_fetch = |mode: &str, dest: &str| {
            let mut h = HeaderMap::new();
            h.insert("sec-fetch-site", "cross-site".parse().unwrap());
            h.insert("sec-fetch-mode", mode.parse().unwrap());
            h.insert("sec-fetch-dest", dest.parse().unwrap());
            h
        };
        assert!(cross_site_context(&get, &cross_fetch("cors", "empty")));
        assert!(cross_site_context(&get, &cross_fetch("no-cors", "image")));
        // An iframe navigation is not a top-level one
        assert!(cross_site_context(&get, &cross_fetch("navigate", "iframe")));
        // A cross-site form POST navigation is the CSRF shape, even though
        // it navigates a top-level document
        assert!(cross_site_context(
            &post,
            &cross_fetch("navigate", "document")
        ));
        // Metadata ships as a set: a cross-site claim without mode/dest is
        // not exempted as a navigation
        let mut h = HeaderMap::new();
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(cross_site_context(&get, &h));

        // The one exempt shape: the operator following a link from another
        // page, a top-level GET navigation
        assert!(!cross_site_context(
            &get,
            &cross_fetch("navigate", "document")
        ));

        // Origin fallback (no Fetch Metadata, older browsers)
        let mut h = HeaderMap::new();
        h.insert("origin", "https://panel.example.com".parse().unwrap());
        h.insert("host", "panel.example.com".parse().unwrap());
        assert!(!cross_site_context(&post, &h), "matching origin counts");

        // Default-port spelling differences are the same origin
        let mut h = HeaderMap::new();
        h.insert("origin", "https://panel.example.com".parse().unwrap());
        h.insert("host", "panel.example.com:443".parse().unwrap());
        assert!(!cross_site_context(&post, &h));
        let mut h = HeaderMap::new();
        h.insert("origin", "http://localhost:8081".parse().unwrap());
        h.insert("host", "localhost:8081".parse().unwrap());
        assert!(!cross_site_context(&post, &h));
        // Host names compare case-insensitively
        let mut h = HeaderMap::new();
        h.insert("origin", "https://Panel.Example.com".parse().unwrap());
        h.insert("host", "panel.example.com".parse().unwrap());
        assert!(!cross_site_context(&post, &h));
        // Bracketed IPv6 literals with ports
        let mut h = HeaderMap::new();
        h.insert("origin", "http://[::1]:8081".parse().unwrap());
        h.insert("host", "[::1]:8081".parse().unwrap());
        assert!(!cross_site_context(&post, &h));

        // A different origin (host or effective port) is cross-site
        let mut h = HeaderMap::new();
        h.insert("origin", "https://evil.example".parse().unwrap());
        h.insert("host", "panel.example.com".parse().unwrap());
        assert!(cross_site_context(&post, &h));
        let mut h = HeaderMap::new();
        h.insert("origin", "https://panel.example.com:8443".parse().unwrap());
        h.insert("host", "panel.example.com:8081".parse().unwrap());
        assert!(cross_site_context(&post, &h));
        // `Origin: null` (sandboxed frame) and unparsable origins
        let mut h = HeaderMap::new();
        h.insert("origin", "null".parse().unwrap());
        h.insert("host", "panel.example.com".parse().unwrap());
        assert!(cross_site_context(&post, &h));
        let mut h = HeaderMap::new();
        h.insert("origin", "evil.example".parse().unwrap());
        h.insert("host", "panel.example.com".parse().unwrap());
        assert!(cross_site_context(&post, &h));
        // Origin without a Host to compare against: cannot establish
        // same-origin
        let mut h = HeaderMap::new();
        h.insert("origin", "https://panel.example.com".parse().unwrap());
        assert!(cross_site_context(&post, &h));
    }

    /// f19 end to end: cross-site requests are rejected without charging
    /// the per-IP window, same-origin requests keep counting, and only a
    /// top-level GET navigation from another site is processed and counted.
    #[tokio::test]
    async fn cross_site_requests_do_not_burn_the_rate_limit_window() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                rate_limit: fumox_core::config::RateLimit::new(2, Duration::from_secs(60)),
                login_rate_limit: fumox_core::config::RateLimit::new(100, Duration::from_secs(60)),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        // An attacker page hammering the panel from the operator's browser:
        // every request is rejected and none of them touches the window
        let cross_fetch = || {
            let mut req = request("GET", "/admin/login", "", None);
            let headers = req.headers_mut();
            headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
            headers.insert("sec-fetch-mode", "cors".parse().unwrap());
            headers.insert("sec-fetch-dest", "empty".parse().unwrap());
            req
        };
        for _ in 0..5 {
            let response = app.clone().oneshot(cross_fetch()).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        // Same-origin-shaped requests keep counting: the window is 2
        let counted = || request("GET", "/admin/login", "", None);
        assert_eq!(
            app.clone().oneshot(counted()).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone().oneshot(counted()).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone().oneshot(counted()).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // Still 403, not 429: the cross-site requests never shared the
        // window they would have exhausted
        let response = app.clone().oneshot(cross_fetch()).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // The navigation exemption only exempts from *rejection*, not from
        // counting: a top-level cross-site GET lands in the exhausted
        // window like any other request
        let mut navigation = request("GET", "/admin/login", "", None);
        let headers = navigation.headers_mut();
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        headers.insert("sec-fetch-dest", "document".parse().unwrap());
        let response = app.clone().oneshot(navigation).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// f19 on the login window: only genuine login attempts consume it.
    /// A cross-site POST carrying an unrelated Origin is rejected at the
    /// rate-limit layer (the CSRF layer would reject it later, but the
    /// window must not pay), while a same-origin POST (the form the panel
    /// itself renders) counts and succeeds.
    #[tokio::test]
    async fn cross_site_login_post_does_not_consume_the_login_window() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        let evil = || {
            let mut req = request("POST", "/admin/login", "token=guess", None);
            let headers = req.headers_mut();
            headers.insert("origin", "https://evil.example".parse().unwrap());
            headers.insert("host", "panel.example.com".parse().unwrap());
            req
        };
        for _ in 0..10 {
            let response = app.clone().oneshot(evil()).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        // The genuine form: same-origin POST counts once and succeeds with
        // the full login window behind it
        let mut genuine = request("POST", "/admin/login", &format!("token={TOKEN}"), None);
        let headers = genuine.headers_mut();
        headers.insert("origin", "https://panel.example.com".parse().unwrap());
        headers.insert("host", "panel.example.com".parse().unwrap());
        let response = app.oneshot(genuine).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }

    /// A failed login is attributed to its source: the 422 the login
    /// handler renders is logged at warn with the per-IP key (the handler
    /// itself never sees the client address), while a successful login
    /// does not emit the failed-login line.
    #[tokio::test]
    async fn failed_login_attempt_is_logged_with_the_client_ip() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        // The shared test writer funneling the subscriber's output into a
        // buffer the assertions read back (`fumox_core::logging::capture`)
        let (make_writer, captured) = fumox_core::logging::capture::captured_writer();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(make_writer)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        crate::test_support::stabilize_callsite_interests();
        // A call site whose first execution predates this test may already
        // be cached as `never`; re-evaluate every call site against the
        // now-multi-dispatcher registry so the lines below are observable
        tracing::callsite::rebuild_interest_cache();

        // A wrong token renders the 422 the middleware attributes
        let response = app
            .clone()
            .oneshot(request("POST", "/admin/login", "token=wrong-guess", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // A correct token logs in; no failed-login line for it
        let response = app
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("admin logged in"),
            "the successful login must still be logged: {logs}"
        );
        assert!(
            logs.lines()
                .any(|line| line.contains("failed admin login attempt")
                    && line.contains("ip=127.0.0.1")
                    && line.contains("method=POST")
                    && line.contains("path=/admin/login")),
            "the failed login must be logged with the client key: {logs}"
        );
    }

    #[test]
    fn csrf_token_depends_on_session() {
        let key = derive_key(b"csrf", "token");
        let a = csrf_token(&key, "session-a");
        let b = csrf_token(&key, "session-b");
        assert_ne!(a, b);
        assert_eq!(a, csrf_token(&key, "session-a"));
    }

    /// A CSRF mismatch sends the browser back to a working state instead
    /// of a bare 403 text: an HTMX request gets `HX-Redirect` (a fragment
    /// swap would bury the error inside the already-rendered page), a
    /// plain browser gets a localized HTML page that explains the stale
    /// session and offers the way back.
    #[tokio::test]
    async fn a_csrf_mismatch_sends_the_browser_back_to_a_working_page() {
        use http_body_util::BodyExt;

        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state.clone());

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = cookie_from(&response);

        // A POST whose body carries no CSRF field: the session is valid,
        // the token is not (a stale tab after a logout elsewhere, say)
        // The English catalog cookie pins the language the page must use
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/logout",
                "",
                Some(&format!("{cookie}; fumox_lang=en")),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get("HX-Redirect").is_none());
        let html = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html);
        assert!(
            html.contains("<!doctype html>") && html.contains("session has been refreshed"),
            "the plain browser must get a localized HTML page: {html:.400}"
        );

        // The same request from HTMX moves the whole page to login
        let mut htmx = request("POST", "/admin/logout", "", Some(&cookie));
        htmx.headers_mut()
            .insert("HX-Request", "true".parse().unwrap());
        let response = app.oneshot(htmx).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get("HX-Redirect")
                .map(|value| value.to_str().unwrap()),
            Some("/admin/login")
        );
    }

    #[test]
    fn cookie_header_parsing() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "other=1; fumox_session=abc.def; third=x".parse().unwrap(),
        );
        assert_eq!(session_cookie_value(&headers).as_deref(), Some("abc.def"));
        assert_eq!(session_cookie_value(&axum::http::HeaderMap::new()), None);
    }

    /// The 503 an unreadable revocation epoch produces is a user-facing
    /// answer, so it comes from the message catalog like every other panel
    /// text: the body carries the localized sentence, not the bare key a
    /// typo would render, on both paths that answer it (the session check
    /// and the login mint).
    #[tokio::test]
    async fn an_unreadable_epoch_answers_the_localized_503() {
        use http_body_util::BodyExt;

        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state.clone());

        // Mint a session while the database is still alive
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = cookie_from(&response);

        state.pool.close().await;

        // The session check cannot read the epoch
        let response = app
            .clone()
            .oneshot(request(
                "GET",
                "/admin",
                "",
                Some(&format!("{cookie}; fumox_lang=en")),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("the session revocation state is unavailable"),
            "the 503 body must come from the message catalog: {body:.400}"
        );

        // A correct token cannot read the epoch to mint a session under
        let response = app
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                Some("fumox_lang=en"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("the session revocation state is unavailable"),
            "the 503 body must come from the message catalog: {body:.400}"
        );
    }

    #[test]
    fn form_field_extraction() {
        let body = b"_csrf=abc123&name=foo%20bar&empty=";
        assert_eq!(form_field(body, "_csrf").as_deref(), Some("abc123"));
        assert_eq!(form_field(body, "name").as_deref(), Some("foo bar"));
        assert_eq!(form_field(body, "empty").as_deref(), Some(""));
        assert_eq!(form_field(body, "missing"), None);
    }

    /// The session TTL must be the expiry carried by the cookie: `now + ttl`,
    /// not a product or a difference that a fresh cookie's MAC still signs.
    #[test]
    fn issued_session_expiry_is_now_plus_the_ttl() {
        let key = derive_key(b"test", "token");
        let before = fumox_core::models::now_ts();
        let value = issue_session(&key, Duration::from_secs(3600), 0);
        let after = fumox_core::models::now_ts();
        let expires = verify_session(&key, &value, 0)
            .expect("a freshly issued session must verify under the same epoch");
        assert!(
            expires >= before + 3600 && expires <= after + 3600,
            "the cookie expiry must be now + ttl ({}..{}), got {expires}",
            before + 3600,
            after + 3600
        );
    }

    /// Only the scheme-default ports (80 and 443) match an absent port; any
    /// other spelled-out port is a different origin.
    #[test]
    fn same_port_accepts_only_scheme_defaults_when_one_side_is_absent() {
        assert!(same_port(None, Some(80)), "http default spelled on Host");
        assert!(same_port(Some(80), None));
        assert!(same_port(None, Some(443)), "https default spelled on Host");
        assert!(same_port(Some(443), None));
        assert!(
            !same_port(None, Some(8081)),
            "a non-default spelled port is a different origin"
        );
        assert!(!same_port(Some(8081), None));
        assert!(same_port(Some(8081), Some(8081)));
        assert!(!same_port(Some(8081), Some(8082)));
        assert!(same_port(None, None));
    }

    /// `authority_parts` keeps IPv6 brackets apart from a port, treats a bare
    /// unbracketed IPv6 literal as a host without port, and falls back to the
    /// whole authority when the port side is not a valid number.
    #[test]
    fn authority_parts_parses_brackets_and_rejects_malformed_authorities() {
        assert_eq!(authority_parts("[::1]:8081"), Some(("::1", Some(8081))));
        assert_eq!(authority_parts("[::1]"), Some(("::1", None)));
        assert_eq!(
            authority_parts("panel.example.com:8081"),
            Some(("panel.example.com", Some(8081)))
        );
        assert_eq!(
            authority_parts("panel.example.com"),
            Some(("panel.example.com", None))
        );
        // Unbracketed (technically illegal) IPv6 literal: no port split
        assert_eq!(authority_parts("::1"), Some(("::1", None)));
        // The port side is not digits/empty/host is empty: whole authority
        assert_eq!(
            authority_parts("panel.example.com:abc"),
            Some(("panel.example.com:abc", None))
        );
        assert_eq!(
            authority_parts("panel.example.com:"),
            Some(("panel.example.com:", None))
        );
        assert_eq!(authority_parts(":8081"), Some((":8081", None)));
        // Bracketed IPv6 with different ports is a different origin
        let mut h = HeaderMap::new();
        h.insert("origin", "http://[::1]:8081".parse().unwrap());
        h.insert("host", "[::1]:9999".parse().unwrap());
        assert!(cross_site_context(&Method::POST, &h));
    }

    /// The login screen points the token field at its hint; only a failed
    /// attempt points it at the error too and marks the field invalid.
    #[tokio::test]
    async fn login_page_marks_the_token_field_invalid_only_after_a_failed_attempt() {
        use http_body_util::BodyExt;

        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        let response = app
            .clone()
            .oneshot(request("GET", "/admin/login?lang=en", "", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html);
        assert!(
            html.contains(r#"aria-describedby="token-hint""#),
            "the fresh login screen must point the token field at its hint: {html:.800}"
        );
        assert!(
            !html.contains(r#"aria-invalid="true""#),
            "a fresh login screen must not mark the token field invalid: {html:.800}"
        );

        let response = app
            .oneshot(request("POST", "/admin/login", "token=wrong", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = response.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html);
        assert!(
            html.contains(r#"aria-describedby="login-error token-hint""#),
            "the failed attempt must point the token field at the error and the hint: {html:.800}"
        );
        assert!(
            html.contains(r#"aria-invalid="true""#),
            "the failed attempt must mark the token field invalid: {html:.800}"
        );
    }

    /// `csrf_protect` tells an oversized body apart from a body that could not
    /// be read: the first names the limit, the second the stream failure.
    #[tokio::test]
    async fn csrf_protect_separates_oversized_from_unreadable_bodies() {
        use http_body_util::BodyExt;

        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig {
                enabled: true,
                token: TOKEN.to_string(),
                ..Default::default()
            },
            Default::default(),
        )
        .await;
        let app = crate::admin::router(state);

        // csrf_protect runs behind require_auth on /admin/logout: carry a
        // real session so the request reaches the body inspection
        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/admin/login",
                &format!("token={TOKEN}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookie = format!("{}; fumox_lang=en", cookie_from(&response));

        // One byte over MAX_BODY_BYTES: the length limit is named
        let mut req = request("POST", "/admin/logout", "", Some(&cookie));
        *req.body_mut() = axum::body::Body::from(vec![b'x'; MAX_BODY_BYTES + 1]);
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("request body too large"),
            "an oversized body must name the limit: {body}"
        );
        assert!(
            !body.contains("could not be read"),
            "an oversized body must not be reported as unreadable: {body}"
        );

        // A body stream failing for another reason: unreadable, not too large
        let failing = axum::body::Body::from_stream(futures_util::stream::once(async {
            Err::<bytes::Bytes, std::io::Error>(std::io::Error::other("stream broke"))
        }));
        let mut req = request("POST", "/admin/logout", "", Some(&cookie));
        *req.body_mut() = failing;
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("the request body could not be read"),
            "a failed body stream must be reported as unreadable: {body}"
        );
        assert!(
            !body.contains("request body too large"),
            "a failed body stream must not be blamed on the size limit: {body}"
        );
    }
}
