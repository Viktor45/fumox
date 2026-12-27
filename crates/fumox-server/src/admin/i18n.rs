//! Admin panel internationalization.
//!
//! Message catalogs live in external TOML files, one file per language,
//! file name (without extension) is the language code. The directory is
//! `[admin].locales_dir` (default `locales/`, relative to the working
//! directory): dropping a file in and restarting adds a language, no
//! rebuild. The shipped `ru`/`en` catalogs are also embedded as a fallback,
//! and a disk file overrides the embedded copy of the same language
//! **key by key**, so a partial file translates only what it names instead
//! of emptying the language. The UI language travels in the plain
//! `fumox_lang` cookie, set by the login screen's `?lang=` and
//! `/admin/set-lang`; the default language is Russian when its catalog is
//! loaded, otherwise the first available one. Templates reach the messages
//! through the helpers the [`impl_i18n`] macro adds; messages injected
//! from Rust (toasts, validation, badges) are translated with [`Lang::t`]
//! at the call site.

use crate::admin::AdminState;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

/// Language cookie name. The value is not signed: it only selects UI text.
pub const LANG_COOKIE: &str = "fumox_lang";

/// Catalogs compiled into the binary: the fallback when the locales
/// directory is absent or does not contain a given language.
static EMBEDDED_LOCALES: &[(&str, &str)] = &[
    ("en", include_str!("../../../../locales/en.toml")),
    ("ru", include_str!("../../../../locales/ru.toml")),
];

/// Key of the language's native name inside its own catalog; the language
/// switchers display it (falls back to the code when missing).
const LANG_NAME_KEY: &str = "lang.name";

/// Preferred default language when the request carries no valid choice.
const PREFERRED_DEFAULT: &str = "ru";

/// Every message catalog known to the server. Built once at startup from
/// the embedded catalogs plus the `*.toml` files of the locales directory.
/// A disk file overlays the embedded catalog of the same language key by
/// key (the disk text wins, the keys it omits keep the embedded text).
pub struct Locales {
    catalogs: BTreeMap<String, Arc<HashMap<String, String>>>,
    default_code: String,
    /// `(code, native name)` pairs for the language switchers, sorted by
    /// code.
    choices: Vec<(String, String)>,
}

impl Locales {
    /// Load catalogs: embedded first, then every `<code>.toml` in `dir`.
    /// Unreadable or malformed files are logged and skipped; a `dir` that
    /// cannot be read at all (missing, or present but inaccessible) falls
    /// back to the embedded catalogs too. A disk file is merged **per key**
    /// onto the embedded catalog of the same language: the file's text wins
    /// for the keys it defines, the embedded text survives for the keys it
    /// omits, so a partial file translates only what it names.
    pub fn load(dir: &Path) -> Self {
        let mut catalogs = embedded_catalogs_map();
        merge_disk_catalogs(&mut catalogs, dir);
        Self::from_catalogs(catalogs)
    }

    /// Build the registry from an already-parsed set of catalogs.
    fn from_catalogs(catalogs: BTreeMap<String, Arc<HashMap<String, String>>>) -> Self {
        // Default language: Russian when available, else the first code
        // (BTreeMap keeps the order deterministic)
        let default_code = if catalogs.contains_key(PREFERRED_DEFAULT) {
            PREFERRED_DEFAULT.to_string()
        } else {
            catalogs.keys().next().cloned().unwrap_or_default()
        };
        let choices = catalogs
            .iter()
            .map(|(code, messages)| {
                let name = messages
                    .get(LANG_NAME_KEY)
                    .cloned()
                    .unwrap_or_else(|| code.clone());
                (code.clone(), name)
            })
            .collect();
        Self {
            catalogs,
            default_code,
            choices,
        }
    }

    /// Resolve a language code to a usable [`Lang`]; unknown or empty codes
    /// fall back to the default language.
    pub fn resolve(&self, code: &str) -> Lang {
        let code = code.trim().to_ascii_lowercase();
        if let Some(messages) = self.catalogs.get(&code) {
            return Lang {
                code,
                messages: messages.clone(),
            };
        }
        Lang {
            code: self.default_code.clone(),
            messages: self
                .catalogs
                .get(&self.default_code)
                .cloned()
                .unwrap_or_default(),
        }
    }

    pub fn default_lang(&self) -> Lang {
        self.resolve(&self.default_code)
    }

    /// Resolve the UI language from the `fumox_lang` cookie. A
    /// quoted-string value (`RFC 6265` allows the cookie-value in
    /// `DQUOTE`s) is read with the quotes stripped.
    pub fn lang_from_headers(&self, headers: &HeaderMap) -> Lang {
        match super::cookie_value(headers, LANG_COOKIE) {
            Some(value) => {
                let value = value
                    .strip_prefix('"')
                    .and_then(|stripped| stripped.strip_suffix('"'))
                    .unwrap_or(value);
                self.resolve(value)
            }
            None => self.default_lang(),
        }
    }

    /// `(code, native name)` pairs for the language switchers.
    pub fn choices(&self) -> &[(String, String)] {
        &self.choices
    }

    /// Whether a language code is loaded.
    #[cfg(test)]
    pub fn contains(&self, code: &str) -> bool {
        self.catalogs
            .contains_key(&code.trim().to_ascii_lowercase())
    }
}

/// Parse the catalogs compiled into the binary.
fn embedded_catalogs_map() -> BTreeMap<String, Arc<HashMap<String, String>>> {
    let mut catalogs = BTreeMap::new();
    for (code, text) in EMBEDDED_LOCALES {
        match parse_catalog(text) {
            Ok(messages) => {
                catalogs.insert((*code).to_string(), Arc::new(messages));
            }
            Err(err) => {
                tracing::error!(code, error = %err, "embedded locale failed to parse");
            }
        }
    }
    catalogs
}

/// Merge the `*.toml` files of `dir` onto the built-in catalogs; a `dir`
/// that cannot be read at all (missing, or present but inaccessible)
/// leaves the embedded catalogs as they are (the error handling below
/// distinguishes the missing-directory case from any other read error).
fn merge_disk_catalogs(catalogs: &mut BTreeMap<String, Arc<HashMap<String, String>>>, dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                dir = %dir.display(),
                "locales directory not found, using embedded catalogs"
            );
            return;
        }
        Err(err) => {
            // The directory exists but cannot be read (permissions, a
            // file standing in its place): every extra language the
            // operator dropped there is silently unavailable, so this
            // is a warning, not the expected no-directory case
            tracing::warn!(
                dir = %dir.display(),
                error = %err,
                "locales directory unreadable, using embedded catalogs"
            );
            return;
        }
    };
    for entry in entries.flatten() {
        load_disk_file(catalogs, &entry.path());
    }
}

/// Load one disk catalog onto the built-in ones: vet the language code in
/// the file name, read and parse the file, overlay it per key. A file
/// that cannot be read or parsed is logged and skipped.
fn load_disk_file(catalogs: &mut BTreeMap<String, Arc<HashMap<String, String>>>, path: &Path) {
    if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
        return;
    }
    let Some(code) = disk_language_code(path) else {
        return;
    };
    match std::fs::read_to_string(path)
        .map_err(|err| err.to_string())
        .and_then(|text| parse_catalog(&text))
    {
        Ok(messages) => {
            tracing::info!(code = %code, path = %path.display(), "locale loaded");
            let merged = merge_into_base(catalogs.get(&code), messages);
            catalogs.insert(code, Arc::new(merged));
        }
        Err(err) => {
            tracing::error!(path = %path.display(), error = %err, "locale file skipped");
        }
    }
}

/// The vetted language code of a locale file name: the trimmed,
/// lower-cased file stem. `None` when the stem is empty (skipped
/// silently) or holds characters a language code cannot (logged as
/// skipped). The code travels into the switcher's request (`?lang=` on
/// the login form) and the cookie value, so `..toml` or `w%20w.toml`
/// must not smuggle anything into either.
fn disk_language_code(path: &Path) -> Option<String> {
    let code = path.file_stem()?.to_str()?.trim().to_ascii_lowercase();
    if code.is_empty() {
        return None;
    }
    if !code
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        tracing::warn!(
            code = %code,
            path = %path.display(),
            "locale file skipped: invalid language code"
        );
        return None;
    }
    Some(code)
}

/// Overlay a disk catalog onto the built-in one of the same language.
///
/// The disk file wins per key; the keys it does not define keep the
/// built-in text. `base` is `None` for a language the binary does not ship
/// (a file that adds one): the file is then the whole catalog.
fn merge_into_base(
    base: Option<&Arc<HashMap<String, String>>>,
    overlay: HashMap<String, String>,
) -> HashMap<String, String> {
    match base {
        Some(base) => {
            let mut merged = (**base).clone();
            merged.extend(overlay);
            merged
        }
        None => overlay,
    }
}

/// Parse one TOML catalog document: flat `"domain.name" = "text"` pairs.
fn parse_catalog(text: &str) -> Result<HashMap<String, String>, String> {
    let table: toml::Table = toml::from_str(text).map_err(|err| err.to_string())?;
    let mut messages = HashMap::with_capacity(table.len());
    for (key, value) in table {
        match value {
            toml::Value::String(message) => {
                messages.insert(key, message);
            }
            other => {
                return Err(format!("value of key {key:?} is not a string: {other}"));
            }
        }
    }
    Ok(messages)
}

/// The UI language of one request: a code plus the catalog it resolves to.
/// Cloning is cheap (the catalog is shared).
#[derive(Clone)]
pub struct Lang {
    code: String,
    messages: Arc<HashMap<String, String>>,
}

impl Lang {
    /// Language code for the `<html lang>` attribute and cookies.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Translate a message key. Unknown keys render as the key itself, so
    /// a missing translation is visible instead of blank. The result borrows
    /// from the catalog (via `self`) or from `key`, hence the shared
    /// lifetime.
    pub fn t<'a>(&'a self, key: &'a str) -> &'a str {
        self.messages.get(key).map(String::as_str).unwrap_or(key)
    }

    /// Translate a message key and substitute positional arguments `{0}`,
    /// `{1}`… Used for dynamic validation errors produced outside the admin
    /// layer (pipeline, fetcher): they carry a catalog key plus arguments
    /// instead of pre-rendered text. A missing catalog entry renders as the
    /// key itself (like [`Lang::t`]), with the arguments substituted in.
    pub fn t_args(&self, key: &str, args: &[String]) -> String {
        let indexed: Vec<(String, &str)> = args
            .iter()
            .enumerate()
            .map(|(idx, arg)| (idx.to_string(), arg.as_str()))
            .collect();
        self.substitute(self.t(key), &indexed)
    }

    /// Translate a message key and substitute named arguments `{name}`,
    /// `{path}`… translators can address by role instead of by index.
    /// Unknown names leave their `{…}` placeholder visible. Used by
    /// templates where the rendered phrase carries a single contextual
    /// argument (e.g. the file path on the settings screens); positional
    /// `t_args` is the right tool when the phrase lists several values.
    pub fn t_named(&self, key: &str, args: &[(&str, String)]) -> String {
        let named: Vec<(String, &str)> = args
            .iter()
            .map(|(name, value)| ((*name).to_string(), value.as_str()))
            .collect();
        self.substitute(self.t(key), &named)
    }

    /// One-pass substitution over `template`: every `{name}` placeholder
    /// is replaced by its argument at the moment it is met, an unknown
    /// name (and an unclosed brace) is copied through verbatim. One pass
    /// over the original template is the whole contract: an argument that
    /// itself contains `{…}` is inserted literally and never re-scanned,
    /// which a sequential `String::replace` cascade could not guarantee.
    fn substitute(&self, template: &str, args: &[(String, &str)]) -> String {
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let tail = &rest[open..];
            match tail[1..].find('}') {
                Some(close) => {
                    let name = &tail[1..1 + close];
                    match args.iter().find(|(key, _)| key == name) {
                        Some((_, value)) => out.push_str(value),
                        None => out.push_str(&tail[..close + 2]),
                    }
                    rest = &tail[close + 2..];
                }
                // No closing brace: the rest is not a placeholder
                None => {
                    out.push_str(tail);
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// `Set-Cookie` header value persisting the language choice (shared
/// builder in `super`, the one source of the attributes and the lifetime).
pub fn lang_cookie(code: &str) -> String {
    super::preference_cookie(LANG_COOKIE, code)
}

/// Language switch: persists the choice in the `fumox_lang` cookie and
/// redirects back to `next` (validated by [`crate::admin::admin_next`],
/// admin-surface paths only, no open redirect). Endpoint:
/// `/admin/set-lang`, an authenticated POST under the auth+CSRF nest (see
/// the route group in `crate::admin::router`). The login screen has no
/// session yet and switches through `?lang=` on the login form instead
/// (`auth::login_form`).
pub async fn set_lang(
    State(state): State<AdminState>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    let lang = params
        .get("lang")
        .map(|value| state.locales.resolve(value))
        .unwrap_or_else(|| state.locales.default_lang());
    let next = super::admin_next(&params);
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, lang_cookie(lang.code())),
            (header::LOCATION, next),
        ],
    )
        .into_response()
}

/// Add the shared template helpers to a template struct that carries a
/// `lang: Lang` field. The result borrows from the struct, which owns
/// (via `Arc`) the catalog. `allow` silences per-template unused-helper
/// warnings: which helpers a template actually calls is only known to
/// askama.
///
/// The macro covers the translation helpers only. The presentation helpers
/// (status labels, proxy names, timestamps) live in
/// [`crate::admin::presentation`] and are wired into the same structs by
/// [`crate::admin::presentation::impl_presentation`], which this macro
/// invokes.
///
/// Form templates that additionally carry an `errors: Vec<(String, String)>`
/// field use the `impl_i18n!(Type, errors)` form, which adds `error_for`
/// for the per-field validation messages and the ARIA attributes that
/// bind a message to its control.
macro_rules! impl_i18n {
    ($ty:ty, errors) => {
        impl_i18n!($ty);
        impl $ty {
            /// First error message attached to a form field, if any.
            #[allow(dead_code)]
            fn error_for(&self, field: &str) -> Option<&str> {
                self.errors
                    .iter()
                    .find(|(f, _)| f == field)
                    .map(|(_, m)| m.as_str())
            }

            /// The ARIA attributes of a control whose field carries a
            /// validation error: the message is referenced by id and the
            /// control is marked invalid. Empty for a field without an
            /// error, so a form that validated carries no ARIA noise.
            ///
            /// The field name is a literal of the template, never user
            /// input, so the result is safe to render as raw markup.
            #[allow(dead_code)]
            fn error_attrs(&self, field: &str) -> String {
                if self.error_for(field).is_some() {
                    format!(" aria-describedby=\"err-{field}\" aria-invalid=\"true\"")
                } else {
                    String::new()
                }
            }

            /// The ARIA attributes of a group of controls (a fieldset of
            /// checkboxes): the message is referenced by id, but the group
            /// as a whole is not marked invalid, since the offending
            /// control inside it is not known.
            #[allow(dead_code)]
            fn describedby(&self, field: &str) -> String {
                if self.error_for(field).is_some() {
                    format!(" aria-describedby=\"err-{field}\"")
                } else {
                    String::new()
                }
            }
        }
    };
    ($ty:ty) => {
        impl $ty {
            #[allow(dead_code)]
            fn t<'a>(&'a self, key: &'a str) -> &'a str {
                self.lang.t(key)
            }
            #[allow(dead_code)]
            fn t_args(&self, key: &str, args: &[String]) -> String {
                self.lang.t_args(key, args)
            }
            #[allow(dead_code)]
            fn t_named(&self, key: &str, args: &[(&str, String)]) -> String {
                self.lang.t_named(key, args)
            }
            #[allow(dead_code)]
            fn lang_code(&self) -> &str {
                self.lang.code()
            }
        }
        crate::admin::presentation::impl_presentation!($ty);
    };
}
pub(crate) use impl_i18n;

#[cfg(test)]
mod tests {
    use super::*;

    /// The embedded catalogs are the migration reference: both languages
    /// must carry exactly the same keys.
    fn embedded_catalogs() -> Vec<(String, HashMap<String, String>)> {
        EMBEDDED_LOCALES
            .iter()
            .map(|(code, text)| {
                (
                    (*code).to_string(),
                    parse_catalog(text).expect("embedded catalog parses"),
                )
            })
            .collect()
    }

    /// The `{…}` placeholder names of one message, in order of
    /// appearance, with repeats. Same scanning rules as
    /// [`Lang::substitute`]: a brace without its closing twin is not a
    /// placeholder and everything after it is copied through.
    fn placeholders(template: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            let tail = &rest[open..];
            match tail[1..].find('}') {
                Some(close) => {
                    names.push(tail[1..1 + close].to_string());
                    rest = &tail[close + 2..];
                }
                None => break,
            }
        }
        names
    }

    #[test]
    fn embedded_catalogs_parse_and_share_the_same_keys() {
        let catalogs = embedded_catalogs();
        assert!(!catalogs.is_empty());
        let (first_code, first) = &catalogs[0];
        assert!(!first.is_empty(), "catalog {first_code} is empty");
        for (code, catalog) in &catalogs[1..] {
            assert_eq!(
                first.len(),
                catalog.len(),
                "key count differs between {} and {code}",
                first_code
            );
            for key in first.keys() {
                assert!(catalog.contains_key(key), "key {key} missing in {code}");
            }
        }
        // Every language describes itself for the switcher
        for (code, catalog) in &catalogs {
            assert!(
                catalog.contains_key(LANG_NAME_KEY),
                "lang.name missing in {code}"
            );
        }
        // The probe banner's recommendation labels and the idle factor
        // are resolved through the catalog, so every one of them must
        // exist in both languages and actually be translated (an
        // unresolved key echoes itself)
        for key in [
            "probe.rec_sample_size",
            "probe.rec_cycle_interval_secs",
            "probe.rec_concurrency",
            "probe.factor_all_idle",
        ] {
            for (code, catalog) in &catalogs {
                let text = catalog
                    .get(key)
                    .unwrap_or_else(|| panic!("{key} missing in {code}"));
                assert_ne!(text, key, "{key} is untranslated in {code}");
            }
        }
        // The same for the keys the Rust side looks up by value: a status
        // badge renders through them
        for key in rust_side_keys() {
            for (code, catalog) in &catalogs {
                let text = catalog
                    .get(key)
                    .unwrap_or_else(|| panic!("{key} missing in {code}"));
                assert_ne!(text, key, "{key} is untranslated in {code}");
            }
        }
        // The en/ru pair must also agree on the placeholder names of
        // every key, repeats included: a translation that drops,
        // renames or duplicates a `{…}` renders the argument raw (or
        // binds it in the wrong spot). Sorted lists keep the comparison
        // order-insensitive while still counting repeated names
        let by_code = |code: &str| {
            &catalogs
                .iter()
                .find(|(c, _)| c == code)
                .unwrap_or_else(|| panic!("embedded {code} catalog"))
                .1
        };
        let (en, ru) = (by_code("en"), by_code("ru"));
        for (key, en_text) in en {
            let mut en_names = placeholders(en_text);
            let mut ru_names =
                placeholders(ru.get(key).unwrap_or_else(|| panic!("{key} missing in ru")));
            en_names.sort();
            ru_names.sort();
            assert_eq!(
                en_names, ru_names,
                "placeholder mismatch for {key} between en and ru"
            );
        }
    }

    #[test]
    fn parse_rejects_non_string_values() {
        assert!(parse_catalog(r#""a" = 1"#).is_err());
        assert!(parse_catalog(r#"[section]"#).is_err());
        assert!(parse_catalog(r#""a" = "текст""#).is_ok());
    }

    #[test]
    fn resolve_falls_back_to_the_default_language() {
        let locales = Locales::load(Path::new("/nonexistent-locales-dir"));
        assert_eq!(locales.default_lang().code(), "ru");
        assert_eq!(locales.resolve("en").code(), "en");
        assert_eq!(locales.resolve("EN").code(), "en");
        assert_eq!(locales.resolve("fr").code(), "ru");
        assert_eq!(locales.resolve("").code(), "ru");
        // Translation follows the resolved catalog
        assert_eq!(locales.resolve("en").t("nav.dashboard"), "Dashboard");
        assert_eq!(locales.resolve("fr").t("nav.dashboard"), "Обзор");
        // Unknown keys echo themselves
        assert_eq!(locales.resolve("en").t("no.such.key"), "no.such.key");
    }

    #[test]
    fn t_args_substitutes_positional_arguments() {
        // The substitution contract is pinned on a synthetic catalog
        // (same pattern as `disk_files_add_and_override_languages`), so
        // the test does not move whenever a shipped phrase is reworded
        let dir = std::env::temp_dir().join(format!(
            "fumox-locales-args-{}",
            fumox_core::models::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("zz.toml"),
            "\"test.pos\" = \"A {0} B {1} C\"\n\"test.open\" = \"A {0 B\"\n",
        )
        .unwrap();
        let locales = Locales::load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        let zz = locales.resolve("zz");

        assert_eq!(
            zz.t_args("test.pos", &["one".to_string(), "two".to_string()]),
            "A one B two C"
        );
        // A placeholder without its argument stays visible
        assert_eq!(zz.t_args("test.pos", &["one".to_string()]), "A one B {1} C");
        // An argument that itself carries a placeholder is inserted
        // verbatim: the single-pass substitution never re-scans an
        // inserted value
        assert_eq!(
            zz.t_args("test.pos", &["{1}".to_string(), "two".to_string()]),
            "A {1} B two C"
        );
        // An unclosed brace is copied through, not swallowed
        assert_eq!(zz.t_args("test.open", &["one".to_string()]), "A {0 B");
        // Unknown keys echo themselves, arguments still substituted
        assert_eq!(
            zz.t_args("no.such.key", &["one".to_string()]),
            "no.such.key"
        );

        // The shipped catalogs keep the keys the pipeline errors ride on:
        // presence and the placeholder count, not the wording
        for (code, catalog) in embedded_catalogs() {
            let text = catalog
                .get("pipeline.unknown_flag")
                .unwrap_or_else(|| panic!("pipeline.unknown_flag missing in {code}"));
            assert!(
                text.contains("{0}") && text.contains("{1}"),
                "pipeline.unknown_flag lost a placeholder in {code}: {text}"
            );
        }
    }

    #[test]
    fn pipeline_unknown_target_lists_asn_in_both_languages() {
        // The rendered text for an unknown drop target must include `asn`
        // in the allowed list, admins see the full picture from one
        // message (the pipeline tests pin the validator side, this pins
        // the copy). Rendered through `t_args` exactly as the runtime
        // error path does
        let locales = Locales::load(Path::new("/nonexistent-locales-dir"));
        for code in ["en", "ru"] {
            let rendered = locales.resolve(code).t_args(
                "pipeline.unknown_target",
                &["drop[0]".to_string(), "foo".to_string()],
            );
            assert!(
                rendered.contains("asn"),
                "{code} locale must mention asn in allowed targets; got: {rendered:?}"
            );
        }
    }

    #[test]
    fn t_named_substitutes_named_arguments() {
        let locales = Locales::load(Path::new("/nonexistent-locales-dir"));
        let path: String = "/etc/fumox/app.toml".to_string();
        // The settings screens address the edited file by `{path}` so the
        // Russian and English copy can reorder around the value without
        // breaking the binding; a positional substitution would leave
        // `{path}` visible on the rendered page
        let args: Vec<(&str, String)> = vec![("path", path)];
        let en = locales.resolve("en").t_named("set.editing_path", &args);
        assert_eq!(en, "Editing: /etc/fumox/app.toml");
        // Missing arguments leave their placeholder visible, same contract
        // as `t_args`, so a missing translation or a refactor that drops a
        // placeholder is obvious instead of silently blank
        assert_eq!(
            locales.resolve("en").t_named("set.editing_path", &[]),
            "Editing: {path}"
        );
        // Unknown keys echo themselves, names still substituted
        assert_eq!(
            locales.resolve("en").t_named("no.such.key", &args),
            "no.such.key"
        );
    }

    #[test]
    fn disk_files_add_and_override_languages() {
        let dir = std::env::temp_dir().join(format!(
            "fumox-locales-test-{}",
            fumox_core::models::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A brand-new language appears without any rebuild
        std::fs::write(
            dir.join("de.toml"),
            "\"lang.name\" = \"Deutsch\"\n\"nav.dashboard\" = \"Armaturenbrett\"\n",
        )
        .unwrap();
        // A disk copy overrides the embedded catalog of the same code
        std::fs::write(dir.join("en.toml"), "\"nav.dashboard\" = \"Dashboard!\"\n").unwrap();
        // A malformed file is skipped, not fatal
        std::fs::write(dir.join("broken.toml"), "\"oops\" = ").unwrap();

        let locales = Locales::load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(locales.contains("de"));
        assert!(locales.contains("ru"));
        assert!(locales.contains("en"));
        assert!(!locales.contains("broken"));
        assert_eq!(locales.resolve("de").t("nav.dashboard"), "Armaturenbrett");
        // The disk file wins for the key it defines…
        assert_eq!(locales.resolve("en").t("nav.dashboard"), "Dashboard!");
        // …and the keys it leaves out keep the embedded text: the merge is
        // per key, so a partial file does not empty the language
        assert_eq!(locales.resolve("en").t("nav.logout"), "Log out");
        // A language the binary does not ship is the file alone
        assert_eq!(locales.resolve("de").t("nav.logout"), "nav.logout");
        // Switcher labels come from each catalog's lang.name
        let choices = locales.choices();
        assert!(choices.contains(&("de".to_string(), "Deutsch".to_string())));
        assert!(choices.contains(&("ru".to_string(), "Русский".to_string())));
    }

    /// A file whose stem is not a usable language code is skipped with a
    /// warning: the code rides into the switcher links and the cookie, so
    /// `..toml` or `de fr.toml` must not add a "language".
    #[test]
    fn locale_files_with_invalid_codes_are_skipped() {
        let dir = std::env::temp_dir().join(format!(
            "fumox-locales-code-{}",
            fumox_core::models::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("..toml"), "\"lang.name\" = \"DotDot\"\n").unwrap();
        std::fs::write(dir.join("de fr.toml"), "\"lang.name\" = \"X\"\n").unwrap();
        std::fs::write(dir.join("ok-code.toml"), "\"lang.name\" = \"OK\"\n").unwrap();

        let locales = Locales::load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(!locales.contains("."));
        assert!(!locales.contains("de fr"));
        // A code within the accepted alphabet still loads
        assert!(locales.contains("ok-code"));
    }

    #[test]
    fn lang_cookie_reading_and_writing() {
        let locales = Locales::load(Path::new("/nonexistent-locales-dir"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "other=1; fumox_lang=en; third=x".parse().unwrap(),
        );
        assert_eq!(locales.lang_from_headers(&headers).code(), "en");
        assert_eq!(locales.lang_from_headers(&HeaderMap::new()).code(), "ru");

        // The language may arrive in its own `Cookie` header, not only in
        // a shared one: every header is scanned
        let mut split = HeaderMap::new();
        split.append(header::COOKIE, "other=1".parse().unwrap());
        split.append(header::COOKIE, "fumox_lang=en".parse().unwrap());
        assert_eq!(locales.lang_from_headers(&split).code(), "en");

        // A quoted-string value reads as the bare code
        let mut quoted = HeaderMap::new();
        quoted.insert(header::COOKIE, "fumox_lang=\"en\"".parse().unwrap());
        assert_eq!(locales.lang_from_headers(&quoted).code(), "en");

        let cookie = lang_cookie("en");
        assert!(cookie.starts_with("fumox_lang=en;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("Max-Age=31536000"));
    }

    /// Every key referenced by a template must exist in every embedded
    /// catalog, so a typo surfaces in CI instead of rendering as a raw key.
    ///
    /// The keys the Rust side assembles at runtime (a status label built
    /// from a value) are invisible to the template scan: they are listed
    /// in [`crate::admin::presentation::STATUS_KEYS`] and checked here.
    #[test]
    fn every_template_key_exists_in_the_catalog() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let catalogs = embedded_catalogs();
        let mut missing: Vec<String> = Vec::new();
        visit_templates(&dir, &catalogs, &mut missing);
        for key in rust_side_keys() {
            for (code, catalog) in &catalogs {
                if !catalog.contains_key(key) {
                    missing.push(format!("{key} ({code})"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "unknown i18n keys in templates: {missing:?}"
        );
    }

    /// The keys the Rust code looks up by value rather than by a literal
    /// argument: the status labels of the proxy badges and the error-class
    /// labels of the fetch journal.
    fn rust_side_keys() -> Vec<&'static str> {
        crate::admin::presentation::STATUS_KEYS
            .iter()
            .map(|(_, key)| *key)
            .chain(
                crate::admin::presentation::ERROR_CLASS_KEYS
                    .iter()
                    .map(|(_, key)| *key),
            )
            .chain(std::iter::once(
                crate::admin::presentation::UNKNOWN_STATUS_KEY,
            ))
            .chain(std::iter::once(
                crate::admin::presentation::UNKNOWN_ERROR_CLASS_KEY,
            ))
            .collect()
    }

    /// The same check for the keys the Rust code resolves itself
    /// (`lang.t("…")`): a typo in a toast or a validation message is
    /// invisible to the template scan, and the key echoes itself on the
    /// screen.
    #[test]
    fn every_rust_side_key_exists_in_the_catalog() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let catalogs = embedded_catalogs();
        let mut missing: Vec<String> = Vec::new();
        let found = visit_rust_sources(&dir, &catalogs, &mut missing);
        assert!(
            missing.is_empty(),
            "unknown i18n keys in the Rust sources: {missing:?}"
        );
        // A scan that matches nothing would pass forever: the sources
        // hold well over a hundred key lookups
        assert!(
            found > 100,
            "the Rust scan found {found} keys, the regex no longer fits the sources"
        );
    }

    /// The scan must also be able to fail on its own terms: with the real
    /// templates and the real catalogs both in the green state, a filter
    /// that silently matches nothing would leave the guard above passing
    /// forever. Here a key a template resolves is removed from one catalog
    /// and must be reported, for each of the three helpers.
    #[test]
    fn template_key_scan_reports_keys_absent_from_a_catalog() {
        let template = concat!(
            r#"{{ self.t("nav.dashboard") }}"#,
            r#"{{ self.t_args("probe.recs_head", &[]) }}"#,
            r#"{{ self.t_named("set.editing_path", &[]) }}"#,
            // Spaces around the argument and a key with a dash and an
            // uppercase letter: the scan has to see both
            r#"{{ self.t( "probe.rec-Sample" ) }}"#,
        );
        let keys: Vec<String> = TEMPLATE_KEY_RE
            .captures_iter(template)
            .map(|caps| caps[1].to_string())
            .collect();
        assert_eq!(
            keys,
            [
                "nav.dashboard",
                "probe.recs_head",
                "set.editing_path",
                "probe.rec-Sample"
            ]
        );

        let full: HashMap<String, String> =
            keys.iter().map(|key| (key.clone(), key.clone())).collect();
        let catalogs = vec![
            ("en".to_string(), full.clone()),
            ("ru".to_string(), full.clone()),
        ];
        assert!(
            missing_keys(template, &catalogs).is_empty(),
            "a fully translated key must not be reported"
        );

        for absent in &keys {
            let mut trimmed = full.clone();
            trimmed.remove(absent);
            let one_short = vec![
                ("en".to_string(), full.clone()),
                ("ru".to_string(), trimmed),
            ];
            assert_eq!(
                missing_keys(template, &one_short),
                vec![format!("{absent} (ru)")],
                "a key used in a template but missing from one catalog must be reported"
            );
        }
    }

    /// Key references in one template source that no catalog defines,
    /// as `"<key> (<language>)"`.
    fn missing_keys(text: &str, catalogs: &[(String, HashMap<String, String>)]) -> Vec<String> {
        let mut missing = Vec::new();
        for captures in TEMPLATE_KEY_RE.captures_iter(text) {
            let key = &captures[1];
            for (code, catalog) in catalogs {
                if !catalog.contains_key(key) {
                    missing.push(format!("{key} ({code})"));
                }
            }
        }
        missing
    }

    fn visit_templates(
        dir: &std::path::Path,
        catalogs: &[(String, HashMap<String, String>)],
        missing: &mut Vec<String>,
    ) {
        for entry in std::fs::read_dir(dir).expect("templates dir readable") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                visit_templates(&path, catalogs, missing);
            } else if path.extension().is_some_and(|ext| ext == "html") {
                let text = std::fs::read_to_string(&path).expect("template readable");
                missing.extend(
                    missing_keys(&text, catalogs)
                        .into_iter()
                        .map(|entry| format!("{}: {entry}", path.display())),
                );
            }
        }
    }

    /// The Rust sources, with their test modules cut off: a test may use a
    /// throwaway key on purpose, and the shipped code must not. Returns
    /// the number of key lookups the scan saw.
    fn visit_rust_sources(
        dir: &std::path::Path,
        catalogs: &[(String, HashMap<String, String>)],
        missing: &mut Vec<String>,
    ) -> usize {
        let mut found = 0;
        for entry in std::fs::read_dir(dir).expect("src dir readable") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                found += visit_rust_sources(&path, catalogs, missing);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("source readable");
                let text = without_test_module(&text);
                found += TEMPLATE_KEY_RE.captures_iter(text).count();
                missing.extend(
                    missing_keys(text, catalogs)
                        .into_iter()
                        .map(|entry| format!("{}: {entry}", path.display())),
                );
            }
        }
        found
    }

    /// The part of a source file that ships: everything before its
    /// `#[cfg(test)] mod …` block.
    fn without_test_module(text: &str) -> &str {
        match text.find("\n#[cfg(test)]\nmod ") {
            Some(idx) => &text[..idx],
            None => text,
        }
    }

    /// The `\b` is load-bearing: without it any helper whose name ends in `t`
    /// (`self.range_text("…")`) is read as a catalog lookup for the wrong key.
    ///
    /// The character class covers the characters a key may hold (a dot
    /// separates the domains, a dash and an uppercase letter are allowed so
    /// a hand-written key is not silently skipped), and the spaces between
    /// the parenthesis and the argument keep a call written as
    /// `t( "key" )` in the scan. The scan stops at the closing quote: the
    /// helpers that take arguments (`t_args`, `t_named`) carry a comma
    /// there, not a parenthesis.
    static TEMPLATE_KEY_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"\b(?:t_args|t_named|t)\(\s*"([a-zA-Z0-9_.\-]+)""#)
            .expect("valid regex")
    });

    /// A form template as the macro consumers shape them: `lang` plus an
    /// `errors` field, exercising both macro arms.
    struct FakeFormTemplate {
        lang: Lang,
        errors: Vec<(String, String)>,
    }

    impl_i18n!(FakeFormTemplate, errors);

    /// The timestamp and per-field-error helpers live in the macro, so a
    /// change to one of them reaches every template at once.
    #[test]
    fn macro_helpers_render_timestamps_and_field_errors() {
        let locales = Locales::load(Path::new("/nonexistent-locales-dir"));
        let template = FakeFormTemplate {
            lang: locales.resolve("en"),
            errors: vec![("name".into(), "required".into())],
        };

        assert_eq!(
            template.ts(&1_700_000_000),
            "<time class=\"ts\" datetime=\"2023-11-14T22:13:20Z\">2023-11-14 22:13:20</time>"
        );
        assert_eq!(template.opt_ts(&None), "–");
        assert_eq!(
            template.opt_ts(&Some(1_700_000_000)),
            template.ts(&1_700_000_000)
        );
        assert_eq!(template.error_for("name"), Some("required"));
        assert_eq!(template.error_for("missing"), None);
    }

    /// Capture log lines at `max` level and above into a shared buffer, the
    /// same pattern the other log-capturing test modules use.
    fn capture_logs(
        max: tracing::Level,
    ) -> (
        std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        tracing::subscriber::DefaultGuard,
    ) {
        let (make_writer, captured) = fumox_core::logging::capture::captured_writer();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(max)
            .with_writer(make_writer)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        crate::test_support::stabilize_callsite_interests();
        tracing::callsite::rebuild_interest_cache();
        (captured, guard)
    }

    /// The read error of the locales directory is attributed to its source:
    /// a missing directory is the expected informational notice, while a
    /// directory that exists but cannot be read (here a regular file
    /// standing in its place) is a warning. Both leave the embedded
    /// catalogs untouched.
    #[test]
    fn missing_and_unreadable_locales_dirs_log_distinct_diagnostics() {
        let (captured, _guard) = capture_logs(tracing::Level::INFO);

        let missing = std::env::temp_dir().join(format!(
            "fumox-locales-missing-{}",
            fumox_core::models::new_id()
        ));
        let locales = Locales::load(&missing);
        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("locales directory not found"),
            "a missing dir must log the informational notice: {logs}"
        );
        assert!(
            !logs.contains("locales directory unreadable"),
            "a missing dir must not be reported as unreadable: {logs}"
        );
        assert_eq!(locales.resolve("en").t("nav.dashboard"), "Dashboard");

        captured.lock().unwrap().clear();
        let file = std::env::temp_dir().join(format!(
            "fumox-locales-file-{}",
            fumox_core::models::new_id()
        ));
        std::fs::write(&file, b"not a directory").unwrap();
        let locales = Locales::load(&file);
        std::fs::remove_file(&file).unwrap();
        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("locales directory unreadable"),
            "an unreadable dir must log the warning: {logs}"
        );
        assert!(
            !logs.contains("locales directory not found"),
            "an unreadable dir must not be reported as missing: {logs}"
        );
        assert_eq!(locales.resolve("en").t("nav.dashboard"), "Dashboard");
    }
}
