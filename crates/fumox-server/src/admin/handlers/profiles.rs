//! Profile screens: list, create/edit form with source composition, card
//! with dedup stats and an in-process output preview, toggle / delete
//! actions.

use super::{
    FormError, action_response, caps, flash_redirect, is_htmx, mask_secret, not_found,
    pipeline_from_form, row_error_response, server_error, sources::is_checkbox_on,
    validate_countries, validate_name, validate_slug, validate_token,
};
use crate::admin::AdminState;
use crate::admin::i18n::{Lang, impl_i18n};
use crate::admin::pipeline_editor::{widget_from_posted, widget_from_stored};
use crate::admin::render_html;
use crate::admin::theme::{self, Theme};
use askama::Template;
use axum::extract::{ConnectInfo, Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use fumox_core::models::{OutputFormat, Profile, new_id, now_ts};
use fumox_core::repo::{profiles, sources};
use std::net::SocketAddr;
use std::str::FromStr;

/// Preview length on the profile card.
const PREVIEW_LINES: usize = 50;

/// The placeholder the token field shows for a stored token.
///
/// The token is stored as a hash, so there is nothing to mask: the field
/// shows a fixed stand-in, and an unchanged stand-in means "keep the
/// stored token". A row written before hashing still holds the token in
/// plain text, and its mask is what the form shows.
const TOKEN_PLACEHOLDER: &str = "••••••";

/// The value the token field of the form carries: a stand-in for a
/// stored token, empty when the profile has none.
pub(super) fn token_placeholder(stored: Option<&str>) -> String {
    match stored {
        None => String::new(),
        Some(value) if fumox_core::token::is_hashed(value) => TOKEN_PLACEHOLDER.to_string(),
        Some(value) => mask_secret(value),
    }
}
/// Whether the token field carries a placeholder rather than a value the
/// operator typed: the fixed stand-in of a hashed token, or the mask of a
/// legacy plain-text one. A typed token never contains a mask character
/// (the charset check refuses them), so the two cannot be confused.
fn is_token_placeholder(value: &str) -> bool {
    value == TOKEN_PLACEHOLDER || value == "••••" || value.ends_with("…••••")
}

#[derive(Template)]
#[template(path = "profiles/list.html")]
struct ProfilesListTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    rows: Vec<profiles::ProfileListRow>,
}

impl_i18n!(ProfilesListTemplate);

impl ProfilesListTemplate {
    /// Human-readable name of the row's output format: the list renders
    /// the localized label, the machine name stays in the `title` of the
    /// cell (profiles/list.html). A value outside the schema falls back
    /// to the machine name.
    #[allow(dead_code)]
    fn format_label(&self, machine: &str) -> String {
        match machine {
            "base64" => self.lang.t("prof.format_base64"),
            "clash" => self.lang.t("prof.format_clash"),
            "sing_box" => self.lang.t("prof.format_sing_box"),
            "uri_list" => self.lang.t("prof.format_uri_list"),
            other => return other.to_string(),
        }
        .to_string()
    }

    /// The `title` of the format cell: the machine name plus the
    /// one-line content description of the format from the catalog, so
    /// the tooltip names the stored value and what the output is.
    #[allow(dead_code)]
    fn format_title(&self, machine: &str) -> String {
        let hint = match machine {
            "base64" => self.lang.t("prof.format_base64_hint"),
            "clash" => self.lang.t("prof.format_clash_hint"),
            "sing_box" => self.lang.t("prof.format_sing_box_hint"),
            "uri_list" => self.lang.t("prof.format_uri_list_hint"),
            other => return other.to_string(),
        };
        format!("{machine}: {hint}")
    }
}

pub async fn profiles_list(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let rows: Vec<profiles::ProfileListRow> = match profiles::list_with_counts(&state.pool).await {
        Ok(rows) => rows,
        Err(err) => return server_error(&state, &headers, "profiles.list", &err),
    };
    render_html(
        lang.clone(),
        "profiles/list.html",
        &ProfilesListTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "profiles",
            csrf: state.csrf_for(&headers),
            rows,
        },
        StatusCode::OK,
    )
}

/// Display/edit values of the profile form (all as strings, as typed). The
/// pipeline is carried by the widget HTML, not by these values.
#[derive(Debug, Clone, Default)]
struct ProfileFormValues {
    name: String,
    slug: String,
    access_token: String,
    output_format: String,
    countries: String,
    enabled: bool,
}

/// One output-format option of the select.
#[derive(Debug, Clone)]
struct FormatOption {
    value: String,
    label: String,
    available: bool,
    selected: bool,
}

/// One source row of the composition checklist.
#[derive(Debug, Clone)]
struct SourcePick {
    id: String,
    name: String,
    enabled: bool,
    checked: bool,
    position: i64,
}

#[derive(Template)]
#[template(path = "profiles/form.html")]
struct ProfileFormTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    form_id: Option<String>,
    action: String,
    values: ProfileFormValues,
    errors: Vec<(String, String)>,
    formats: Vec<FormatOption>,
    source_picks: Vec<SourcePick>,
    token_masked_note: bool,
    /// The edited row already carries a slug: the slug is part of the
    /// public link, so the form says what a change costs.
    slug_warning: bool,
    /// Pipeline widget HTML (builder ⇄ raw): the profile
    /// flavor with tri-state section controls (inherit / defaults / set).
    widget_html: String,
}

impl_i18n!(ProfileFormTemplate, errors);

fn format_options(selected: &str, lang: &Lang) -> Vec<FormatOption> {
    vec![
        FormatOption {
            value: "uri_list".into(),
            label: lang.t("prof.format_uri_list").into(),
            available: true,
            selected: selected == "uri_list" || selected.is_empty(),
        },
        FormatOption {
            value: "base64".into(),
            label: lang.t("prof.format_base64").into(),
            available: true,
            selected: selected == "base64",
        },
        FormatOption {
            value: "clash".into(),
            label: lang.t("prof.format_clash").into(),
            available: true,
            selected: selected == "clash",
        },
        FormatOption {
            value: "sing_box".into(),
            label: lang.t("prof.format_sing_box").into(),
            available: true,
            selected: selected == "sing_box",
        },
    ]
}

/// Composition checklist rows: every source with its current selection and
/// position for this profile.
async fn source_picks(
    state: &AdminState,
    composition: &[(String, i64)],
) -> Result<Vec<SourcePick>, fumox_core::Error> {
    let all = sources::list(&state.pool, false).await?;
    Ok(all
        .into_iter()
        .map(|source| {
            let position = composition
                .iter()
                .find(|(id, _)| *id == source.id)
                .map(|(_, pos)| *pos);
            SourcePick {
                id: source.id.clone(),
                name: source.name.clone(),
                enabled: source.enabled,
                checked: position.is_some(),
                position: position.unwrap_or(0),
            }
        })
        .collect())
}

pub async fn profile_form(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let picks = match source_picks(&state, &[]).await {
        Ok(picks) => picks,
        Err(err) => return server_error(&state, &headers, "profiles.form_data", &err),
    };
    let formats = format_options("uri_list", &lang);
    render_html(
        lang.clone(),
        "profiles/form.html",
        &ProfileFormTemplate {
            lang: lang.clone(),
            langs: state.locales.choices().to_vec(),
            theme,
            active: "profiles",
            csrf: state.csrf_for(&headers),
            form_id: None,
            action: "/admin/profiles/new".into(),
            values: ProfileFormValues {
                enabled: true,
                output_format: "uri_list".into(),
                ..Default::default()
            },
            errors: Vec::new(),
            formats,
            source_picks: picks,
            token_masked_note: false,
            // New profile: nothing stored yet, so no slug can be broken
            slug_warning: false,
            // New profile: nothing stored yet, an empty builder widget
            widget_html: widget_from_stored(
                lang,
                &state.csrf_for(&headers),
                None,
                String::new(),
                true,
            ),
        },
        StatusCode::OK,
    )
}

pub async fn profile_edit_form(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let profile = match profiles::get(&state.pool, &id).await {
        Ok(Some(profile)) => profile,
        Ok(None) => return not_found(lang, "err.profile_not_found"),
        Err(err) => return server_error(&state, &headers, "profiles.edit_row", &err),
    };
    let composition = match profiles::get_sources(&state.pool, &id).await {
        Ok(composition) => composition,
        Err(err) => return server_error(&state, &headers, "profiles.edit_row", &err),
    };
    let picks = match source_picks(&state, &composition).await {
        Ok(picks) => picks,
        Err(err) => return server_error(&state, &headers, "profiles.edit_row", &err),
    };
    let format = profile.output_format.as_str().to_string();
    let raw_value = profile
        .pipeline
        .as_ref()
        .map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
        .unwrap_or_default();
    let widget_html = widget_from_stored(
        lang.clone(),
        &state.csrf_for(&headers),
        profile.pipeline.as_ref(),
        raw_value,
        true,
    );
    let values = ProfileFormValues {
        name: profile.name.clone(),
        slug: profile.slug.clone().unwrap_or_default(),
        access_token: token_placeholder(profile.access_token.as_deref()),
        output_format: format.clone(),
        countries: profile.countries.join(", "),
        enabled: profile.enabled,
    };
    let formats = format_options(&format, &lang);
    render_html(
        lang.clone(),
        "profiles/form.html",
        &ProfileFormTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "profiles",
            csrf: state.csrf_for(&headers),
            form_id: Some(profile.id.clone()),
            action: format!("/admin/profiles/{}/edit", profile.id),
            values,
            errors: Vec::new(),
            formats,
            source_picks: picks,
            token_masked_note: profile.access_token.is_some(),
            // The stored slug is part of the public link: a change breaks
            // the links the subscribers hold, so the form says so before
            // the operator types
            slug_warning: profile.slug.is_some(),
            widget_html,
        },
        StatusCode::OK,
    )
}

/// The last value of one form field, trimmed.
///
/// The contract is last-wins: browsers append repeated fields in
/// document order, so when a stale earlier field and the fresh one
/// disagree, the fresh (last) one is what the operator meant — the same
/// rule the pipeline widget and the `FormMap` comment spell out. An
/// absent field comes back empty, never an error.
fn form_get(form: &[(String, String)], key: &str) -> String {
    form.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

/// Parse the submitted composition: checked `sources` fields ordered by
/// their `pos_{id}` numbers (ties keep the checkbox order), normalized to
/// dense 0-based positions.
fn composition_from_form(form: &[(String, String)]) -> Vec<(String, i64)> {
    let selected: Vec<String> = form
        .iter()
        .filter(|(k, _)| k == "sources")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    let mut ordered: Vec<(i64, usize, String)> = selected
        .iter()
        .enumerate()
        .map(|(index, id)| {
            let position = form_get(form, &format!("pos_{id}"))
                .parse::<i64>()
                .ok()
                .unwrap_or(index as i64);
            (position, index, id.clone())
        })
        .collect();
    ordered.sort_by_key(|(position, index, _)| (*position, *index));
    // Deduplicate defensively, then normalize positions
    let mut seen = std::collections::HashSet::new();
    ordered
        .into_iter()
        .filter(|(_, _, id)| seen.insert(id.clone()))
        .enumerate()
        .map(|(index, (_, _, id))| (id, index as i64))
        .collect()
}

/// The profile assembled from the form, plus the slug the row carried
/// before the save.
///
/// The saved slug is what makes a slug change visible: a non-empty slug
/// that the form replaces breaks the `/sub/{slug}` link the subscribers
/// hold, so the operator has to be warned about it.
#[derive(Debug)]
struct BuiltProfile {
    profile: Profile,
    saved_slug: Option<String>,
}

impl std::ops::Deref for BuiltProfile {
    type Target = Profile;

    fn deref(&self) -> &Profile {
        &self.profile
    }
}

/// Whether the save replaces a non-empty slug with a different one.
///
/// A profile without a slug has no link to break, and a slug that stays
/// the same breaks nothing.
fn slug_changed(saved: Option<&str>, submitted: Option<&str>) -> bool {
    match saved {
        Some(old) if !old.is_empty() => Some(old) != submitted,
        _ => false,
    }
}

/// The stored row behind an edit: read once for the token mask, the
/// preserved flags and the saved slug. A missing row or a failed read is
/// a server-side failure, not a form error.
async fn stored_profile_row(
    state: &AdminState,
    existing_id: Option<&str>,
) -> Result<Option<Profile>, FormError> {
    match existing_id {
        Some(id) => match profiles::get(&state.pool, id).await {
            Ok(Some(profile)) => Ok(Some(profile)),
            Ok(None) => Err(FormError::Server(fumox_core::Error::NotFound(format!(
                "profile {id}"
            )))),
            Err(err) => Err(FormError::Server(err)),
        },
        None => Ok(None),
    }
}

/// The token the save keeps: an unchanged placeholder keeps the stored
/// token, an empty field clears it, anything else is a token the operator
/// typed. A typed token is held to the format and the cap; the failures
/// land on the `access_token` field.
fn resolve_access_token(
    stored_token: Option<&str>,
    token_raw: &str,
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
) -> Option<String> {
    let unchanged = stored_token.is_some() && token_raw == token_placeholder(stored_token);
    let access_token = if unchanged {
        stored_token.map(str::to_string)
    } else if token_raw.is_empty() {
        None
    } else {
        Some(token_raw.to_string())
    };
    // Token format cap: the token guards a public
    // endpoint, so it is URL-safe and bounded like every other field
    if !unchanged && let Some(token) = access_token.as_ref() {
        // The same floor the import path applies (L-194): a token that
        // guards a public endpoint must not be guessable, so the form
        // does not accept a shorter one either
        if token.chars().count() < caps::TOKEN_MIN {
            errors.push((
                "access_token".into(),
                lang.t("val.token_too_short")
                    .replace("{}", &caps::TOKEN_MIN.to_string()),
            ));
        }
        if let Err(message) = validate_token(token, lang) {
            errors.push(("access_token".into(), message));
        }
    }
    access_token
}

/// The country allowlist of the form: comma-separated ISO 3166-1 alpha-2
/// codes; empty means no filtering. Validated per code, normalized to
/// uppercase; a refusal lands on the field as an error.
fn countries_from_form(
    form: &[(String, String)],
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
) -> Vec<String> {
    let codes: Vec<String> = form_get(form, "countries")
        .split(',')
        .map(|code| code.trim().to_string())
        .filter(|code| !code.is_empty())
        .collect();
    match validate_countries(&codes, lang) {
        Ok(list) => list,
        Err(message) => {
            errors.push(("countries".into(), message));
            Vec::new()
        }
    }
}

/// Every selected source must exist (guards against stale form posts).
/// One batched read covers the whole composition; duplicate picks are
/// collapsed so a doubled row is not reported twice. A failed read is a
/// server-side failure, not a form error.
async fn validate_composition(
    state: &AdminState,
    composition: &[(String, i64)],
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
) -> Result<(), FormError> {
    let mut unique_ids: Vec<&str> = composition.iter().map(|(id, _)| id.as_str()).collect();
    unique_ids.sort_unstable();
    unique_ids.dedup();
    let found = match sources::get_many(&state.pool, &unique_ids).await {
        Ok(by_id) => by_id,
        // A failed query is not a bad choice of sources: it is a
        // broken database, and it must not be rendered as a field
        // error the operator can "fix"
        Err(err) => return Err(FormError::Server(err)),
    };
    for (source_id, _) in composition {
        if !found.contains_key(source_id) {
            errors.push((
                "sources".into(),
                lang.t("val.source_missing").replace("{}", source_id),
            ));
        }
    }
    Ok(())
}

/// Validate + assemble a `Profile` from form fields. Returns the model or
/// the reason it could not be built: per-field errors (localized, shown
/// next to fields) or a row that could not be read.
async fn build_profile_from_form(
    state: &AdminState,
    lang: &Lang,
    form: &[(String, String)],
    composition: &[(String, i64)],
    existing_id: Option<&str>,
) -> Result<BuiltProfile, FormError> {
    let mut errors: Vec<(String, String)> = Vec::new();

    let name = form_get(form, "name");
    if let Err(message) = validate_name(&name, lang) {
        errors.push(("name".into(), message));
    }

    let slug_raw = form_get(form, "slug");
    let slug = validate_slug(
        &slug_raw,
        existing_id,
        lang,
        &mut errors,
        profiles::get_by_slug(&state.pool, &slug_raw),
    )
    .await;

    // The placeholder is resolved before validation: `…`/`•` are outside
    // the token charset, so an unchanged placeholder must never be
    // checked as typed
    let stored = stored_profile_row(state, existing_id).await?;
    let stored_token = stored.as_ref().and_then(|p| p.access_token.as_deref());
    let access_token = resolve_access_token(
        stored_token,
        &form_get(form, "access_token"),
        lang,
        &mut errors,
    );

    let format_raw = form_get(form, "output_format");
    let output_format = match OutputFormat::from_str(&format_raw) {
        Ok(format) => format,
        Err(_) => {
            errors.push(("output_format".into(), lang.t("val.unknown_value").into()));
            OutputFormat::UriList
        }
    };

    // Pipeline: the shared form validation. The tri-state radios let a
    // profile explicitly reset a source's section to the built-in defaults
    // by emitting an empty section
    let pipeline = pipeline_from_form(form, lang, &mut errors);

    let countries = countries_from_form(form, lang, &mut errors);
    validate_composition(state, composition, lang, &mut errors).await?;

    if !errors.is_empty() {
        return Err(FormError::Validation(errors));
    }

    let now = now_ts();

    Ok(BuiltProfile {
        saved_slug: stored.as_ref().and_then(|p| p.slug.clone()),
        profile: Profile {
            id: existing_id.map(str::to_string).unwrap_or_else(new_id),
            slug,
            access_token,
            name,
            output_format,
            pipeline,
            countries,
            // The form has no input for the geo-unknown flag yet; an edit
            // keeps whatever the stored profile carries instead of
            // silently resetting it
            include_unknown_country: stored
                .as_ref()
                .map(|p| p.include_unknown_country)
                .unwrap_or(false),
            // Same checkbox read as the source form's save
            // (`is_checkbox_on`): the flag follows the value, not the
            // field's presence
            enabled: is_checkbox_on(form, "enabled"),
            // `stored` is the row read above for the mask, so `created_at`
            // carries over without a second query
            created_at: stored.as_ref().map(|p| p.created_at).unwrap_or(now),
            updated_at: now,
        },
    })
}

fn form_values_from(form: &[(String, String)]) -> ProfileFormValues {
    ProfileFormValues {
        name: form_get(form, "name"),
        slug: form_get(form, "slug"),
        access_token: form_get(form, "access_token"),
        output_format: form_get(form, "output_format"),
        countries: form_get(form, "countries"),
        // Same read as the save: the replayed form shows the checkbox
        // exactly the way the row would be saved
        enabled: is_checkbox_on(form, "enabled"),
    }
}

/// Re-render the form after a validation failure, preserving typed values.
async fn form_error_response(
    state: &AdminState,
    lang: Lang,
    headers: &HeaderMap,
    form: &[(String, String)],
    form_id: Option<String>,
    errors: Vec<(String, String)>,
) -> Response {
    let values = form_values_from(form);
    let composition = composition_from_form(form);
    // A failed read is not an empty checklist: an operator who sees no
    // source would read it as "the profile has no sources" and save the
    // wrong composition
    let picks = match source_picks(state, &composition).await {
        Ok(picks) => picks,
        Err(err) => return server_error(state, headers, "profiles.form_extras", &err),
    };
    // The edited row's slug decides whether the form has to warn about a
    // broken link. The row is read again here (the error path only)
    let slug_warning = match &form_id {
        Some(id) => match profiles::get(&state.pool, id).await {
            Ok(Some(profile)) => profile.slug.is_some(),
            Ok(None) => false,
            Err(err) => return server_error(state, headers, "profiles.form_extras", &err),
        },
        None => false,
    };
    let formats = format_options(&values.output_format, &lang);
    let pipeline_error = errors
        .iter()
        .find(|(field, _)| field == "pipeline")
        .map(|(_, message)| message.clone());
    let widget_html = widget_from_posted(
        lang.clone(),
        &state.csrf_for(headers),
        form,
        true,
        pipeline_error,
    );
    render_html(
        lang.clone(),
        "profiles/form.html",
        &ProfileFormTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme: theme::from_headers(headers),
            active: "profiles",
            csrf: state.csrf_for(headers),
            action: match &form_id {
                Some(id) => format!("/admin/profiles/{id}/edit"),
                None => "/admin/profiles/new".into(),
            },
            formats,
            token_masked_note: is_token_placeholder(&values.access_token),
            slug_warning,
            form_id,
            values,
            errors,
            source_picks: picks,
            widget_html,
        },
        StatusCode::UNPROCESSABLE_ENTITY,
    )
}

pub async fn profile_create(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let composition = composition_from_form(&form);
    let profile = match build_profile_from_form(&state, &lang, &form, &composition, None).await {
        Ok(profile) => profile,
        Err(FormError::Validation(errors)) => {
            return form_error_response(&state, lang, &headers, &form, None, errors).await;
        }
        Err(FormError::Server(err)) => {
            return row_error_response(&state, &headers, &err, "err.profile_not_found");
        }
    };
    // The profile row and its composition are one object: they are
    // written in one transaction, so a failed composition cannot leave a
    // profile without its sources behind
    if let Err(err) =
        profiles::upsert_with_sources(&state.pool, &profile.profile, &composition, true).await
    {
        return server_error(&state, &headers, "profiles.create", &err);
    }
    tracing::info!(profile = %profile.id, "profile created");
    Redirect::to(&format!("/admin/profiles/{}", profile.id)).into_response()
}

pub async fn profile_update(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let composition = composition_from_form(&form);
    let profile = match build_profile_from_form(&state, &lang, &form, &composition, Some(&id)).await
    {
        Ok(profile) => profile,
        Err(FormError::Validation(errors)) => {
            return form_error_response(&state, lang, &headers, &form, Some(id), errors).await;
        }
        Err(FormError::Server(err)) => {
            return row_error_response(&state, &headers, &err, "err.profile_not_found");
        }
    };
    // The row and the composition are written together; the cached
    // rendering of the old composition is dropped right after, so the
    // next public request already serves the saved profile
    if let Err(err) =
        profiles::upsert_with_sources(&state.pool, &profile.profile, &composition, false).await
    {
        return row_error_response(&state, &headers, &err, "err.profile_not_found");
    }
    state.caches.invalidate_profile(&profile.id).await;
    // A changed slug breaks the links the subscribers hold: the old
    // /sub/{slug} stops answering at once, so the outcome says so
    if slug_changed(
        profile.saved_slug.as_deref(),
        profile.profile.slug.as_deref(),
    ) {
        tracing::warn!(
            profile = %profile.id,
            old_slug = ?profile.saved_slug,
            new_slug = ?profile.profile.slug,
            "profile slug changed: the previous link stops working"
        );
        let message = lang.t_named(
            "prof.slug_changed_toast",
            &[
                ("old", profile.saved_slug.clone().unwrap_or_default()),
                (
                    "new",
                    profile
                        .profile
                        .slug
                        .clone()
                        .unwrap_or_else(|| profile.id.clone()),
                ),
            ],
        );
        return flash_redirect(
            &format!("/admin/profiles/{}", profile.id),
            &message,
            "warning",
        );
    }
    tracing::info!(profile = %profile.id, "profile updated");
    Redirect::to(&format!("/admin/profiles/{}", profile.id)).into_response()
}

#[derive(Template)]
#[template(path = "profiles/detail.html")]
struct ProfileDetailTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    /// The card's own fields. The card never receives the model: the
    /// model's access token is a secret (the database keeps its hash),
    /// and a template must not be able to reach it.
    profile_id: String,
    name: String,
    slug: Option<String>,
    output_format: OutputFormat,
    created_at: i64,
    updated_at: i64,
    enabled: bool,
    serve_path: String,
    serve_url: String,
    token_display: String,
    /// Whether the endpoint is protected by an access token; the card
    /// says so next to the link, which can no longer carry the token.
    token_required: bool,
    countries_display: String,
    pipeline_display: String,
    composition: Vec<profiles::CompositionRow>,
    stats_total: i64,
    stats_unique: i64,
    stats_dupes: i64,
    preview: Vec<String>,
    preview_note: Option<String>,
    /// The toggle endpoint of this profile, as a flat field: the markup
    /// lives once in the shared `_toggle_form.html`, which the page
    /// includes directly (sources and profiles render the same fragment).
    toggle_url: String,
    /// The card includes `profiles/_toggle_form.html`, whose standalone
    /// variant marks the form as an out-of-band swap in the toggle
    /// response; the page itself always renders it plain.
    swap_oob: bool,
}

impl_i18n!(ProfileDetailTemplate);

pub async fn profile_detail(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let profile = match profiles::get(&state.pool, &id).await {
        Ok(Some(profile)) => profile,
        Ok(None) => return not_found(lang, "err.profile_not_found"),
        Err(err) => return server_error(&state, &headers, "profiles.detail", &err),
    };

    let composition: Vec<profiles::CompositionRow> =
        match profiles::composition(&state.pool, &id).await {
            Ok(rows) => rows,
            Err(err) => return server_error(&state, &headers, "profiles.detail", &err),
        };

    // Dedup statistics across the composition:
    // total link rows vs distinct fingerprints
    let stats = match profiles::dedup_stats(&state.pool, &id).await {
        Ok(stats) => stats,
        Err(err) => return server_error(&state, &headers, "profiles.detail", &err),
    };
    let (stats_total, stats_unique) = (stats.total, stats.unique);

    // Output preview: render in-process exactly what /sub would serve
    // The factory assembles the state next to the fields it fills; the
    // preview never crosses the public rate-limit middleware (fresh,
    // unlimited counters)
    let app_state = crate::serve::AppState::for_preview(&state);
    let (preview, preview_note) =
        match crate::serve::preview_sub(&app_state, &profile, PREVIEW_LINES).await {
            Ok(lines) if lines.is_empty() => {
                (Vec::new(), Some(lang.t("prof.preview_empty").to_string()))
            }
            Ok(lines) => (lines, None),
            Err(message) => (
                Vec::new(),
                Some(lang.t("prof.preview_unavailable").replace("{}", &message)),
            ),
        };

    let serve_path = format!(
        "/sub/{}",
        profile.slug.clone().unwrap_or_else(|| profile.id.clone())
    );
    // The token is stored as a hash: the panel cannot show it and the
    // copyable link cannot carry it, so the endpoint answers only with
    // `?token=…` (or a Bearer header). The operator appends the token
    // they set
    let base = match state.serve_base(peer, &headers) {
        Ok(b) => b,
        Err(err) => {
            return super::server_error(
                &state,
                &headers,
                "profiles.detail",
                &fumox_core::Error::Config(err.to_string()),
            );
        }
    };
    let serve_url = format!("{base}{serve_path}");

    let token_required = profile.access_token.is_some();
    let token_display = if token_required {
        token_placeholder(profile.access_token.as_deref())
    } else {
        lang.t("prof.token_public").to_string()
    };
    let countries_display = if profile.countries.is_empty() {
        lang.t("prof.countries_none").to_string()
    } else {
        profile.countries.join(", ")
    };
    render_html(
        lang.clone(),
        "profiles/detail.html",
        &ProfileDetailTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "profiles",
            csrf: state.csrf_for(&headers),
            serve_path,
            serve_url,
            token_display,
            token_required,
            countries_display,
            pipeline_display: profile
                .pipeline
                .as_ref()
                .map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
                .unwrap_or_default(),
            stats_dupes: stats_total - stats_unique,
            profile_id: profile.id.clone(),
            name: profile.name.clone(),
            slug: profile.slug.clone(),
            output_format: profile.output_format,
            created_at: profile.created_at,
            updated_at: profile.updated_at,
            enabled: profile.enabled,
            composition,
            stats_total,
            stats_unique,
            preview,
            preview_note,
            toggle_url: format!("/admin/profiles/{}/toggle", profile.id),
            swap_oob: false,
        },
        StatusCode::OK,
    )
}

/// The enabled badge of the profile card, as a standalone fragment: the
/// detail page includes the same file, and the toggle action re-renders it
/// after every swap, so the initial markup and the swap are one definition.
#[derive(Template)]
#[template(path = "profiles/_enabled_badge.html")]
struct EnabledBadgeFragment {
    lang: Lang,
    enabled: bool,
}

impl_i18n!(EnabledBadgeFragment);

/// The toggle form of the profile card, same include-as-initial-render
/// pattern as [`EnabledBadgeFragment`]. The markup lives in the shared
/// `_toggle_form.html` (sources and profiles render the same fragment);
/// this wrapper binds the profile context to it as flat fields.
/// `swap_oob` adds the `hx-swap-oob` attribute that makes the form in a
/// toggle response replace itself out-of-band; the initial page renders
/// it plain.
#[derive(Template)]
#[template(path = "profiles/_toggle_form.html")]
struct ToggleFormFragment {
    lang: Lang,
    toggle_url: String,
    enabled: bool,
    csrf: String,
    swap_oob: bool,
}

impl_i18n!(ToggleFormFragment);

/// The toggle response body: the badge swapped into `#enabled-badge`
/// normally plus the form marked out-of-band. Both halves come from the
/// fragment templates the detail page includes, so the ids, aria
/// attributes and the hx-* contract cannot drift from the initial render.
///
/// The fragments read the id and the new state only, so the response is
/// rendered from the row the targeted UPDATE returned — the toggle never
/// rewrites the fields it did not look at.
///
/// A rendering failure is a server bug: it is logged (like
/// `render_html`'s 500 path) and the swap degrades to an empty body —
/// the halves are all-or-nothing, a half-rendered swap would replace the
/// page markup with a dangling fragment.
fn toggle_swap_fragment(lang: &Lang, profile_id: &str, enabled: bool, csrf: &str) -> String {
    let badge = EnabledBadgeFragment {
        lang: lang.clone(),
        enabled,
    }
    .render();
    let form = ToggleFormFragment {
        lang: lang.clone(),
        toggle_url: format!("/admin/profiles/{profile_id}/toggle"),
        enabled,
        csrf: csrf.to_string(),
        swap_oob: true,
    }
    .render();
    match (badge, form) {
        (Ok(badge), Ok(form)) => format!("{badge}\n{form}"),
        (Err(err), _) | (_, Err(err)) => {
            tracing::error!(error = %err, "toggle swap fragment rendering failed");
            String::new()
        }
    }
}

pub async fn profile_toggle(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    // A targeted UPDATE: the flip does not depend on the row the caller
    // read a moment earlier and does not write back fields it never
    // looked at
    let enabled = match profiles::toggle_enabled(&state.pool, &id).await {
        Ok((enabled, _)) => enabled,
        Err(fumox_core::Error::NotFound(_)) => return not_found(lang, "err.profile_not_found"),
        Err(err) => return server_error(&state, &headers, "profiles.toggle", &err),
    };
    state.caches.invalidate_profile(&id).await;
    let message = if enabled {
        lang.t("prof.enabled_toast")
    } else {
        lang.t("prof.disabled_toast")
    };
    tracing::info!(profile = %id, enabled, "profile toggled");
    action_response(
        is_htmx(&headers),
        &format!("/admin/profiles/{id}"),
        // The wrapper id must survive the swap (the form's hx-target points
        // at it), and the toggle button must flip with the state, it lives
        // outside the badge, so it travels along as an out-of-band swap
        // Both elements are rendered from the same fragment templates the
        // detail page includes, so the swap cannot drop the aria attributes
        // or drift from the initial markup
        toggle_swap_fragment(&lang, &id, enabled, &state.csrf_for(&headers)),
        message,
    )
}

pub async fn profile_delete(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    match profiles::delete(&state.pool, &id).await {
        Ok(true) => {}
        Ok(false) => return not_found(lang, "err.profile_not_found"),
        Err(err) => return server_error(&state, &headers, "profiles.delete", &err),
    }
    state.caches.invalidate_profile(&id).await;
    tracing::info!(profile = %id, "profile deleted");
    action_response(
        is_htmx(&headers),
        "/admin/profiles",
        String::new(),
        lang.t("prof.deleted_toast"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::handlers::caps;

    /// Admin state on a throwaway migrated database: the form builder
    /// only touches the pool (slug/target lookups, stored token).
    async fn test_state() -> (fumox_core::tempdir_lite::TempDir, AdminState) {
        crate::admin::test_admin_state(Default::default(), Default::default()).await
    }

    fn stored_profile(token: Option<&str>) -> Profile {
        let now = now_ts();
        Profile {
            id: new_id(),
            slug: Some("p1".into()),
            access_token: token.map(str::to_string),
            name: "p1".into(),
            output_format: OutputFormat::UriList,
            pipeline: None,
            countries: Vec::new(),
            include_unknown_country: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// The per-field errors of a refused form. A server-side failure is
    /// not a form error, so it fails the test instead of hiding behind
    /// an empty error list.
    fn field_errors(err: FormError) -> Vec<(String, String)> {
        match err {
            FormError::Validation(errors) => errors,
            FormError::Server(err) => panic!("the form failed on the server: {err}"),
        }
    }

    /// The enabled checkbox is read from its value, not from its presence:
    /// an unchecked checkbox submits nothing at all, a checked one submits
    /// `1`, and any other value — an `enabled=false` included — counts as
    /// unchecked. The same reading the source form's save documents and its
    /// own test pins, so a hand-built post means the same thing in both
    /// forms.
    #[test]
    fn the_enabled_checkbox_is_read_from_its_value() {
        let case = |pairs: &[(&str, &str)]| {
            form_values_from(
                &pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect::<Vec<_>>(),
            )
            .enabled
        };
        for on in ["1", "on", "true"] {
            assert!(case(&[("enabled", on)]), "{on} must read as checked");
        }
        for off in ["false", "0", "off", ""] {
            assert!(!case(&[("enabled", off)]), "{off:?} must read as unchecked");
        }
        // The unchecked spelling: the field is absent entirely
        assert!(!case(&[]));
    }

    /// The composition parser, case by case: the `pos_{id}` numbers order
    /// the picks (ties keep the checkbox order), a missing or unparseable
    /// position falls back to the checkbox order, a repeated id is kept
    /// once, and the positions come out dense and 0-based whatever came
    /// in.
    #[test]
    fn composition_from_form_orders_and_normalizes() {
        let case = |form: &[(&str, &str)]| -> Vec<(String, i64)> {
            composition_from_form(
                &form
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect::<Vec<_>>(),
            )
        };

        // An explicit position wins over the checkbox order
        assert_eq!(
            case(&[
                ("sources", "a"),
                ("sources", "b"),
                ("pos_a", "5"),
                ("pos_b", "1")
            ]),
            vec![("b".into(), 0), ("a".into(), 1)]
        );
        // No pos_ field at all: the checkbox order stands
        assert_eq!(
            case(&[("sources", "a"), ("sources", "b")]),
            vec![("a".into(), 0), ("b".into(), 1)]
        );
        // An unparseable position falls back to the checkbox order too
        assert_eq!(
            case(&[("sources", "a"), ("sources", "b"), ("pos_a", "first")]),
            vec![("a".into(), 0), ("b".into(), 1)]
        );
        // A repeated id is stored once
        assert_eq!(
            case(&[("sources", "a"), ("sources", "a"), ("pos_a", "1")]),
            vec![("a".into(), 0)]
        );
        // Equal positions: the checkbox order breaks the tie
        assert_eq!(
            case(&[
                ("sources", "a"),
                ("sources", "b"),
                ("pos_a", "2"),
                ("pos_b", "2")
            ]),
            vec![("a".into(), 0), ("b".into(), 1)]
        );
        // A negative position sorts first and comes out renumbered
        assert_eq!(
            case(&[("sources", "a"), ("sources", "b"), ("pos_b", "-7")]),
            vec![("b".into(), 0), ("a".into(), 1)]
        );
    }

    /// The edit form re-renders the stored secret as a fixed placeholder
    /// (`••••••`) and posts it back verbatim on any save. The placeholder
    /// is not a token, so the charset check used to reject it and the
    /// whole save came back 422: a profile with an access token could
    /// never be renamed, re-slugged or re-pointed at other sources.
    #[tokio::test]
    async fn unchanged_masked_token_keeps_the_stored_secret() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let secret = "supersecretvalue";
        let stored = stored_profile(Some(secret));
        profiles::create(&state.pool, &stored).await.unwrap();

        // The row holds the hash, never the secret
        let stored_row = profiles::get(&state.pool, &stored.id)
            .await
            .unwrap()
            .unwrap();
        let stored_hash = stored_row
            .access_token
            .clone()
            .expect("the token is stored");
        assert_ne!(stored_hash, secret, "the secret must not be at rest");
        assert!(fumox_core::token::is_hashed(&stored_hash));

        // Exactly what GET /admin/profiles/{id}/edit hands the browser
        let placeholder = token_placeholder(Some(&stored_hash));
        assert_eq!(placeholder, TOKEN_PLACEHOLDER);
        let form: Vec<(String, String)> = vec![
            ("name".into(), "renamed".into()),
            ("slug".into(), "p1".into()),
            ("access_token".into(), placeholder),
            ("output_format".into(), "uri_list".into()),
            ("enabled".into(), "on".into()),
        ];

        let built = build_profile_from_form(&state, &lang, &form, &[], Some(&stored.id))
            .await
            .expect("posting the form back unchanged must save");
        assert_eq!(
            built.access_token.as_deref(),
            Some(stored_hash.as_str()),
            "the unchanged placeholder must keep the stored token"
        );
        // The other fields of the same save did change
        assert_eq!(built.name, "renamed");

        // An empty field still clears the token (public endpoint)
        let form: Vec<(String, String)> = vec![
            ("name".into(), "renamed".into()),
            ("slug".into(), "p1".into()),
            ("access_token".into(), String::new()),
            ("output_format".into(), "uri_list".into()),
        ];
        let built = build_profile_from_form(&state, &lang, &form, &[], Some(&stored.id))
            .await
            .expect("clearing the token must save");
        assert_eq!(built.access_token, None);
    }

    /// The mask bypass is narrow: a token the operator actually typed is
    /// still held to the format and the cap.
    #[tokio::test]
    async fn a_typed_token_is_still_validated() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let stored = stored_profile(None);
        profiles::create(&state.pool, &stored).await.unwrap();

        let with_token = |token: &str| -> Vec<(String, String)> {
            vec![
                ("name".into(), "p1".into()),
                ("slug".into(), "free".into()),
                ("access_token".into(), token.to_string()),
                ("output_format".into(), "uri_list".into()),
            ]
        };

        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_token("bad token!"), &[], None)
                .await
                .expect_err("a token outside the charset must be refused"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "access_token"),
            "the format check must still fire: {errors:?}"
        );

        let over = "a".repeat(caps::ACCESS_TOKEN + 1);
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_token(&over), &[], None)
                .await
                .expect_err("an over-long token must be refused"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "access_token"),
            "the cap must still fire: {errors:?}"
        );

        let built = build_profile_from_form(
            &state,
            &lang,
            &with_token("good-token_0123456789"),
            &[],
            None,
        )
        .await
        .expect("a well-formed token must save");
        assert_eq!(built.access_token.as_deref(), Some("good-token_0123456789"));
    }

    /// The profile form and the import path apply the same floor to the
    /// token: a token that guards a public endpoint must not be
    /// guessable. A token shorter than the floor is refused, the stored
    /// one is untouched (the placeholder keeps it).
    #[tokio::test]
    async fn a_short_typed_token_is_refused_like_in_the_import_path() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let stored = stored_profile(Some("supersecretvalue"));
        profiles::create(&state.pool, &stored).await.unwrap();
        let stored_row = profiles::get(&state.pool, &stored.id)
            .await
            .unwrap()
            .unwrap();
        let stored_hash = stored_row
            .access_token
            .clone()
            .expect("the token is stored");

        let with_token = |token: &str| -> Vec<(String, String)> {
            vec![
                ("name".into(), "p1".into()),
                ("slug".into(), "p1".into()),
                ("access_token".into(), token.to_string()),
                ("output_format".into(), "uri_list".into()),
            ]
        };

        let short = "a".repeat(caps::TOKEN_MIN - 1);
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_token(&short), &[], Some(&stored.id))
                .await
                .expect_err("a token below the floor must be refused"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "access_token"),
            "the floor must fire on the token field: {errors:?}"
        );

        // The stored secret survives the refusal: nothing was written
        let after = profiles::get(&state.pool, &stored.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.access_token.as_deref(), Some(stored_hash.as_str()));

        // Exactly at the floor the token is accepted
        let exact = "a".repeat(caps::TOKEN_MIN);
        let built =
            build_profile_from_form(&state, &lang, &with_token(&exact), &[], Some(&stored.id))
                .await
                .expect("a token at the floor must save");
        assert_eq!(built.access_token.as_deref(), Some(exact.as_str()));
    }

    /// Only the placeholder itself restores the stored token; anything
    /// else typed is validated as typed.
    #[tokio::test]
    async fn a_typed_bullet_is_not_mistaken_for_the_mask() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let stored = stored_profile(Some("supersecretvalue"));
        profiles::create(&state.pool, &stored).await.unwrap();
        let stored_row = profiles::get(&state.pool, &stored.id)
            .await
            .unwrap()
            .unwrap();
        let stored_hash = stored_row
            .access_token
            .clone()
            .expect("the token is stored");

        let with_token = |token: &str| -> Vec<(String, String)> {
            vec![
                ("name".into(), "p1".into()),
                ("slug".into(), "p1".into()),
                ("access_token".into(), token.to_string()),
                ("output_format".into(), "uri_list".into()),
            ]
        };

        // The placeholder itself still restores the stored token
        let placeholder = token_placeholder(Some(&stored_hash));
        let built = build_profile_from_form(
            &state,
            &lang,
            &with_token(&placeholder),
            &[],
            Some(&stored.id),
        )
        .await
        .expect("the unchanged placeholder must save");
        assert_eq!(built.access_token.as_deref(), Some(stored_hash.as_str()));

        // A typed value that merely contains a bullet is not the
        // placeholder, so it is validated like any other typed value:
        // '•' is outside the token charset and the save is refused rather
        // than silently keeping the old token
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_token("tok•en"), &[], Some(&stored.id))
                .await
                .expect_err("a typed bullet must not resolve to the stored token"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "access_token"),
            "the format check must fire on a typed bullet: {errors:?}"
        );

        // …and a different, well-formed token rotates the secret
        let built = build_profile_from_form(
            &state,
            &lang,
            &with_token("rotated-token-0123456789"),
            &[],
            Some(&stored.id),
        )
        .await
        .expect("a typed token must replace the stored one");
        assert_eq!(
            built.access_token.as_deref(),
            Some("rotated-token-0123456789")
        );
    }

    /// The shared slug validation: a bad format and a slug held by another
    /// row are refused, the row's own slug survives an edit, and an empty
    /// field simply means "no slug".
    #[tokio::test]
    async fn slug_validation_rejects_format_and_duplicate() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let mut stored = stored_profile(None);
        stored.slug = Some("p1".into());
        profiles::create(&state.pool, &stored).await.unwrap();

        let with_slug = |slug: &str| -> Vec<(String, String)> {
            vec![
                ("name".into(), "p1".into()),
                ("slug".into(), slug.to_string()),
                ("output_format".into(), "uri_list".into()),
            ]
        };

        // Bad format: outside the shared slug charset/length rules
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_slug("no spaces"), &[], None)
                .await
                .expect_err("an invalid slug format must be refused"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "slug"),
            "the format check must fire on the slug field: {errors:?}"
        );

        // Taken: a new profile may not claim the stored row's slug
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &with_slug("p1"), &[], None)
                .await
                .expect_err("a slug held by another profile must be refused"),
        );
        assert!(
            errors.iter().any(|(field, _)| field == "slug"),
            "the uniqueness check must fire on the slug field: {errors:?}"
        );

        // Editing the row itself: its own slug stays valid…
        let built = build_profile_from_form(&state, &lang, &with_slug("p1"), &[], Some(&stored.id))
            .await
            .expect("the row's own slug must stay valid on edit");
        assert_eq!(built.slug.as_deref(), Some("p1"));

        // …and an empty field stores no slug at all
        let built = build_profile_from_form(&state, &lang, &with_slug(""), &[], None)
            .await
            .expect("an empty slug must save");
        assert_eq!(built.slug, None);
    }

    /// A profile id for the swap-fragment tests (the fragments read the
    /// id and the enabled flag only).
    fn sample_id() -> String {
        new_id()
    }

    #[test]
    fn only_a_replaced_non_empty_slug_counts_as_a_change() {
        assert!(slug_changed(Some("p1"), Some("p2")));
        assert!(slug_changed(Some("p1"), None));
        assert!(!slug_changed(Some("p1"), Some("p1")));
        assert!(!slug_changed(None, Some("p2")));
        assert!(!slug_changed(None, None));
        // A stored empty slug is no link at all: replacing it breaks nothing
        assert!(!slug_changed(Some(""), Some("p2")));
        assert!(!slug_changed(Some(""), None));
        assert!(!slug_changed(Some(""), Some("")));
    }

    /// The token field value: a hashed row shows the fixed stand-in, a
    /// legacy plain-text row its mask, an absent token an empty field.
    /// The placeholder detector recognizes both masks and nothing else:
    /// a typed value (including one carrying a bullet) is not a mask.
    #[test]
    fn token_placeholder_and_detection_cover_hashed_and_legacy_values() {
        assert_eq!(token_placeholder(None), "");
        let hashed = fumox_core::token::hash("secret-value");
        assert!(fumox_core::token::is_hashed(&hashed));
        assert_eq!(token_placeholder(Some(&hashed)), TOKEN_PLACEHOLDER);
        let legacy = "plain-secret-token";
        assert_eq!(token_placeholder(Some(legacy)), mask_secret(legacy));
        assert_ne!(token_placeholder(Some(legacy)), TOKEN_PLACEHOLDER);

        assert!(is_token_placeholder(TOKEN_PLACEHOLDER));
        assert!(is_token_placeholder("••••"));
        assert!(is_token_placeholder("abc…••••"));
        assert!(!is_token_placeholder("plain-secret-token"));
        assert!(!is_token_placeholder("tok•en"));
        assert!(!is_token_placeholder(""));
        assert!(!is_token_placeholder(&hashed));
    }

    /// Every output format is offered in the select, exactly one carries
    /// the selected mark, and an empty selection defaults to `uri_list`.
    #[test]
    fn format_options_lists_every_format_and_marks_the_selected_one() {
        let lang = test_lang();
        let opts = format_options("clash", &lang);
        let values: Vec<&str> = opts.iter().map(|o| o.value.as_str()).collect();
        assert_eq!(values, ["uri_list", "base64", "clash", "sing_box"]);
        assert!(opts.iter().all(|o| o.available));
        let selected: Vec<&str> = opts
            .iter()
            .filter(|o| o.selected)
            .map(|o| o.value.as_str())
            .collect();
        assert_eq!(selected, ["clash"]);

        let default = format_options("", &lang);
        let selected: Vec<&str> = default
            .iter()
            .filter(|o| o.selected)
            .map(|o| o.value.as_str())
            .collect();
        assert_eq!(selected, ["uri_list"]);
    }

    /// The composition checklist carries every source with the checked and
    /// position state of the composition (and nothing else checked).
    #[tokio::test]
    async fn source_picks_marks_only_the_selected_sources() {
        let (_dir, state) = test_state().await;
        seed_member_source(&state.pool, "srcPickA", "first").await;
        seed_member_source(&state.pool, "srcPickB", "second").await;

        let picks = source_picks(&state, &[("srcPickB".to_string(), 3)])
            .await
            .unwrap();
        assert_eq!(picks.len(), 2, "every source is listed: {picks:?}");
        let a = picks
            .iter()
            .find(|p| p.id == "srcPickA")
            .expect("source A is listed");
        assert!(!a.checked, "an unselected source stays unchecked");
        assert_eq!(a.position, 0);
        let b = picks
            .iter()
            .find(|p| p.id == "srcPickB")
            .expect("source B is listed");
        assert!(b.checked, "a selected source is checked");
        assert_eq!(b.position, 3);
    }

    /// The new-profile form renders the full format list, the enabled
    /// checkbox checked by default, and the source checklist.
    #[tokio::test]
    async fn profile_form_renders_the_new_profile_defaults() {
        let (_dir, state) = test_state().await;
        seed_member_source(&state.pool, "srcFormA", "form-source").await;
        let response = profile_form(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = response_text(response).await;
        assert!(
            html.contains(r#"action="/admin/profiles/new""#),
            "the new-profile form must render: {html}"
        );
        for value in ["uri_list", "base64", "clash", "sing_box"] {
            assert!(
                html.contains(&format!(r#"<option value="{value}""#)),
                "format option {value} missing: {html}"
            );
        }
        assert!(
            html.contains(r#"id="profile-enabled" checked>"#),
            "a new profile defaults to enabled: {html}"
        );
        assert!(
            html.contains("form-source") && html.contains(r#"value="srcFormA""#),
            "the source checklist must list the source: {html}"
        );
    }

    /// A stale form post naming a vanished source is a field error on
    /// `sources`, not a silent save.
    #[tokio::test]
    async fn validate_composition_reports_a_missing_source() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let form: Vec<(String, String)> = vec![
            ("name".into(), "p1".into()),
            ("output_format".into(), "uri_list".into()),
        ];
        let composition = vec![("missing-src".to_string(), 0)];
        let errors = field_errors(
            build_profile_from_form(&state, &lang, &form, &composition, None)
                .await
                .expect_err("a stale source id must be refused"),
        );
        assert!(
            errors
                .iter()
                .any(|(field, message)| field == "sources" && message.contains("missing-src")),
            "the missing source must land on the sources field: {errors:?}"
        );
    }

    /// The 422 re-render hands the pipeline validation message to the
    /// pipeline widget (the form has no per-field block for it); another
    /// field's error must not be passed in its place.
    #[tokio::test]
    async fn form_error_response_shows_the_pipeline_error_in_the_widget() {
        let (_dir, state) = test_state().await;
        let lang = state.locales.default_lang();
        let form: Vec<(String, String)> = vec![
            ("pipeline_mode".into(), "raw".into()),
            ("pipeline".into(), "not json".into()),
        ];
        let errors = vec![
            ("name".into(), "name too short".into()),
            ("pipeline".into(), "the pipeline is broken".into()),
        ];
        let response =
            form_error_response(&state, lang, &HeaderMap::new(), &form, None, errors).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = response_text(response).await;
        assert!(
            html.contains("the pipeline is broken"),
            "the pipeline error must reach the widget: {html}"
        );
    }

    async fn response_text(response: Response) -> String {
        use http_body_util::BodyExt;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The detail card renders the live preview and the dedup stats:
    /// two link rows with one fingerprint are one duplicate, not three.
    #[tokio::test]
    async fn profile_detail_renders_the_preview_and_dedup_stats() {
        let (_dir, state) = test_state().await;
        let pool = state.pool.clone();
        seed_member_source(&pool, "srcDetailA", "first").await;
        seed_member_source(&pool, "srcDetailB", "second").await;
        let (proxy_id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies
                 (fingerprint, scheme, name, host, port, credential, params,
                  unknown_params, raw_line, status, fail_count, ladder_step,
                  created_at, updated_at)
             VALUES (?, 'vless', ?, ?, 443, 'uuid', '{}', '{}', '', 'ready', 0, 0, 1, 1)
             RETURNING id",
        )
        .bind("fp-detail-dup")
        .bind("detail-proxy")
        .bind("detail.example.com")
        .fetch_one(&pool)
        .await
        .unwrap();
        for source_id in ["srcDetailA", "srcDetailB"] {
            sqlx::query(
                "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, ?, ?)",
            )
            .bind(proxy_id)
            .bind(source_id)
            .bind(now_ts())
            .execute(&pool)
            .await
            .unwrap();
        }
        let now = now_ts();
        let profile = Profile {
            id: "profDetail1".into(),
            slug: None,
            access_token: None,
            name: "detail".into(),
            output_format: OutputFormat::UriList,
            pipeline: None,
            countries: Vec::new(),
            include_unknown_country: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        profiles::create(&pool, &profile).await.unwrap();
        profiles::replace_sources(
            &pool,
            &profile.id,
            &[("srcDetailA".into(), 0), ("srcDetailB".into(), 1)],
        )
        .await
        .unwrap();

        let response = profile_detail(
            State(state.clone()),
            Path(profile.id.clone()),
            ConnectInfo("127.0.0.1:41000".parse().unwrap()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = response_text(response).await;
        let lang = state.locales.default_lang();
        assert!(
            html.contains("detail.example.com"),
            "the preview must show the proxy line: {html}"
        );
        assert!(
            !html.contains(lang.t("prof.preview_empty")),
            "a non-empty preview must not claim the output is empty: {html}"
        );
        assert!(
            html.contains(&format!("{} <b>1</b>", lang.t("prof.stats_dupes"))),
            "two links, one fingerprint is one duplicate: {html}"
        );
    }

    /// An empty base64 preview (no proxies) says the output is empty
    /// instead of rendering a silent blank block.
    #[tokio::test]
    async fn profile_detail_notes_an_empty_preview() {
        let (_dir, state) = test_state().await;
        let pool = state.pool.clone();
        let now = now_ts();
        let profile = Profile {
            id: "profEmptyPrev".into(),
            slug: None,
            access_token: None,
            name: "empty-preview".into(),
            output_format: OutputFormat::Base64,
            pipeline: None,
            countries: Vec::new(),
            include_unknown_country: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        profiles::create(&pool, &profile).await.unwrap();

        let response = profile_detail(
            State(state.clone()),
            Path(profile.id.clone()),
            ConnectInfo("127.0.0.1:41000".parse().unwrap()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = response_text(response).await;
        let lang = state.locales.default_lang();
        assert!(
            html.contains(lang.t("prof.preview_empty")),
            "an empty base64 preview must say so: {html}"
        );
    }

    fn test_lang() -> Lang {
        crate::admin::i18n::Locales::load(std::path::Path::new("/nonexistent")).default_lang()
    }

    /// The toggle swap is rendered from the fragment templates the detail
    /// page includes, so the ids, aria attributes and the hx-* contract
    /// cannot drift apart: the badge half must be the plain badge the
    /// page wraps in a live region (a live region that is recreated with
    /// every swap is never announced), and the form half must fill that
    /// region, replace itself out-of-band and flip its action label.
    #[test]
    fn toggle_swap_fragment_carries_the_page_contract() {
        let lang = test_lang();
        let id = sample_id();
        let swap = toggle_swap_fragment(&lang, &id, true, "csrf-token");

        assert!(
            !swap.contains(r#"id="enabled-badge""#),
            "the badge half must not carry the live region, the page owns it: {swap}"
        );
        assert!(swap.contains(r#"<span class="badge on">"#), "{swap}");
        assert!(swap.contains(r#"id="toggle-form""#), "{swap}");
        assert!(
            swap.contains(&format!(r#"hx-post="/admin/profiles/{}/toggle""#, id)),
            "{swap}"
        );
        assert!(
            swap.contains(r##"hx-target="#enabled-badge""##),
            "the form must keep targeting the badge: {swap}"
        );
        assert!(
            swap.contains(r##"hx-swap="innerHTML""##),
            "the form must fill the badge, not replace the live region: {swap}"
        );
        assert!(
            swap.contains(r#"hx-swap-oob="outerHTML:#toggle-form""#),
            "the form must travel as an out-of-band swap: {swap}"
        );
        assert!(
            swap.contains(r#"hx-disabled-elt="find button""#),
            "the button must be locked while the request runs: {swap}"
        );
        assert!(
            swap.contains(r#"data-error-target="toggle-error""#),
            "a failed toggle needs a slot to write into: {swap}"
        );
        assert!(
            !swap.contains(r#"aria-pressed"#),
            "the button carries the action, the badge carries the state: {swap}"
        );
        assert!(swap.contains(r#"value="csrf-token""#), "{swap}");
        assert!(swap.contains(lang.t("common.disable")), "{swap}");
        assert!(swap.contains(lang.t("common.on")), "{swap}");
    }

    #[test]
    fn toggle_swap_fragment_flips_with_the_disabled_state() {
        let lang = test_lang();
        let swap = toggle_swap_fragment(&lang, &sample_id(), false, "csrf-token");

        assert!(swap.contains(r#"<span class="badge off">"#), "{swap}");
        assert!(!swap.contains(r#"<span class="badge on">"#), "{swap}");
        assert!(swap.contains(lang.t("common.enable")), "{swap}");
    }

    /// Byte-compatibility: the page renders the form fragment with
    /// `swap_oob = false`, the swap with `swap_oob = true`, and the two
    /// outputs are identical apart from exactly the one attribute.
    #[test]
    fn the_oob_marker_is_the_only_difference_from_the_page_render() {
        let lang = test_lang();
        let id = sample_id();
        let page_form = ToggleFormFragment {
            lang: lang.clone(),
            toggle_url: format!("/admin/profiles/{id}/toggle"),
            enabled: true,
            csrf: "csrf-token".into(),
            swap_oob: false,
        }
        .render()
        .unwrap();
        let swap_form = ToggleFormFragment {
            lang: lang.clone(),
            toggle_url: format!("/admin/profiles/{id}/toggle"),
            enabled: true,
            csrf: "csrf-token".into(),
            swap_oob: true,
        }
        .render()
        .unwrap();

        assert!(!page_form.contains("hx-swap-oob"), "{page_form}");
        assert_eq!(
            swap_form.replace(r#" hx-swap-oob="outerHTML:#toggle-form""#, ""),
            page_form,
            "the swap render must be the page render plus the oob marker"
        );
    }

    /// A ready proxy linked to a source: the served tier the public
    /// output carries.
    async fn seed_ready_proxy(
        pool: &fumox_core::db::DbPool,
        fingerprint: &str,
        host: &str,
        source_id: &str,
    ) {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies
                 (fingerprint, scheme, name, host, port, credential, params,
                  unknown_params, raw_line, status, fail_count, ladder_step,
                  created_at, updated_at)
             VALUES (?, 'vless', ?, ?, 443, 'uuid', '{}', '{}', '', 'ready', 0, 0, 1, 1)
             RETURNING id",
        )
        .bind(fingerprint)
        .bind(fingerprint)
        .bind(host)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, ?, ?)",
        )
        .bind(id)
        .bind(source_id)
        .bind(now_ts())
        .execute(pool)
        .await
        .unwrap();
    }

    /// A member source of the profile under test.
    async fn seed_member_source(pool: &fumox_core::db::DbPool, id: &str, name: &str) {
        let source = fumox_core::models::Source {
            name: name.into(),
            url: "https://example.com/sub".into(),
            ..fumox_core::models::Source::fixture(id, now_ts())
        };
        sources::create(pool, &source).await.unwrap();
    }

    /// The status and the body of a public subscription request.
    async fn sub_body(public: &axum::Router, id: &str) -> (StatusCode, String) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let response = public
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/sub/{id}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// L-128: the panel and the public listener share one cache, so a
    /// profile write has to reach the subscribers at once. A saved
    /// composition reorders the output, a disabled profile stops serving
    /// it, and a deleted profile is gone — a cached rendering of the old
    /// profile would keep serving the previous composition to every
    /// subscriber.
    #[tokio::test]
    async fn the_public_output_follows_the_profile_writes() {
        let (_dir, state) = test_state().await;
        let pool = state.pool.clone();
        seed_member_source(&pool, "srcL128000A", "first").await;
        seed_member_source(&pool, "srcL128000B", "second").await;
        seed_ready_proxy(&pool, "fp-l128-a", "a.example.com", "srcL128000A").await;
        seed_ready_proxy(&pool, "fp-l128-b", "b.example.com", "srcL128000B").await;

        let now = now_ts();
        let profile = Profile {
            id: "profL1280000".into(),
            slug: None,
            access_token: None,
            name: "l128".into(),
            output_format: OutputFormat::UriList,
            pipeline: None,
            countries: Vec::new(),
            include_unknown_country: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        profiles::create(&pool, &profile).await.unwrap();
        profiles::replace_sources(
            &pool,
            &profile.id,
            &[("srcL128000A".into(), 0), ("srcL128000B".into(), 1)],
        )
        .await
        .unwrap();

        // The public listener shares the cache instance with the panel
        let public_state = crate::serve::AppState::new(
            pool.clone(),
            state.caches.clone(),
            state.geo.clone(),
            crate::serve::PublicRateLimits::unlimited(),
            Vec::new(),
            fumox_core::config::TrustedHeader::None,
            Vec::new(),
            crate::alive_export::ExportState::new(
                state.server().export_max_rows,
                state.export_token.clone(),
            ),
        );
        // The preview renders `/sub` through the real public router; the
        // liveness route (and its dedicated pool) is listener wiring
        let public = crate::serve::router(public_state);

        // The first request renders the subscription and caches it: the
        // sources of the composition decide the order of the output
        let (status, body) = sub_body(&public, &profile.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let a = body.find("a.example.com").expect("the first source");
        let b = body.find("b.example.com").expect("the second source");
        assert!(a < b, "the composition order must reach the output: {body}");

        // The panel saves the same profile with the sources swapped
        let form: Vec<(String, String)> = vec![
            ("name".into(), "l128".into()),
            ("output_format".into(), "uri_list".into()),
            ("sources".into(), "srcL128000B".into()),
            ("sources".into(), "srcL128000A".into()),
            ("enabled".into(), "on".into()),
        ];
        let response = profile_update(
            State(state.clone()),
            Path(profile.id.clone()),
            HeaderMap::new(),
            Form(form),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let (status, body) = sub_body(&public, &profile.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let a = body.find("a.example.com").expect("the first source");
        let b = body.find("b.example.com").expect("the second source");
        assert!(b < a, "the saved order must reach the output: {body}");

        // A disabled profile stops answering
        let response = profile_toggle(
            State(state.clone()),
            Path(profile.id.clone()),
            HeaderMap::new(),
        )
        .await;
        // The plain-browser path answers with a redirect carrying the toast
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let (status, _) = sub_body(&public, &profile.id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Switching it back on serves the saved composition again
        profile_toggle(
            State(state.clone()),
            Path(profile.id.clone()),
            HeaderMap::new(),
        )
        .await;
        let (status, body) = sub_body(&public, &profile.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("a.example.com") && body.contains("b.example.com"));

        // A deleted profile is gone for good
        let response = profile_delete(
            State(state.clone()),
            Path(profile.id.clone()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let (status, _) = sub_body(&public, &profile.id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(
            profiles::get(&pool, &profile.id).await.unwrap().is_none(),
            "the deleted profile must be gone from the database too"
        );
    }
}
