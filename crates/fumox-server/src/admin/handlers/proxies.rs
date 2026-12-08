//! Proxy browser: server-side filtered and paginated list (thousands of
//! rows, never "show all"), detail card with lifecycle timeline, probe
//! history and source links, and the manual "reset status" action.

use super::{
    QueryPairs, action_response, action_response_err, clamp_limit, flag_for, is_htmx, mask_secret,
    not_found, server_error,
};
use crate::admin::AdminState;
use crate::admin::i18n::{Lang, impl_i18n};
use crate::admin::presentation::{fmt_opt_ts_element, fmt_ts_element};
use crate::admin::render_html;
use crate::admin::theme::{self, Theme};
use crate::redact::{REDACTED, is_sensitive_param, mask_query, userinfo_span};
use askama::Template;
use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use std::net::SocketAddr;

use fumox_core::models::{CountryCode, ProxyStatus, Scheme, now_ts};
use fumox_core::repo::probe as probe_repo;
use fumox_core::repo::proxies::{
    self, CheckCoverage, ProxyLinkRow, ProxyListFilter, ProxyListOrder, ProxyListRow,
};

/// The placeholder every cell without a value renders: a bare comma or an
/// empty string in its place reads as a typo or as missing markup.
const NO_VALUE: &str = "–";

/// The page sizes the picker of the filter panel offers. The first one
/// is the default the panel shows (`PAGE_SIZE`).
const PAGE_SIZES: [i64; 4] = [50, 25, 100, 200];

/// One entry of the numbered pager: a page of the list or the gap that
/// stands for the pages the pager leaves out.
enum PagerEntry {
    /// A page of the list: its number, the link to it and whether it is
    /// the page on screen.
    Page(i64, String, bool),
    /// The pages between two shown ones.
    Gap,
}

#[derive(Template)]
#[template(path = "proxies/list.html")]
struct ProxiesListTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    rows: Vec<ProxyListRow>,
    total: i64,
    /// Count of `removed` rows (unfiltered); the purge dialog shows it so
    /// the destructive confirm does not hide its blast radius.
    removed_count: i64,
    /// Count of rows without a source link (unfiltered); no feed reaches
    /// them and no probe lane can pick them up.
    detached_count: i64,
    /// The page on screen (1-based) and the number of pages the filter
    /// yields.
    page: i64,
    pages: i64,
    /// The rows per page the list shows.
    per_page: i64,
    /// The page sizes the picker offers.
    page_sizes: Vec<(i64, bool)>,
    /// The numbered pages of the pager, with a gap where the pages in
    /// between are left out.
    pager: Vec<PagerEntry>,
    /// Link to the page before this one; `None` while the first page is
    /// shown.
    nav_prev: Option<String>,
    /// Link to the page after this one; `None` on the last page.
    nav_next: Option<String>,
    f_statuses: Vec<String>,
    f_scheme: String,
    f_country: String,
    f_source: String,
    f_q: String,
    f_sort: String,
    /// Active coverage bucket ("" = no filter).
    f_coverage: String,
    /// Active speed-measurement bucket ("" = no filter).
    f_speed: String,
    /// Active egress-country filter ("" = no filter).
    f_egress: String,
    /// The current view as a query string. The bulk-action dialogs carry
    /// it as a hidden field, so the redirect after an action lands back
    /// on the same page of the same filtered list instead of resetting
    /// the operator's view.
    view_query: String,
    all_statuses: Vec<(String, bool)>,
    all_schemes: Vec<(String, bool)>,
    countries: Vec<String>,
    /// Country codes the egress backfill derived; the egress dropdown.
    egress_countries: Vec<String>,
    sources: Vec<(String, String, bool)>,
}

impl ProxiesListTemplate {
    fn flag(&self, country: &Option<String>) -> String {
        flag_for(country)
    }

    /// tuic/mieru cannot be probed and stay `unknown` forever.
    fn unprobeable(&self, scheme: &str) -> bool {
        scheme
            .parse::<Scheme>()
            .is_ok_and(|scheme| !scheme.is_probeable())
    }

    /// Truncate long display names (the full name is on the card).
    fn short_name(&self, name: &str) -> String {
        let count = name.chars().count();
        if count <= 60 {
            name.to_string()
        } else {
            let truncated: String = name.chars().take(59).collect();
            format!("{truncated}…")
        }
    }

    /// Whether any filter narrows the list; drives the empty-state
    /// "clear filters" link (sorting alone never hides rows).
    fn filters_active(&self) -> bool {
        !self.f_statuses.is_empty()
            || !self.f_scheme.is_empty()
            || !self.f_country.is_empty()
            || !self.f_source.is_empty()
            || !self.f_q.is_empty()
            || !self.f_coverage.is_empty()
            || !self.f_speed.is_empty()
            || !self.f_egress.is_empty()
    }

    fn country_selected(&self, country: &str) -> bool {
        self.f_country == country
    }

    fn source_selected(&self, id: &str) -> bool {
        self.f_source == id
    }

    /// The speed cell: one decimal place, like the probe overview panel.
    /// Stored values are full-precision floats; the table shows a rate,
    /// where sub-tenth differences are noise.
    fn speed_cell(&self, mbps: &f64) -> String {
        format!("{mbps:.1}")
    }

    /// Whether a speed-bucket option of the filter dropdown is active.
    fn speed_selected(&self, bucket: &str) -> bool {
        self.f_speed == bucket
    }

    fn egress_country_selected(&self, country: &str) -> bool {
        self.f_egress == country
    }

    /// Whether a coverage-bucket option of the filter dropdown is active.
    fn coverage_selected(&self, bucket: &str) -> bool {
        self.f_coverage == bucket
    }

    /// The "Checks" cell of one row: which probe tiers have history.
    fn checks_cell(&self, row: &ProxyListRow) -> String {
        match (row.t1_checked, row.t2_checked) {
            (true, true) => "T1+T2".to_string(),
            (true, false) => "T1".to_string(),
            (false, true) => "T2".to_string(),
            // Same placeholder the timestamp cells use, a bare comma here
            // read as a typo
            (false, false) => NO_VALUE.to_string(),
        }
    }
}

impl_i18n!(ProxiesListTemplate);

fn urlencoding(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// The filter and sort parameters of the current view as a query-string
/// suffix (empty when nothing narrows the list). The pagination links
/// carry them, so a filtered list stays filtered while it is paged.
fn list_query_suffix(filter: &ProxyListFilter, order: ProxyListOrder) -> String {
    let mut parts: Vec<String> = Vec::new();
    for status in &filter.statuses {
        parts.push(format!("status={}", urlencoding(status)));
    }
    if !filter.scheme.is_empty() {
        parts.push(format!("scheme={}", urlencoding(&filter.scheme)));
    }
    if !filter.country.is_empty() {
        parts.push(format!("country={}", urlencoding(&filter.country)));
    }
    if !filter.source_id.is_empty() {
        parts.push(format!("source={}", urlencoding(&filter.source_id)));
    }
    if !filter.query.is_empty() {
        parts.push(format!("q={}", urlencoding(&filter.query)));
    }
    if let Some(bucket) = filter.coverage {
        parts.push(format!("coverage={}", urlencoding(bucket.as_str())));
    }
    if let Some(measured) = filter.speed_measured {
        parts.push(format!(
            "speed={}",
            urlencoding(if measured { "measured" } else { "unmeasured" })
        ));
    }
    if !filter.egress_country.is_empty() {
        parts.push(format!("egress={}", urlencoding(&filter.egress_country)));
    }
    if order != ProxyListOrder::Updated {
        parts.push(format!("sort={}", urlencoding(order.as_param())));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("&{}", parts.join("&"))
    }
}

/// The filter keys the bulk-action dialogs may carry back to the list.
const VIEW_KEYS: [&str; 11] = [
    "status", "scheme", "country", "source", "q", "coverage", "speed", "egress", "sort", "page",
    "per_page",
];

/// The redirect target of a bulk action: the list, back on the view the
/// dialog was opened from. The view travels in the dialogs' hidden
/// `view` field; it is rebuilt pair by pair from the allow-listed keys
/// ([`VIEW_KEYS`]) with every value decoded once and re-encoded, so a
/// crafted field cannot smuggle another path, another key or raw markup
/// into the redirect.
fn list_view_target(form: &[(String, String)]) -> String {
    let Some(view) = form.iter().find(|(k, _)| k == "view").map(|(_, v)| v) else {
        return String::new();
    };
    let mut parts = Vec::new();
    for pair in view.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if !VIEW_KEYS.contains(&key) {
            continue;
        }
        // The field carries the query string already urlencoded; decode
        // before the shared re-encoding, so a value round-trips once
        let value = percent_encoding::percent_decode_str(value).decode_utf8_lossy();
        parts.push(format!("{key}={}", urlencoding(&value)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// The link to one page of the list: the page number, the page size and
/// the parameters of the current view (the filters and the sort). Every
/// link carries the whole view, so a filtered list stays filtered and
/// keeps its page size while it is paged.
fn list_page_link(suffix: &str, per_page: i64, page: i64) -> String {
    format!("/admin/proxies?page={page}&per_page={per_page}{suffix}")
}

/// The pages the pager shows: the first and the last one, the pages
/// around the one on screen, and nothing else. The pages in between are
/// left out and shown as a gap.
fn pager_pages(current: i64, pages: i64) -> Vec<i64> {
    (1..=pages)
        .filter(|page| *page == 1 || *page == pages || (page - current).abs() <= 2)
        .collect()
}

/// The entries of the numbered pager: the shown pages with their links
/// and a gap where the pages in between are left out.
fn pager_entries(current: i64, pages: i64, suffix: &str, per_page: i64) -> Vec<PagerEntry> {
    let mut entries: Vec<PagerEntry> = Vec::new();
    let mut previous = 0;
    for page in pager_pages(current, pages) {
        if previous != 0 && page > previous + 1 {
            entries.push(PagerEntry::Gap);
        }
        entries.push(PagerEntry::Page(
            page,
            list_page_link(suffix, per_page, page),
            page == current,
        ));
        previous = page;
    }
    entries
}

/// The parsed query parameters of the list view: the filter fields, the
/// sort key, the coverage bucket, the page size and the page number. The
/// whitelists, the defaults and the logging of rejected values live
/// here, so the handler itself reads as fetch-and-render.
struct ListViewQuery {
    statuses: Vec<String>,
    scheme: String,
    country: String,
    source: String,
    q: String,
    sort: String,
    /// The coverage bucket in its canonical spelling (`""` = no filter),
    /// what the filter dropdown shows as active.
    coverage_label: String,
    /// The parsed bucket for the repo filter (`None` = no filter).
    coverage: Option<CheckCoverage>,
    /// The speed bucket in its canonical spelling (`""` = no filter).
    speed_label: String,
    /// The parsed bucket for the repo filter (`None` = no filter).
    speed_measured: Option<bool>,
    /// The egress-country filter (`""` = no filter).
    egress: String,
    per_page: i64,
    /// The page of the list the request asks for (1-based). A page
    /// below the first one is the first page; a page behind the last one
    /// is clamped to the last one once the total is known.
    page: i64,
}

impl ListViewQuery {
    fn from_params(params: &QueryPairs) -> Self {
        // `status` may repeat (multi-select); the rest are single-valued. This
        // needs QueryPairs, a HashMap would keep only the last value
        //
        // The whitelist is the status vocabulary of the core model: a value
        // outside it is not a filter, it is a typo or a probe at the URL, and
        // it is logged instead of being silently dropped
        let requested_statuses = params.all("status").cloned().collect::<Vec<String>>();
        let mut rejected: Vec<&str> = Vec::new();
        let statuses: Vec<String> = requested_statuses
            .iter()
            .filter(|value| {
                if value.parse::<ProxyStatus>().is_ok() {
                    true
                } else {
                    rejected.push(value.as_str());
                    false
                }
            })
            .cloned()
            .collect();
        if !rejected.is_empty() {
            tracing::warn!(
                rejected = ?rejected,
                "proxy list filter carries unknown status values"
            );
        }
        // Sort key: the valid values and the default are decided by
        // `repo::proxies::ProxyListOrder::from_param` — any string it
        // does not map to falls back to `ProxyListOrder::Updated`, whose
        // parameter is exactly "updated"; the fallback here only seeds the
        // same default
        let sort = params
            .get("sort")
            .cloned()
            .unwrap_or_else(|| "updated".into());
        // Coverage bucket: a garbage value means "no filter", the same
        // tolerance the scheme/country selects show; the bucket whitelist and
        // its SQL fragments live in the repo's `CheckCoverage`
        let coverage = CheckCoverage::from_bucket(
            &params
                .get("coverage")
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase(),
        );
        let coverage_label = coverage
            .map(|bucket| bucket.as_str().to_string())
            .unwrap_or_default();
        // Speed bucket: same tolerance as the coverage one — a garbage
        // value filters nothing, the two buckets live here and in the
        // repo's `ProxyListFilter`
        let speed_raw = params
            .get("speed")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let (speed_label, speed_measured) = match speed_raw.as_str() {
            "measured" => ("measured".to_string(), Some(true)),
            "unmeasured" => ("unmeasured".to_string(), Some(false)),
            _ => (String::new(), None),
        };
        Self {
            statuses,
            scheme: params.get("scheme").cloned().unwrap_or_default(),
            country: params.get("country").cloned().unwrap_or_default(),
            source: params.get("source").cloned().unwrap_or_default(),
            q: params.get("q").cloned().unwrap_or_default(),
            sort,
            coverage_label,
            coverage,
            speed_label,
            speed_measured,
            egress: params.get("egress").cloned().unwrap_or_default(),
            per_page: clamp_limit(params.get("per_page").and_then(|v| v.parse().ok())),
            page: params
                .get("page")
                .and_then(|v| v.parse().ok())
                .filter(|page| *page >= 1)
                .unwrap_or(1),
        }
    }

    /// The repo filter for this view. The filter clause set lives once in
    /// the repo (`ProxyListFilter`): the count and the row reads apply
    /// exactly the same clauses, and every value flows through a bind.
    fn filter(&self) -> ProxyListFilter {
        ProxyListFilter {
            statuses: self.statuses.clone(),
            scheme: self.scheme.clone(),
            country: self.country.clone(),
            source_id: self.source.clone(),
            query: self.q.clone(),
            coverage: self.coverage,
            speed_measured: self.speed_measured,
            egress_country: self.egress.clone(),
        }
    }
}

/// The four independent reads of the list screen — the unfiltered
/// `removed` and detached counters, the page rows, and the
/// egress-country dropdown options — run concurrently in one
/// `try_join!`
/// (SQLite reads run concurrently in WAL mode) with one error site for
/// their identical handlers.
///
/// The counters do not derive from the page rows. The purge dialog acts
/// on every `removed` row regardless of the active filters, so the count
/// it shows is unfiltered too. Detached rows: no feed reaches them and
/// no probe lane can pick them up; the panel names them, so the operator
/// can see how much of the table is detached.
async fn list_reads(
    state: &AdminState,
    filter: &ProxyListFilter,
    order: ProxyListOrder,
    per_page: i64,
    offset: i64,
) -> fumox_core::Result<(i64, i64, Vec<ProxyListRow>, Vec<String>)> {
    tokio::try_join!(
        proxies::count_removed(&state.pool),
        proxies::count_detached(&state.pool),
        proxies::list_filtered(&state.pool, filter, order, per_page, offset),
        proxies::distinct_egress_countries(&state.pool),
    )
}

/// The options of the page-size picker: every size the panel offers
/// with the flag that marks the size in use. A size outside the offered
/// ones (a hand-written link) is shown as well, so the picker never
/// contradicts the page it renders.
fn page_size_options(selected: i64) -> Vec<(i64, bool)> {
    let mut options: Vec<(i64, bool)> = PAGE_SIZES
        .iter()
        .map(|size| (*size, *size == selected))
        .collect();
    if !options.iter().any(|(size, _)| *size == selected) {
        options.insert(0, (selected, true));
    }
    options
}

/// The options of the status multi-select: every status of the core
/// vocabulary with its checked flag.
fn status_options(selected: &[String]) -> Vec<(String, bool)> {
    ProxyStatus::all()
        .iter()
        .map(|status| {
            (
                status.as_str().to_string(),
                selected.iter().any(|s| s == status.as_str()),
            )
        })
        .collect()
}

/// The options of the scheme dropdown: every scheme of the core model
/// with its checked flag.
fn scheme_options(selected: &str) -> Vec<(String, bool)> {
    Scheme::all()
        .iter()
        .map(|scheme| (scheme.as_str().to_string(), scheme.as_str() == selected))
        .collect()
}

pub async fn proxies_list(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(params): Query<QueryPairs>,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let query = ListViewQuery::from_params(&params);
    let filter = query.filter();
    let order = ProxyListOrder::from_param(&query.sort);

    // The filtered total comes first: it decides how many pages the list
    // has, and the page the request may show. A page behind the last one
    // (rows deleted while the operator was on it, or a hand-written
    // link) falls back to the last page instead of an empty table.
    let total = match proxies::count_filtered(&state.pool, &filter).await {
        Ok(total) => total,
        Err(err) => return server_error(&state, &headers, "proxies.list", &err),
    };
    // The number of pages the filter yields; an empty list still has
    // one (empty) page, so the page number never falls below one
    let pages = (total.saturating_add(query.per_page - 1) / query.per_page).max(1);
    let page = query.page.min(pages);
    let offset = (page - 1) * query.per_page;

    let (removed_count, detached_count, rows, egress_countries) =
        match list_reads(&state, &filter, order, query.per_page, offset).await {
            Ok(reads) => reads,
            Err(err) => return server_error(&state, &headers, "proxies.list", &err),
        };

    // The parameters of the current view travel with every pager link,
    // so the filters and the sort survive the paging
    let suffix = list_query_suffix(&filter, order);
    let view_query = format!("page={page}&per_page={}{suffix}", query.per_page);
    let pager = pager_entries(page, pages, &suffix, query.per_page);
    let nav_prev = (page > 1).then(|| list_page_link(&suffix, query.per_page, page - 1));
    let nav_next = (page < pages).then(|| list_page_link(&suffix, query.per_page, page + 1));

    // The country dropdown of the filter panel: a failed read answers
    // like every other query of this screen — the page says so instead of
    // rendering a silently empty dropdown the operator would read as "no
    // countries in the table"
    let countries: Vec<String> = match proxies::distinct_countries(&state.pool).await {
        Ok(countries) => countries,
        Err(err) => return server_error(&state, &headers, "proxies.list", &err),
    };

    let sources = match super::all_sources_for_selects(&state.pool).await {
        Ok(sources) => sources,
        Err(err) => return server_error(&state, &headers, "proxies.list", &err),
    };

    render_html(
        lang.clone(),
        "proxies/list.html",
        &ProxiesListTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "proxies",
            csrf: state.csrf_for(&headers),
            all_statuses: status_options(&query.statuses),
            all_schemes: scheme_options(&query.scheme),
            rows,
            total,
            removed_count,
            detached_count,
            page,
            pages,
            per_page: query.per_page,
            page_sizes: page_size_options(query.per_page),
            pager,
            nav_prev,
            nav_next,
            f_statuses: query.statuses,
            f_scheme: query.scheme,
            f_country: query.country,
            f_source: query.source,
            f_q: query.q,
            f_sort: query.sort,
            f_coverage: query.coverage_label,
            f_speed: query.speed_label,
            f_egress: query.egress,
            view_query,
            countries,
            egress_countries,
            sources,
        },
        StatusCode::OK,
    )
}

#[derive(Template)]
#[template(path = "proxies/detail.html")]
struct ProxyDetailTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    proxy: proxies::ProxyRow,
    /// The credential of the row with its secret masked; the panel never
    /// renders the stored value.
    credential_display: String,
    params_display: String,
    unknown_params_display: String,
    /// Pretty-printed `trace_json` column (the trace fields beyond the
    /// four dedicated ones); empty when the row has none.
    trace_json_display: String,
    /// The stored subscription line with its secrets masked.
    raw_line_display: Option<String>,
    lifecycle: Vec<(String, String)>,
    probes: Vec<probe_repo::ProbeHistoryRow>,
    links: Vec<ProxyLinkRow>,
    unprobeable: bool,
}

impl ProxyDetailTemplate {
    fn flag(&self, country: &Option<String>) -> String {
        flag_for(country)
    }
}

impl_i18n!(ProxyDetailTemplate);

/// The credential of a proxy row as the panel shows it: the secret
/// masked.
///
/// A credential is either `user:pass` (the socks/http style) or a single
/// secret (the uuid of a vless line): with no colon there is no account
/// name to keep, and the whole value is the secret.
fn mask_credential(credential: &str) -> String {
    if credential.is_empty() {
        return String::new();
    }
    match credential.split_once(':') {
        Some((user, password)) => format!("{user}:{}", mask_secret(password)),
        None => mask_secret(credential),
    }
}

/// A proxy line as the panel shows it: the credential of the userinfo
/// masked and the value of every credential-bearing query pair redacted.
fn mask_proxy_line(line: &str) -> String {
    let masked = match userinfo_span(line) {
        Some((start, end)) => {
            let userinfo = &line[start..end];
            format!(
                "{}{}{}",
                &line[..start],
                mask_credential(userinfo),
                &line[end..]
            )
        }
        None => line.to_string(),
    };
    mask_query(&masked)
}

/// The value of every credential-bearing parameter replaced by the
/// redaction marker; the parameters themselves are the diagnostics.
fn mask_param_values(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let value = if is_sensitive_param(key) {
                        serde_json::Value::String(REDACTED.to_string())
                    } else {
                        mask_param_values(value)
                    };
                    (key.clone(), value)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Pretty-print a stored params JSON column with the secrets masked;
/// corrupt JSON is shown verbatim rather than hiding the problem.
fn pretty_params(column: &Option<String>) -> String {
    column
        .as_deref()
        .filter(|text| !text.is_empty())
        .map(|text| {
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .map(|value| mask_param_values(&value))
                .and_then(|value| serde_json::to_string_pretty(&value).ok())
                .unwrap_or_else(|| text.to_string())
        })
        .unwrap_or_default()
}

/// Pretty-print the stored `trace_json` column. Unlike the params blob,
/// nothing here is masked: the column holds only the configured trace
/// fields the probe parsed (`http`, `tls`, `fl`, … — Cloudflare's own
/// diagnostics), and the probe never writes credential-bearing values
/// into it.
fn pretty_trace(column: &Option<String>) -> String {
    column
        .as_deref()
        .filter(|text| !text.is_empty())
        .map(|text| {
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .and_then(|value| serde_json::to_string_pretty(&value).ok())
                .unwrap_or_else(|| text.to_string())
        })
        .unwrap_or_default()
}

pub async fn proxy_detail(
    State(state): State<AdminState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let proxy = match proxies::get_by_id(&state.pool, id).await {
        Ok(Some(proxy)) => proxy,
        Ok(None) => return not_found(lang, "err.proxy_not_found"),
        Err(err) => return server_error(&state, &headers, "proxies.detail", &err),
    };

    // Opening the card refreshes the geo facts from every available
    // GeoLite2 database (City/ASN included), no button to click. The
    // lookup runs in the background: the card renders the stored facts
    // now and shows the fresh ones on the next open
    refresh_geo(&state, proxy.id, &proxy.host);

    // Every value is server-generated (statuses, counters, timestamps,
    // numbers), the template renders them with askama's `| safe` so the
    // timestamp entries can carry their `<time>` elements
    let lifecycle: Vec<(String, String)> = vec![
        (lang.t("common.status").into(), proxy.status.clone()),
        (lang.t("px.fail_count").into(), proxy.fail_count.to_string()),
        (
            lang.t("common.created").into(),
            fmt_ts_element(proxy.created_at),
        ),
        (
            lang.t("common.updated").into(),
            fmt_ts_element(proxy.updated_at),
        ),
        (
            lang.t("px.last_check").into(),
            fmt_opt_ts_element(proxy.last_checked_at),
        ),
        (
            lang.t("px.last_success").into(),
            fmt_opt_ts_element(proxy.last_alive_at),
        ),
        (
            lang.t("px.quarantined_since").into(),
            fmt_opt_ts_element(proxy.quarantined_at),
        ),
        (
            if proxy.ladder_step < 1 {
                lang.t("probe.step_second_chance").to_string()
            } else {
                lang.t_args("probe.step_recheck", &[proxy.ladder_step.to_string()])
            },
            fmt_opt_ts_element(proxy.ladder_at),
        ),
        (
            lang.t("px.removed").into(),
            fmt_opt_ts_element(proxy.removed_at),
        ),
        (
            lang.t("common.latency").into(),
            proxy
                .latency_ms
                .map(|ms| format!("{ms} {}", lang.t("common.ms")))
                .unwrap_or_else(|| NO_VALUE.into()),
        ),
        (
            lang.t("px.speed").into(),
            proxy
                .speed_mbps
                .map(|mbps| format!("{mbps:.1} {}", lang.t("px.speed_unit")))
                .unwrap_or_else(|| NO_VALUE.into()),
        ),
        // When the speed above was measured: a number without its moment
        // cannot be told from a stale one
        (
            lang.t("px.speed_measured").into(),
            fmt_opt_ts_element(proxy.speed_at),
        ),
    ];

    let probes: Vec<probe_repo::ProbeHistoryRow> =
        match probe_repo::recent_for_proxy(&state.pool, id, 20).await {
            Ok(rows) => rows,
            Err(err) => return server_error(&state, &headers, "proxies.detail", &err),
        };

    let links: Vec<ProxyLinkRow> = match proxies::links_with_source_name(&state.pool, id).await {
        Ok(rows) => rows,
        Err(err) => return server_error(&state, &headers, "proxies.detail", &err),
    };

    // Unprobeable badge: the schemes the daemon cannot check
    // stay `unknown`; the tooltip text itself is the px.unprobeable_title
    // catalog entry (admin-facing text must not reference design docs)
    let unprobeable = proxy
        .scheme
        .parse::<Scheme>()
        .is_ok_and(|scheme| !scheme.is_probeable());

    render_html(
        lang.clone(),
        "proxies/detail.html",
        &ProxyDetailTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "proxies",
            csrf: state.csrf_for(&headers),
            credential_display: mask_credential(&proxy.credential),
            params_display: pretty_params(&proxy.params),
            unknown_params_display: pretty_params(&proxy.unknown_params),
            trace_json_display: pretty_trace(&proxy.trace_json),
            raw_line_display: proxy.raw_line.as_deref().map(mask_proxy_line),
            proxy,
            lifecycle,
            probes,
            links,
            unprobeable,
        },
        StatusCode::OK,
    )
}

/// Standalone fragment template for the probe history table; the same
/// markup is `{% include %}`d into the full card, so the initial render and
/// every live refresh stay byte-identical.
#[derive(Template)]
#[template(path = "proxies/_history.html")]
struct ProbeHistoryFragment {
    lang: Lang,
    probes: Vec<probe_repo::ProbeHistoryRow>,
}

impl_i18n!(ProbeHistoryFragment);

/// Live probe-history fragment polled by the proxy card every few seconds.
pub async fn proxy_probe_history(
    State(state): State<AdminState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    // A failed read is not an empty history: it is a broken database and
    // must not render as "the proxy has no checks yet"
    match proxies::get_by_id(&state.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(lang, "err.proxy_not_found"),
        Err(err) => return server_error(&state, &headers, "proxies.history", &err),
    }
    let probes = match probe_repo::recent_for_proxy(&state.pool, id, 20).await {
        Ok(rows) => rows,
        Err(err) => return server_error(&state, &headers, "proxies.history", &err),
    };
    render_html(
        lang.clone(),
        "proxies/_history.html",
        &ProbeHistoryFragment { lang, probes },
        StatusCode::OK,
    )
}

/// Physically delete every `removed` proxy (and, via cascade, its links and
/// probe history). Guarded by a confirmation dialog in the UI.
pub async fn proxies_purge_removed(
    State(state): State<AdminState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let deleted = match proxies::purge_removed(&state.pool).await {
        Ok(deleted) => deleted,
        Err(err) => return server_error(&state, &headers, "proxies.purge_removed", &err),
    };
    // The peer names who ran the destructive action: the purge cannot be
    // undone
    tracing::info!(deleted, peer = %peer, "purged removed proxies");
    let fragment = format!(
        "<span class=\"badge on\">{}</span>",
        lang.t("px.purged_rows").replace("{}", &deleted.to_string())
    );
    action_response(
        is_htmx(&headers),
        &format!("/admin/proxies{}", list_view_target(&form)),
        fragment,
        &lang
            .t("px.purged_toast")
            .replace("{}", &deleted.to_string()),
    )
}

// Bulk cleanup: every action below transitions rows into the terminal
// `removed` status, they never delete. The physical cleanup stays the
// single «purge removed» button, so each action is reversible via the
// per-proxy «reset status» until purged.

/// Shared tail of the parameterless cleanup handlers: run the repo
/// transition, log it and answer with the count badge + toast. The
/// redirect carries the view the dialog was opened from (the hidden
/// `view` field), so the operator lands back on the filtered list.
macro_rules! bulk_cleanup_handler {
    ($name:ident, $repo_fn:ident, $log_msg:literal) => {
        pub async fn $name(
            State(state): State<AdminState>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
            headers: HeaderMap,
            Form(form): Form<Vec<(String, String)>>,
        ) -> Response {
            let lang = state.locales.lang_from_headers(&headers);
            let moved = match proxies::$repo_fn(&state.pool).await {
                Ok(moved) => moved,
                Err(err) => return server_error(&state, &headers, "proxies.bulk_revival", &err),
            };
            tracing::info!(moved, peer = %peer, $log_msg);
            let fragment = format!(
                "<span class=\"badge removed\">{}</span>",
                lang.t("px.cleanup_moved_rows")
                    .replace("{}", &moved.to_string())
            );
            action_response(
                is_htmx(&headers),
                &format!("/admin/proxies{}", list_view_target(&form)),
                fragment,
                &lang
                    .t("px.cleanup_moved_toast")
                    .replace("{}", &moved.to_string()),
            )
        }
    };
}

bulk_cleanup_handler!(
    proxies_quarantine_to_removed,
    quarantine_to_removed,
    "moved quarantined proxies to removed"
);
bulk_cleanup_handler!(
    proxies_remove_alive_no_country,
    remove_alive_without_country,
    "removed alive proxies without country"
);
bulk_cleanup_handler!(
    proxies_remove_unprobeable,
    remove_unprobeable_unknown,
    "removed unprobeable unknown proxies"
);
bulk_cleanup_handler!(
    proxies_remove_detached,
    remove_detached,
    "removed proxies without a source link"
);

/// Normalize an AS number typed into the cleanup form: accepts both
/// `24940` and `AS24940`, returns the canonical `AS{n}` text the
/// `geo_asn` column stores. `None` when the input is not a plain AS
/// number (empty, non-digits, too long).
fn normalize_asn(input: &str) -> Option<String> {
    fumox_core::geo::canonical_asn(input)
}

/// The country form field: the shared parser of the core model
/// ([`CountryCode`]), `None` when the operator typed something that is
/// not a two-letter code. The same rule the profile allowlist and the
/// import validation apply, so a code one path accepts another cannot
/// refuse.
fn normalize_country(raw: &str) -> Option<String> {
    CountryCode::parse(raw).map(|code| code.as_str().to_string())
}

/// The raw text of one keyed form field (absent = empty).
fn keyed_form_raw(form: &[(String, String)], field: &str) -> String {
    form.iter()
        .find(|(k, _)| k == field)
        .map(|(_, v)| v.as_str())
        .unwrap_or_default()
        .to_string()
}

/// The rejection toast of the ASN form: the format rule, no substitution.
fn reject_asn_message(lang: &Lang, _raw: &str) -> String {
    lang.t("val.asn_format").to_string()
}

/// The rejection toast of the country form: names the rejected value.
fn reject_country_message(lang: &Lang, raw: &str) -> String {
    lang.t("val.country_format")
        .replace("{}", &raw.trim().to_ascii_uppercase())
}

/// The shared answer of the keyed bulk handlers: the count badge (the
/// field value substituted into the localized text), the toast, and the
/// redirect back to the view the dialog was opened from (the hidden
/// `view` field).
#[allow(clippy::too_many_arguments)]
fn keyed_action_response(
    headers: &HeaderMap,
    lang: &Lang,
    rows_key: &str,
    subst: &str,
    value: &str,
    count: u64,
    badge_class: &str,
    toast_key: &str,
    form: &[(String, String)],
) -> Response {
    let fragment = format!(
        "<span class=\"badge {badge_class}\">{}</span>",
        lang.t(rows_key)
            .replace("{}", &count.to_string())
            .replace(subst, value)
    );
    action_response(
        is_htmx(headers),
        &format!("/admin/proxies{}", list_view_target(form)),
        fragment,
        &lang.t(toast_key).replace("{}", &count.to_string()),
    )
}

/// Shared tail of the four keyed (ASN/country) cleanup and revival
/// handlers, parameterized by the form field, its normalizer, the
/// rejection message, the repo transition, the error key, the badge key
/// and its substitution: parse the field, run the transition, log the
/// move with the peer and answer through [`keyed_action_response`]. The
/// `revive` arm moves rows back to `unknown` and hands their ids to the
/// probe queue; the `cleanup` arm soft-removes them.
macro_rules! keyed_bulk_handler {
    (
        $(#[$meta:meta])*
        $name:ident, $field:ident, $normalize:expr, $reject:expr, $reject_log:literal,
        $repo_fn:ident, $err_key:literal, $log_msg:literal, $rows_key:literal,
        $subst:literal, revive
    ) => {
        $(#[$meta])*
        pub async fn $name(
            State(state): State<AdminState>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
            headers: HeaderMap,
            Form(form): Form<Vec<(String, String)>>,
        ) -> Response {
            let lang = state.locales.lang_from_headers(&headers);
            let raw = keyed_form_raw(&form, stringify!($field));
            let Some(value) = ($normalize)(&raw) else {
                // The (truncated) rejected value names what the operator
                // actually sent, so the log line is actionable
                tracing::info!(input = %raw.chars().take(32).collect::<String>(), $reject_log);
                return action_response_err(
                    is_htmx(&headers),
                    &format!("/admin/proxies{}", list_view_target(&form)),
                    String::new(),
                    &($reject)(&lang, &raw),
                );
            };
            let outcome = match proxies::$repo_fn(&state.pool, &value, now_ts()).await {
                Ok(outcome) => outcome,
                Err(err) => return server_error(&state, &headers, $err_key, &err),
            };
            let revived = outcome.revived;
            tracing::info!($field = %value, revived, peer = %peer, $log_msg);
            enqueue_revived(&state, &outcome.ids).await;
            keyed_action_response(
                &headers,
                &lang,
                $rows_key,
                $subst,
                &value,
                revived,
                "unknown",
                "px.revive_moved_toast",
                &form,
            )
        }
    };
    (
        $(#[$meta:meta])*
        $name:ident, $field:ident, $normalize:expr, $reject:expr, $reject_log:literal,
        $repo_fn:ident, $err_key:literal, $log_msg:literal, $rows_key:literal,
        $subst:literal, cleanup
    ) => {
        $(#[$meta])*
        pub async fn $name(
            State(state): State<AdminState>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
            headers: HeaderMap,
            Form(form): Form<Vec<(String, String)>>,
        ) -> Response {
            let lang = state.locales.lang_from_headers(&headers);
            let raw = keyed_form_raw(&form, stringify!($field));
            let Some(value) = ($normalize)(&raw) else {
                // The (truncated) rejected value names what the operator
                // actually sent, so the log line is actionable
                tracing::info!(input = %raw.chars().take(32).collect::<String>(), $reject_log);
                return action_response_err(
                    is_htmx(&headers),
                    &format!("/admin/proxies{}", list_view_target(&form)),
                    String::new(),
                    &($reject)(&lang, &raw),
                );
            };
            let moved = match proxies::$repo_fn(&state.pool, &value).await {
                Ok(moved) => moved,
                Err(err) => return server_error(&state, &headers, $err_key, &err),
            };
            tracing::info!($field = %value, moved, peer = %peer, $log_msg);
            keyed_action_response(
                &headers,
                &lang,
                $rows_key,
                $subst,
                &value,
                moved,
                "removed",
                "px.cleanup_moved_toast",
                &form,
            )
        }
    };
}

keyed_bulk_handler!(
    /// Move every `alive` proxy of one autonomous system into `removed`
    /// (cleanup panel). The form field `asn` accepts `24940` and `AS24940`.
    proxies_remove_alive_by_asn,
    asn,
    normalize_asn,
    reject_asn_message,
    "cleanup by ASN rejected: invalid input",
    remove_alive_by_asn,
    "proxies.remove_by_asn",
    "removed alive proxies by ASN",
    "px.cleanup_asn_rows",
    "{asn}",
    cleanup
);

keyed_bulk_handler!(
    /// Move every `alive` proxy of one country into `removed` (cleanup
    /// panel). The form field `country` must be a 2-letter ISO code
    /// offered by the country dropdown.
    proxies_remove_alive_by_country,
    country,
    normalize_country,
    reject_country_message,
    "cleanup by country rejected: invalid input",
    remove_alive_by_country,
    "proxies.remove_by_country",
    "removed alive proxies by country",
    "px.cleanup_country_rows",
    "{country}",
    cleanup
);

// Bulk revival: every action below moves rows *back* to `unknown`, the
// inverse of the cleanup panel. Revived ids are enqueued into
// `probe_requests` so the probe daemon picks them up on its next cycle
// (the same handoff the ingest path uses for
// `[ingest].removed_as_unknown`).

/// Hand-off budget for the bulk revivals: a fixed, generous cap so the
/// operator's `[ingest].refresh_check_limit` cannot silently disable the
/// hand-off (`0` disables the *ingest* queue, and reusing it here used to
/// turn every revival click into a success toast that enqueued nothing).
/// The cap is the configured ceiling of the ingest knob
/// ([`fumox_core::config::bounds::REFRESH_CHECK_LIMIT_MAX`], the same
/// number `repo::proxies::REVIVED_ID_CAP` uses); ids beyond it are
/// not lost, they simply wait in the random sample as before.
const REVIVE_ENQUEUE_LIMIT: u32 = fumox_core::config::bounds::REFRESH_CHECK_LIMIT_MAX as u32;

/// Enqueue revived ids for priority probing. Failures are logged and
/// never fail the revival: the proxy sits in the random sample until
/// `select_t1_candidates` happens to draw it. The reverse is not true:
/// `enqueue_checks` silently drops ids whose status drifted away from
/// `unknown`, so a successful enqueue is a stronger guarantee than a
/// missed one.
async fn enqueue_revived(state: &AdminState, ids: &[i64]) {
    if ids.is_empty() {
        return;
    }
    if let Err(err) =
        probe_repo::enqueue_checks(&state.pool, ids, REVIVE_ENQUEUE_LIMIT, now_ts()).await
    {
        // The scale matters: a click that revived hundreds of rows and
        // enqueued none of them reads very different from one lost row
        tracing::warn!(error = %err, ids = ids.len(), "failed to enqueue revived proxies");
    }
}

/// Shared tail of the parameterless revival handlers: run the repo
/// transition (which returns the revived ids), enqueue them for
/// priority probing, log the count, answer with the badge + toast. The
/// redirect carries the view the dialog was opened from (the hidden
/// `view` field), so the operator lands back on the filtered list.
macro_rules! bulk_revival_handler {
    ($name:ident, $repo_fn:ident, $log_msg:literal, $rows_key:literal) => {
        pub async fn $name(
            State(state): State<AdminState>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
            headers: HeaderMap,
            Form(form): Form<Vec<(String, String)>>,
        ) -> Response {
            let lang = state.locales.lang_from_headers(&headers);
            let outcome = match proxies::$repo_fn(&state.pool, now_ts()).await {
                Ok(outcome) => outcome,
                Err(err) => return server_error(&state, &headers, "proxies.bulk_revival", &err),
            };
            let revived = outcome.revived;
            tracing::info!(revived, peer = %peer, $log_msg);
            enqueue_revived(&state, &outcome.ids).await;
            let fragment = format!(
                "<span class=\"badge unknown\">{}</span>",
                lang.t($rows_key).replace("{}", &revived.to_string())
            );
            action_response(
                is_htmx(&headers),
                &format!("/admin/proxies{}", list_view_target(&form)),
                fragment,
                &lang
                    .t("px.revive_moved_toast")
                    .replace("{}", &revived.to_string()),
            )
        }
    };
}

bulk_revival_handler!(
    proxies_revive_removed_never_checked,
    revive_removed_never_checked,
    "revived removed proxies that were never checked",
    "px.revive_never_checked_rows"
);
bulk_revival_handler!(
    proxies_revive_quarantine,
    revive_quarantine,
    "revived quarantined proxies to unknown",
    "px.revive_quarantine_rows"
);

keyed_bulk_handler!(
    /// Move every `removed` proxy of one autonomous system back to
    /// `unknown` (revival panel). The form field `asn` accepts `24940`
    /// and `AS24940`; the canonical `AS{n}` form is built once before
    /// the SQL.
    proxies_revive_removed_by_asn,
    asn,
    normalize_asn,
    reject_asn_message,
    "revival by ASN rejected: invalid input",
    revive_removed_by_asn,
    "proxies.revive_by_asn",
    "revived removed proxies by ASN",
    "px.revive_asn_rows",
    "{asn}",
    revive
);

keyed_bulk_handler!(
    /// Move every `removed` proxy of one country back to `unknown`
    /// (revival panel). The form field `country` must be a 2-letter ISO
    /// code offered by the country dropdown.
    proxies_revive_removed_by_country,
    country,
    normalize_country,
    reject_country_message,
    "revival by country rejected: invalid input",
    revive_removed_by_country,
    "proxies.revive_by_country",
    "revived removed proxies by country",
    "px.revive_country_rows",
    "{country}",
    revive
);

/// The `#status-badge` swap fragment for a row an action left alone,
/// same shape the detail template renders: the form's `hx-target` points
/// at the wrapper, so a refusal has to answer with it or the button dies.
/// The class is picked from the status value, never interpolated.
///
/// The badge vocabulary is the status model of the core: a value outside
/// it is not a status, and the badge falls back to `unknown`.
fn status_badge(lang: &Lang, status: &str) -> String {
    let (class, key) = match status.parse::<ProxyStatus>() {
        Ok(ProxyStatus::Alive) => ("alive", "common.status_alive"),
        Ok(ProxyStatus::Ready) => ("ready", "common.status_ready"),
        Ok(ProxyStatus::Quarantine) => ("quarantine", "common.status_quarantine"),
        Ok(ProxyStatus::Removed) => ("removed", "common.status_removed"),
        _ => ("unknown", "common.status_unknown"),
    };
    format!(
        r#"<span id="status-badge" aria-live="polite" aria-atomic="true"><span class="badge {class}">{}</span></span>"#,
        lang.t(key)
    )
}

/// Manual "reset status": back to a pristine `unknown`,
/// the probe daemon picks the proxy up on its next cycle.
pub async fn proxy_reset(
    State(state): State<AdminState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    match proxies::reset_status(&state.pool, id).await {
        Ok(true) => {}
        // `false` is a gone row or one no probe lane can reach; only the first is a 404
        Ok(false) => match proxies::get_by_id(&state.pool, id).await {
            Ok(Some(row)) => {
                tracing::info!(
                    proxy_id = id,
                    status = %row.status,
                    "proxy status reset refused: no probe lane can reach the row"
                );
                return action_response_err(
                    is_htmx(&headers),
                    &format!("/admin/proxies/{id}"),
                    status_badge(&lang, &row.status),
                    lang.t("px.reset_unreachable"),
                );
            }
            Ok(None) => return not_found(lang, "err.proxy_not_found"),
            Err(err) => return server_error(&state, &headers, "proxies.reset", &err),
        },
        Err(err) => return server_error(&state, &headers, "proxies.reset", &err),
    }
    tracing::info!(proxy_id = id, "proxy status reset");
    action_response(
        is_htmx(&headers),
        &format!("/admin/proxies/{id}"),
        // The wrapper id must survive the swap: the form's hx-target points
        // at it, so losing it kills the button for every subsequent click
        // The aria attributes keep the initial template's announcements
        // The badge is the shared one: a reset lands on `unknown`, so the
        // success branch renders the same fragment the refusals do
        status_badge(&lang, "unknown"),
        lang.t("px.reset_toast"),
    )
}

/// Manual "measure speed now": make the row the first candidate of the
/// next T2 batch and force it into the speed plan by clearing its
/// measurement stamps. The status is not touched — a measurement is a
/// metric, never a verdict.
pub async fn proxy_measure_speed(
    State(state): State<AdminState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    match proxies::request_speed_measurement(&state.pool, id).await {
        Ok(true) => {
            tracing::info!(proxy_id = id, "proxy speed measurement requested");
            action_response(
                is_htmx(&headers),
                &format!("/admin/proxies/{id}"),
                String::new(),
                lang.t("px.speed_request_toast"),
            )
        }
        Ok(false) => match proxies::get_by_id(&state.pool, id).await {
            Ok(Some(_)) => action_response_err(
                is_htmx(&headers),
                &format!("/admin/proxies/{id}"),
                String::new(),
                lang.t("px.speed_request_unreachable"),
            ),
            Ok(None) => not_found(lang, "err.proxy_not_found"),
            Err(err) => server_error(&state, &headers, "proxies.measure_speed", &err),
        },
        Err(err) => server_error(&state, &headers, "proxies.measure_speed", &err),
    }
}

/// Refresh the geo facts of one proxy (Country, City, ASN, every GeoLite2
/// database in `[geo].db_dir` contributes, the same merge the pipeline
/// resolver uses) and store them.
///
/// The lookup runs in the background: a DNS timeout must not hold the
/// response of the card that triggered it, and the card renders the
/// stored facts right away. A host that does not resolve keeps its stored
/// facts, an empty stamp must never wipe them; the resolver's DNS+lookup
/// cache (negative results included) makes repeat opens cheap.
///
/// The handle is returned for the callers that want to wait for the
/// write; the request path drops it and the task runs detached.
fn refresh_geo(state: &AdminState, proxy_id: i64, host: &str) -> tokio::task::JoinHandle<()> {
    if !state.geo_full.is_active() {
        return tokio::spawn(async {});
    }
    let pool = state.pool.clone();
    let resolver = state.geo_full.clone();
    let host = host.to_string();
    tokio::spawn(async move {
        let Some(info) = resolver.resolve(&host).await else {
            return;
        };
        let stamp = proxies::GeoStamp::from_info(&info);
        if let Err(err) = proxies::update_geo_full(&pool, proxy_id, &stamp, &info.ip).await {
            tracing::warn!(proxy_id, error = %err, "card geo refresh failed");
            return;
        }
        tracing::debug!(proxy_id, host = %host, "card geo refreshed");
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::handlers::PAGE_SIZE;

    /// The credential of a proxy card is a secret: the card shows the
    /// mask, never the stored value. A `user:pass` credential keeps the
    /// account name (it tells the operator which account it is); a
    /// credential without a colon is a single secret (the uuid of a
    /// vless line) and is masked whole.
    #[test]
    fn the_credential_is_masked() {
        assert_eq!(mask_credential("user:secret123"), "user:sec…••••");
        assert_eq!(mask_credential("a-very-long-uuid"), "a-v…••••");
        // A short credential is hidden entirely
        assert_eq!(mask_credential("ab:cd"), "ab:••••");
        // No credential, no mask
        assert_eq!(mask_credential(""), "");
    }

    /// The stored subscription line carries the credential in its
    /// userinfo and the token in its query: the card shows both masked.
    #[test]
    fn the_raw_line_is_masked() {
        let line = "vless://user:secret123@example.com:443?token=ABC&type=ws#node";
        let masked = mask_proxy_line(line);
        assert!(!masked.contains("secret123"), "{masked}");
        assert!(!masked.contains("ABC"), "{masked}");
        // The parts that are not secrets survive: they are the
        // diagnostics of the line
        assert!(masked.contains("vless://user:"), "{masked}");
        assert!(masked.contains("@example.com:443"), "{masked}");
        assert!(masked.contains("type=ws"), "{masked}");
        assert!(masked.contains("token=[redacted]"), "{masked}");
    }

    /// The parameters of a proxy row are a JSON blob; the credential-
    /// bearing ones are redacted and the rest survive.
    #[test]
    fn the_secret_parameters_are_redacted() {
        let params = serde_json::json!({
            "password": "secret",
            "username": "user",
            "tls": {"sni": "example.com"},
            "nested": {"api_key": "ABC"},
        });
        let masked = mask_param_values(&params);
        assert_eq!(masked["password"], serde_json::json!("[redacted]"));
        assert_eq!(masked["username"], serde_json::json!("user"));
        assert_eq!(masked["nested"]["api_key"], serde_json::json!("[redacted]"));
        assert_eq!(masked["tls"]["sni"], serde_json::json!("example.com"));
    }

    /// The pretty-printed parameters of the card carry the same masks:
    /// the JSON blob is rendered from the masked value, not from the
    /// stored one.
    #[test]
    fn the_pretty_printed_parameters_are_masked() {
        let column = serde_json::json!({"password": "secret", "host": "example.com"}).to_string();
        let pretty = pretty_params(&Some(column));
        assert!(!pretty.contains("secret"), "{pretty}");
        assert!(pretty.contains("example.com"), "{pretty}");
        // A corrupt column is shown verbatim: hiding the problem would
        // leave the operator without a clue
        assert_eq!(
            pretty_params(&Some("not json".to_string())),
            "not json".to_string()
        );
    }

    /// The trace blob is rendered without masking (the probe writes only
    /// Cloudflare's own diagnostics into it) and an empty or missing
    /// column renders as nothing — the card hides the section wholesale.
    #[test]
    fn the_trace_blob_pretty_prints_without_masks() {
        let column = serde_json::json!({"http": "h2", "fl": "419f41"}).to_string();
        let pretty = pretty_trace(&Some(column));
        assert!(pretty.contains("\"http\": \"h2\""), "{pretty}");
        // Missing and empty columns both hide the section
        assert_eq!(pretty_trace(&None), "");
        assert_eq!(pretty_trace(&Some(String::new())), "");
    }

    /// The numbered pager shows the first and the last page, the pages
    /// around the one on screen, and a gap where the pages in between are
    /// left out. A short list shows every page.
    #[test]
    fn the_numbered_pager_shows_the_pages_around_the_one_on_screen() {
        assert_eq!(pager_pages(1, 1), vec![1]);
        assert_eq!(pager_pages(1, 3), vec![1, 2, 3]);
        assert_eq!(pager_pages(3, 3), vec![1, 2, 3]);
        // A long list: the two ends and the window around the current page
        assert_eq!(pager_pages(10, 20), vec![1, 8, 9, 10, 11, 12, 20]);
        // The last page keeps its window
        assert_eq!(pager_pages(20, 20), vec![1, 18, 19, 20]);

        // The pages the pager leaves out become a gap
        let entries = pager_entries(10, 20, "", 50);
        assert_eq!(
            entries
                .iter()
                .filter(|entry| matches!(entry, PagerEntry::Gap))
                .count(),
            2
        );
        // A short list has no gap at all
        assert!(
            pager_entries(2, 3, "", 50)
                .iter()
                .all(|entry| matches!(entry, PagerEntry::Page(..)))
        );
    }

    /// The page on screen is the one the pager marks as current, and the
    /// page number is the one the link asks for.
    #[test]
    fn the_numbered_pager_marks_the_page_on_screen() {
        let entries = pager_entries(2, 5, "", 50);
        let current: Vec<i64> = entries
            .iter()
            .filter_map(|entry| match entry {
                PagerEntry::Page(number, _, current) if *current => Some(*number),
                _ => None,
            })
            .collect();
        assert_eq!(current, vec![2]);
    }

    #[test]
    fn proxy_speed_renders_with_one_decimal() {
        let lang = test_lang();
        let template = ProxiesListTemplate {
            lang: lang.clone(),
            langs: Vec::new(),
            theme: theme::from_headers(&HeaderMap::new()),
            active: "proxies",
            csrf: String::new(),
            rows: Vec::new(),
            total: 0,
            removed_count: 0,
            detached_count: 0,
            page: 1,
            pages: 1,
            per_page: PAGE_SIZE,
            page_sizes: page_size_options(PAGE_SIZE),
            pager: Vec::new(),
            nav_prev: None,
            nav_next: None,
            f_statuses: Vec::new(),
            f_scheme: String::new(),
            f_country: String::new(),
            f_source: String::new(),
            f_q: String::new(),
            f_sort: "updated".into(),
            f_coverage: String::new(),
            f_speed: String::new(),
            f_egress: String::new(),
            view_query: String::new(),
            all_statuses: Vec::new(),
            all_schemes: Vec::new(),
            countries: Vec::new(),
            egress_countries: Vec::new(),
            sources: Vec::new(),
        };
        assert_eq!(template.speed_cell(&48.0), "48.0");
        assert_eq!(template.speed_cell(&18.63), "18.6");
        assert_eq!(template.speed_cell(&0.04), "0.0");
    }

    fn test_lang() -> Lang {
        crate::admin::i18n::Locales::load(std::path::Path::new("/nonexistent")).default_lang()
    }

    /// A rendered page without a single tag: every attribute value (the
    /// `title` tooltips included) is gone, so what is left is what the
    /// operator reads without hovering.
    fn visible_text(html: &str) -> String {
        let mut text = String::new();
        let mut rest = html;
        while let Some(start) = rest.find('<') {
            text.push_str(&rest[..start]);
            rest = &rest[start..];
            // Skip the tag, honouring quoted attribute values so a `>`
            // inside one does not end it early.
            let mut quote: Option<char> = None;
            let mut end = rest.len();
            for (index, ch) in rest.char_indices() {
                match quote {
                    Some(open) if ch == open => quote = None,
                    Some(_) => {}
                    None if ch == '"' || ch == '\'' => quote = Some(ch),
                    None if ch == '>' => {
                        end = index + 1;
                        break;
                    }
                    None => {}
                }
            }
            rest = &rest[end..];
        }
        text.push_str(rest);
        text
    }

    /// The Egress and Speed column hints are not hover-only: a touch
    /// device cannot open a `title` tooltip, so the panel that holds the
    /// table has to render both facts as visible text as well. The
    /// filter form's own "Speed measurement" label sits outside that
    /// panel and does not count.
    #[test]
    fn the_egress_and_speed_hints_are_visible_text_beside_the_table() {
        let lang = test_lang();
        let template = ProxiesListTemplate {
            lang: lang.clone(),
            langs: Vec::new(),
            theme: theme::from_headers(&HeaderMap::new()),
            active: "proxies",
            csrf: String::new(),
            rows: vec![ProxyListRow {
                id: 1,
                scheme: "vless".into(),
                name: "node".into(),
                host: "example.com".into(),
                port: 443,
                status: "alive".into(),
                latency_ms: Some(10),
                geo_country: Some("DE".into()),
                speed_mbps: Some(48.0),
                egress_country: Some("NL".into()),
                cf_colo: Some("AMS".into()),
                updated_at: 0,
                t1_checked: true,
                t2_checked: false,
                detached: false,
            }],
            total: 1,
            removed_count: 0,
            detached_count: 0,
            page: 1,
            pages: 1,
            per_page: PAGE_SIZE,
            page_sizes: page_size_options(PAGE_SIZE),
            pager: Vec::new(),
            nav_prev: None,
            nav_next: None,
            f_statuses: Vec::new(),
            f_scheme: String::new(),
            f_country: String::new(),
            f_source: String::new(),
            f_q: String::new(),
            f_sort: "updated".into(),
            f_coverage: String::new(),
            f_speed: String::new(),
            f_egress: String::new(),
            view_query: String::new(),
            all_statuses: Vec::new(),
            all_schemes: Vec::new(),
            countries: Vec::new(),
            egress_countries: Vec::new(),
            sources: Vec::new(),
        };
        let html = template.render().expect("the proxy list renders");

        let table = html
            .find("<table class=\"data\">")
            .expect("a list with rows renders its table");
        let panel = html[..table]
            .rfind("<div class=\"panel\">")
            .expect("the table sits in a panel");
        let visible = visible_text(&html[panel..]);
        let keys = ["px.egress_hint", "px.speed_filter_label"];
        let hover_only: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|key| !visible.contains(lang.t(key)))
            .collect();
        assert!(
            hover_only.is_empty(),
            "hover-only hints: the panel with the table must show {hover_only:?} as visible text, \
             not just inside a title tooltip"
        );
    }

    /// The AS-number normalizer behind the cleanup/revival forms: both
    /// spellings (bare digits and `AS`-prefixed, any case, padded) land
    /// on the canonical `AS{n}` text, and anything else is refused.
    #[test]
    fn normalize_asn_accepts_both_spellings_and_refuses_the_rest() {
        for raw in ["24940", "AS24940", "as24940", " AS24940 "] {
            assert_eq!(
                normalize_asn(raw),
                Some("AS24940".to_string()),
                "{raw:?} must normalize"
            );
        }
        for raw in ["", "AS", "AS-1", "12345678901"] {
            assert_eq!(normalize_asn(raw), None, "{raw:?} must be refused");
        }
    }

    /// The badge swap fragment carries the ids and aria attributes the
    /// detail template renders and the form's `hx-target` points at, and
    /// the class follows the status value, never an interpolated one.
    #[test]
    fn the_status_badge_carries_the_swap_contract_for_every_status() {
        let lang = test_lang();
        for (status, class, key) in [
            ("alive", "alive", "common.status_alive"),
            ("ready", "ready", "common.status_ready"),
            ("quarantine", "quarantine", "common.status_quarantine"),
            ("removed", "removed", "common.status_removed"),
            ("unknown", "unknown", "common.status_unknown"),
        ] {
            let badge = status_badge(&lang, status);
            assert!(
                badge.contains(r#"id="status-badge""#),
                "{status}: the wrapper id must survive the swap: {badge}"
            );
            assert!(
                badge.contains(r#"aria-live="polite""#),
                "{status}: the aria attributes keep the announcements: {badge}"
            );
            assert!(badge.contains(r#"aria-atomic="true""#), "{status}: {badge}");
            assert!(
                badge.contains(&format!(r#"<span class="badge {class}">"#)),
                "{status}: the class follows the status: {badge}"
            );
            assert!(
                badge.contains(lang.t(key)),
                "{status}: the localized label is there: {badge}"
            );
        }
    }

    /// The empty-state "clear filters" link appears exactly when a
    /// filter narrows the list: every filter field alone activates it,
    /// and a bare list (sorting alone never hides rows) never does.
    #[test]
    fn filters_active_tracks_every_filter_field() {
        let lang = test_lang();
        let template = |f_statuses: Vec<String>,
                        f_scheme: &str,
                        f_country: &str,
                        f_source: &str,
                        f_q: &str,
                        f_coverage: &str,
                        f_speed: &str,
                        f_egress: &str| {
            ProxiesListTemplate {
                lang: lang.clone(),
                langs: Vec::new(),
                theme: theme::from_headers(&HeaderMap::new()),
                active: "proxies",
                csrf: String::new(),
                rows: Vec::new(),
                total: 0,
                removed_count: 0,
                detached_count: 0,
                page: 1,
                pages: 1,
                per_page: PAGE_SIZE,
                page_sizes: page_size_options(PAGE_SIZE),
                pager: Vec::new(),
                nav_prev: None,
                nav_next: None,
                f_statuses,
                f_scheme: f_scheme.into(),
                f_country: f_country.into(),
                f_source: f_source.into(),
                f_q: f_q.into(),
                f_sort: "updated".into(),
                f_coverage: f_coverage.into(),
                f_speed: f_speed.into(),
                f_egress: f_egress.into(),
                view_query: String::new(),
                all_statuses: Vec::new(),
                all_schemes: Vec::new(),
                countries: Vec::new(),
                egress_countries: Vec::new(),
                sources: Vec::new(),
            }
        };

        assert!(!template(Vec::new(), "", "", "", "", "", "", "").filters_active());
        assert!(template(vec!["alive".into()], "", "", "", "", "", "", "").filters_active());
        assert!(template(Vec::new(), "vless", "", "", "", "", "", "").filters_active());
        assert!(template(Vec::new(), "", "DE", "", "", "", "", "").filters_active());
        assert!(template(Vec::new(), "", "", "src1", "", "", "", "").filters_active());
        assert!(template(Vec::new(), "", "", "", "node", "", "", "").filters_active());
        assert!(template(Vec::new(), "", "", "", "", "t1_only", "", "").filters_active());
        assert!(template(Vec::new(), "", "", "", "", "", "measured", "").filters_active());
        assert!(template(Vec::new(), "", "", "", "", "", "", "DE").filters_active());
    }

    /// The bulk actions redirect back to the view the dialog was opened
    /// from: the hidden `view` field is rebuilt pair by pair from the
    /// allow-listed keys with every value decoded once and re-encoded, so
    /// a crafted field cannot smuggle another key, a path or raw markup
    /// into the redirect.
    #[test]
    fn the_bulk_redirect_rebuilds_the_view_from_allow_listed_keys() {
        let form = vec![
            ("_csrf".to_string(), "t".to_string()),
            (
                "view".to_string(),
                "status=alive&status=quarantine&q=node%20one&page=2&per_page=25".to_string(),
            ),
        ];
        assert_eq!(
            list_view_target(&form),
            "?status=alive&status=quarantine&q=node%20one&page=2&per_page=25"
        );

        // Unknown keys, a path-ish pair and a bare word do not survive
        let crafted = vec![(
            "view".to_string(),
            "x=1&token=secret&/../evil=1&junk&country=DE".to_string(),
        )];
        assert_eq!(list_view_target(&crafted), "?country=DE");

        // No view field at all: the bare list
        assert_eq!(list_view_target(&[("_csrf".into(), "t".into())]), "");
    }

    /// The page links carry the page number, the page size and the
    /// parameters of the current view, so a filtered list stays filtered
    /// and keeps its page size while it is paged.
    #[test]
    fn the_page_links_carry_the_page_size_and_the_filters() {
        let filter = ProxyListFilter {
            statuses: vec!["alive".into()],
            scheme: String::new(),
            country: "DE".into(),
            source_id: String::new(),
            query: "node one".into(),
            coverage: Some(CheckCoverage::T1Only),
            speed_measured: None,
            egress_country: String::new(),
        };
        let suffix = list_query_suffix(&filter, ProxyListOrder::Latency);
        assert_eq!(
            suffix, "&status=alive&country=DE&q=node%20one&coverage=t1%5Fonly&sort=latency",
            "the filters and the sort travel with the link"
        );

        let link = list_page_link(&suffix, 25, 3);
        assert!(
            link.starts_with("/admin/proxies?page=3&per_page=25"),
            "{link}"
        );
        assert!(link.ends_with(&suffix), "{link}");

        // Every page of the pager links to a page of the same view
        for entry in pager_entries(3, 7, &suffix, 25) {
            let PagerEntry::Page(number, link, _) = entry else {
                continue;
            };
            assert!(link.contains(&format!("page={number}")), "{link}");
            assert!(link.contains("per_page=25"), "{link}");
            assert!(link.ends_with(&suffix), "{link}");
        }
    }

    /// The page size the operator picked survives the view: the picker
    /// offers the sizes of the panel and marks the one in use.
    #[test]
    fn the_page_size_picker_marks_the_size_in_use() {
        let options = page_size_options(25);
        assert!(options.contains(&(25, true)), "{options:?}");
        assert!(options.contains(&(50, false)), "{options:?}");
        // The default of the list is one of the offered sizes
        assert!(
            options.iter().any(|(size, _)| *size == PAGE_SIZE),
            "{options:?}"
        );
        // A size outside the offered ones is shown as the size in use
        let options = page_size_options(7);
        assert!(options.contains(&(7, true)), "{options:?}");
        assert_eq!(options.len(), PAGE_SIZES.len() + 1, "{options:?}");
    }

    /// The page parameter of the query string is the page the list shows:
    /// a page below the first one falls back to the first one, and a
    /// value that is not a number is no page at all.
    #[test]
    fn the_page_parameter_of_the_query_is_read() {
        use axum::extract::Query;

        let page_of = |uri: &str| {
            let uri: axum::http::Uri = uri.parse().expect("uri parses");
            let Query(pairs) = Query::<QueryPairs>::try_from_uri(&uri).expect("query parses");
            ListViewQuery::from_params(&pairs).page
        };
        assert_eq!(page_of("/admin/proxies"), 1);
        assert_eq!(page_of("/admin/proxies?page=3"), 3);
        assert_eq!(page_of("/admin/proxies?page=0"), 1);
        assert_eq!(page_of("/admin/proxies?page=-2"), 1);
        assert_eq!(page_of("/admin/proxies?page=abc"), 1);
    }

    /// The workspace `config/` directory with the gitignored GeoLite2 files
    /// (the test skips itself when it is empty, CI runs without them), the
    /// same fixture convention as the resolver tests in `fumox-core::geo`.
    fn workspace_db_dir() -> Option<std::path::PathBuf> {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config");
        let has_any = ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"]
            .iter()
            .any(|name| dir.join(name).is_file());
        has_any.then(|| dir.canonicalize().unwrap())
    }

    /// An admin state on a throwaway database, with the card resolver
    /// pointed at the workspace GeoLite2 files. `None` when none are
    /// present. The dir guard travels with the state: keep it in scope
    /// while the pool is in use.
    async fn geo_card_state() -> Option<(fumox_core::tempdir_lite::TempDir, AdminState)> {
        let db_dir = workspace_db_dir()?;
        let mut config = fumox_core::AppConfig::default();
        config.geo.db_dir = db_dir.clone();
        let (dir, mut state) = crate::admin::admin_state_on_tmp_db(config).await;
        state.geo_full = std::sync::Arc::new(fumox_core::geo::FullResolver::from_dir(
            &fumox_core::config::GeoConfig {
                db_dir,
                ..Default::default()
            },
        ));
        state.geo_full.is_active().then_some((dir, state))
    }

    /// The card end to end: opening it refreshes the geo facts, and for a
    /// host whose lookup only yields an ASN the row the template renders
    /// must keep its stored country and city, on the struct *and* in the
    /// database. Skipped without the GeoLite2 files, and on a database
    /// build that does not reproduce the ASN-only shape.
    #[tokio::test]
    async fn card_refresh_keeps_stored_geo_when_the_lookup_only_yields_an_asn() {
        let Some((_dir, state)) = geo_card_state().await else {
            eprintln!("skipping: no GeoLite2 databases in workspace config/");
            return;
        };
        // A literal address from the Cloudflare block: the City record
        // decodes with an empty country there, the ASN record hits
        let host = "104.16.0.1";
        let Some(info) = state.geo_full.resolve(host).await else {
            eprintln!("skipping: {host} not covered by the local GeoLite2 files");
            return;
        };
        if info.country_code.is_some() || info.asn.is_none() {
            eprintln!("skipping: local databases no longer give an ASN-only stamp: {info:?}");
            return;
        }
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies
                 (fingerprint, scheme, name, host, port, credential,
                  geo_country, geo_city, created_at, updated_at)
             VALUES ('fp-card', 'vless', 'n', ?, 443, 'uuid', 'US', 'New York', 1, 1)
             RETURNING id",
        )
        .bind(host)
        .fetch_one(&state.pool)
        .await
        .unwrap();

        let row = proxies::get_by_id(&state.pool, id).await.unwrap().unwrap();
        // The refresh runs in the background: the test waits for the
        // write it triggers
        refresh_geo(&state, id, &row.host).await.unwrap();

        // What the next card renders: the row the refresh wrote. A `-`
        // here would hide a country the row still holds
        let card = proxies::get_by_id(&state.pool, id).await.unwrap().unwrap();
        assert_eq!(
            card.geo_country.as_deref(),
            Some("US"),
            "the card must keep showing the stored country"
        );
        assert_eq!(card.geo_city.as_deref(), Some("New York"));
        // And the row gained the resolved facts
        assert!(card.geo_asn.is_some(), "the resolved ASN is stored");
        assert_eq!(card.resolved_ip.as_deref(), Some(host));
    }

    /// Admin state with `[ingest].refresh_check_limit = 0`: the operator
    /// setting that documents "0 disables the queue" for *ingest*. The
    /// shared fixture wiring, only the knob differs.
    async fn no_ingest_queue_state() -> (fumox_core::tempdir_lite::TempDir, AdminState) {
        let mut config = fumox_core::AppConfig::default();
        config.ingest.refresh_check_limit = 0;
        crate::admin::admin_state_on_tmp_db(config).await
    }

    /// A revival must hand its rows to the probe queue even when the
    /// operator disabled the ingest queue: reusing the ingest-only
    /// `refresh_check_limit` knob here used to make every revival click
    /// report success while enqueueing nothing (`0` disables the queue).
    #[tokio::test]
    async fn revival_enqueues_even_when_the_ingest_queue_is_disabled() {
        let (_dir, state) = no_ingest_queue_state().await;
        assert_eq!(
            state.ingest().refresh_check_limit,
            0,
            "the fixture must simulate the disabled ingest queue"
        );

        // One `removed` row linked to a source (the fixture mirrors the
        // probe repo's queue tests: the link FK needs the source row)
        sqlx::query(
            "INSERT OR IGNORE INTO sources (id, name, url, enabled, cache_ttl_seconds, created_at, updated_at)
             VALUES ('srcA0000000', 's', 'https://example.com', 1, 3600, 1, 1)",
        )
        .execute(&state.pool)
        .await
        .unwrap();
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, geo_country, created_at, updated_at)
             VALUES ('fp-revive', 'trojan', 'n', 'h', 443, 'c', 'removed', 'DE', 1, 1)
             RETURNING id",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, 'srcA0000000', 1)",
        )
        .bind(id)
        .execute(&state.pool)
        .await
        .unwrap();

        // The exact pair of calls every revival handler makes: the repo
        // transition moves the row to `unknown` and returns its id, then
        // the hand-off enqueues it for priority probing
        let outcome = proxies::revive_removed_by_country(&state.pool, "DE", now_ts())
            .await
            .unwrap();
        assert_eq!(
            outcome.ids,
            vec![id],
            "the revival must cover the removed row"
        );
        assert_eq!(outcome.revived, 1, "one row was revived");
        enqueue_revived(&state, &outcome.ids).await;

        let (queued,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM probe_requests WHERE proxy_id = ?")
                .bind(id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(
            queued, 1,
            "the revival hand-off must enqueue despite refresh_check_limit = 0"
        );
    }

    /// The handler itself, not only the repo calls behind it: the form
    /// field `country` must reach the revival and the revived row must
    /// end up in `probe_requests` (the queue the probe daemon reads).
    #[tokio::test]
    async fn the_country_revival_handler_enqueues_the_revived_rows() {
        let (_dir, state) = no_ingest_queue_state().await;
        sqlx::query(
            "INSERT OR IGNORE INTO sources (id, name, url, enabled, cache_ttl_seconds, created_at, updated_at)
             VALUES ('srcB0000000', 's', 'https://example.com', 1, 3600, 1, 1)",
        )
        .execute(&state.pool)
        .await
        .unwrap();
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, geo_country, created_at, updated_at)
             VALUES ('fp-revive-country', 'trojan', 'n', 'h', 443, 'c', 'removed', 'DE', 1, 1)
             RETURNING id",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, 'srcB0000000', 1)",
        )
        .bind(id)
        .execute(&state.pool)
        .await
        .unwrap();

        let response = proxies_revive_removed_by_country(
            State(state.clone()),
            ConnectInfo("127.0.0.1:41000".parse().unwrap()),
            HeaderMap::new(),
            Form(vec![("country".to_string(), "DE".to_string())]),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::SEE_OTHER,
            "the plain-browser path answers with a redirect"
        );

        let (status,): (String,) = sqlx::query_as("SELECT status FROM proxies WHERE id = ?")
            .bind(id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(status, "unknown", "the removed row must be revived");

        let (queued,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM probe_requests WHERE proxy_id = ?")
                .bind(id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(
            queued, 1,
            "the handler must hand the revived row to the probe queue"
        );
    }
}
