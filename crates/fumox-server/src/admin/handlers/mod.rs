//! Admin screen handlers. List screens and card reads go through the typed
//! `fumox_core::repo` layer (their dynamic filters live there); dashboard
//! cross-table aggregates are the remaining admin-specific reads, and
//! shared mutations also go through `fumox_core::repo`.

mod diagnostics;
mod import_export;
mod logs;
mod pipeline;
mod probe;
mod profiles;
mod proxies;
mod settings;
mod sources;

pub use diagnostics::*;
pub use import_export::*;
pub use logs::*;
pub use pipeline::*;
pub use probe::*;
pub use profiles::*;
pub use proxies::*;
pub use settings::*;
pub use sources::*;

use crate::admin::AdminState;
use crate::admin::i18n::{Lang, impl_i18n};
use crate::admin::pipeline_editor::BuilderState;
use crate::admin::presentation::{fmt_day_element, fmt_day_plain};
use crate::admin::render_html;
use crate::admin::theme::{self, Theme};
use crate::fetcher;
use crate::pipeline::{CompiledPipeline, PipelineIssue};
use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::admin::dash_top_n::{self, DashTopN};
use fumox_core::models::ProxyStatus;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    lang: Lang,
    /// `(code, native name)` pairs for the topbar language switcher.
    langs: Vec<(String, String)>,
    /// Active interface theme (rendered as `data-theme` on `<html>`).
    theme: Theme,
    active: &'static str,
    csrf: String,
    sources_total: i64,
    sources_enabled: i64,
    sources_with_errors: i64,
    profiles_total: i64,
    proxy_counts: Vec<(String, i64)>,
    fetch_total_24h: i64,
    fetch_ok_24h: i64,
    /// Seconds since the last scheduler sweep start (stamped into
    /// `meta.server_cycle` in `scheduler::sweep`). `None` until the first
    /// sweep; an unparseable stamp sets [`Self::server_cycle_corrupt`]
    /// instead of reading as "no sweep yet".
    server_cycle_age_secs: Option<i64>,
    /// The `server_cycle` stamp exists but does not parse, rendered as its
    /// own "corrupt" state so it is never read as "no sweep yet".
    server_cycle_corrupt: bool,
    recent_errors: Vec<SourceErrorRow>,
    /// The source-errors read failed: the block renders empty with an
    /// inline note naming the class of the failure instead of failing
    /// the whole page. `None` when the read succeeded.
    recent_errors_error: Option<String>,
    sources: Vec<SourceStatRow>,
    /// The per-source health read failed; same degradation as
    /// [`Self::recent_errors_error`].
    sources_error: Option<String>,
    top_alive: Vec<TopAliveRow>,
    /// The fastest measured `ready` proxies, speed_mbps descending.
    top_fastest: Vec<TopFastestRow>,
    schemes: Vec<SchemeSplitRow>,
    countries: Vec<CountrySplitRow>,
    /// `(min, avg, median)` latency of alive proxies with a measurement.
    latency_min: Option<i64>,
    latency_avg: Option<i64>,
    latency_median: Option<i64>,
    /// `(total probes in 24h, successful probes in 24h)`. Speed probes are
    /// excluded: they measure transfer bandwidth, not liveness.
    probes_total_24h: i64,
    probes_ok_24h: i64,
    unprobeable: i64,
    quarantine_second_chance: i64,
    in_quarantine: i64,
    never_checked: i64,
    /// Ingest dynamics: `(day start ts, created proxies)` for the last
    /// 7 days, oldest first, zero-filled for gap days.
    ingest_days: Vec<(i64, i64)>,
    /// Largest per-day value of `ingest_days` (bar scale).
    ingest_max: i64,
    /// Configurable Top-N from the `fumox_dash_top_n` cookie, drives the
    /// `recent_errors`, `top_alive`, `top_failures` widgets and the country
    /// split's display cap.
    top_n: DashTopN,
    /// Top failure reasons (error message, hit count) over the last 24h,
    /// ordered by hit count descending.
    top_failures: Vec<(String, i64)>,
}

#[derive(Debug, sqlx::FromRow)]
struct SourceErrorRow {
    id: String,
    name: String,
    error_class: Option<String>,
    last_error: Option<String>,
    last_fetched_at: Option<i64>,
}

#[derive(Debug, sqlx::FromRow)]
struct SourceStatRow {
    id: String,
    name: String,
    enabled: i64,
    unknown: i64,
    alive: i64,
    ready: i64,
    quarantine: i64,
    removed: i64,
    total: i64,
    /// Oldest `created_at` among this source's ready proxies.
    oldest_ready_at: Option<i64>,
}

/// One row of the "longest-living ready (T2-verified) proxies" top.
#[derive(Debug, sqlx::FromRow)]
struct TopAliveRow {
    id: i64,
    name: String,
    scheme: String,
    host: String,
    port: i64,
    latency_ms: Option<i64>,
    geo_country: Option<String>,
    created_at: i64,
    /// GROUP_CONCAT of source names, comma-joined (a proxy seen by several
    /// sources lists them all).
    source_names: String,
}

/// One row of the "fastest ready proxies" top.
#[derive(Debug, sqlx::FromRow)]
struct TopFastestRow {
    id: i64,
    name: String,
    scheme: String,
    host: String,
    port: i64,
    speed_mbps: f64,
    latency_ms: Option<i64>,
    geo_country: Option<String>,
    source_names: String,
}

/// One row of the protocol distribution (`scheme` is NOT NULL).
#[derive(Debug, sqlx::FromRow)]
struct SchemeSplitRow {
    value: String,
    alive: i64,
    ready: i64,
    quarantine: i64,
    unknown: i64,
    removed: i64,
    total: i64,
}

/// One row of the country distribution (`geo_country` may be NULL).
#[derive(Debug, sqlx::FromRow)]
struct CountrySplitRow {
    value: Option<String>,
    alive: i64,
    ready: i64,
    quarantine: i64,
    unknown: i64,
    removed: i64,
    total: i64,
}

/// One point of the 7-day ingest chart: `(day start, proxies created)`.
#[derive(Debug, sqlx::FromRow)]
struct IngestDayRow {
    day: i64,
    created: i64,
}

// askama passes call arguments by reference, so every helper takes &T.
// The timestamp helpers (`ts`, `opt_ts`) come from `impl_i18n!`.
impl DashboardTemplate {
    /// Calendar day of an ingest-chart bucket, date only (the chart's
    /// columns are midnight UTC and a timestamp does not fit them).
    fn day(&self, ts: &i64) -> String {
        fmt_day_element(*ts)
    }
    /// The same day as plain text, for the `aria-label` of a chart column
    /// (an attribute must not carry the `<time>` element).
    fn day_plain(&self, ts: &i64) -> String {
        fmt_day_plain(*ts)
    }
    fn proxy_total(&self) -> i64 {
        self.proxy_counts.iter().map(|(_, count)| count).sum()
    }
    fn flag(&self, country: &Option<String>) -> String {
        flag_for(country)
    }
    /// Percentage of `part` relative to `whole` (0 when whole is 0).
    fn pct(&self, part: &i64, whole: &i64) -> i64 {
        pct_of(*part, *whole)
    }
    /// Width in percent of one distribution bar (relative to the largest
    /// bucket of its group); 1 is the floor so non-zero counts stay visible.
    fn bar_width(&self, count: &i64, max: &i64) -> i64 {
        bar_width_of(*count, *max)
    }
    /// Speed cell of the fastest-proxies table: one decimal place, like the
    /// proxy browser and the probe overview.
    fn speed_cell(&self, mbps: &f64) -> String {
        format!("{mbps:.1}")
    }
    /// Truncate long display names (the full name is on the proxy card).
    fn short_name(&self, name: &str) -> String {
        let count = name.chars().count();
        if count <= 60 {
            name.to_string()
        } else {
            let truncated: String = name.chars().take(59).collect();
            format!("{truncated}…")
        }
    }
}

/// The arithmetic of [`DashboardTemplate::pct`], free so it is testable
/// without a template instance.
fn pct_of(part: i64, whole: i64) -> i64 {
    if whole == 0 { 0 } else { (part * 100) / whole }
}

/// The arithmetic of [`DashboardTemplate::bar_width`], free so it is
/// testable without a template instance.
fn bar_width_of(count: i64, max: i64) -> i64 {
    if max <= 0 || count <= 0 {
        0
    } else {
        (count * 100 / max).max(1)
    }
}

impl_i18n!(DashboardTemplate);

pub async fn dashboard(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let started = std::time::Instant::now();
    let lang = state.locales.lang_from_headers(&headers);
    // `dashboard_inner` answers either the rendered model or the finished
    // error response; the only error-path match stays here
    let template = match dashboard_inner(&state, &headers, &lang).await {
        Ok(template) => template,
        Err(response) => return response,
    };
    // One timing line per render: a slow dashboard is visible in the log
    // without reproducing it
    tracing::debug!(
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "dashboard rendered"
    );
    render_html(lang.clone(), "dashboard.html", &template, StatusCode::OK)
}

/// The dashboard's reads. Each section helper maps its own query errors
/// to the finished 500 response with the failed query's name in the log,
/// so the `?`s stay one-liners; the two triage widgets (source errors,
/// per-source health) degrade on their own instead
/// ([`DashboardTemplate::recent_errors_error`]).
#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_inner(
    state: &AdminState,
    headers: &HeaderMap,
    lang: &Lang,
) -> Result<DashboardTemplate, Response> {
    let theme = theme::from_headers(headers);
    let top_n = dash_top_n::from_headers(headers);
    let pool = &state.pool;

    // One read transaction: every counter and list below is read from the
    // same snapshot, so a proxy changing state between queries cannot make
    // the page contradict itself; it also holds one connection instead of
    // one per query
    let mut tx = pool
        .begin()
        .await
        .map_err(|err| server_error(state, headers, "dashboard.begin", &err))?;

    let day_ago = fumox_core::models::now_ts() - 86_400;
    let (
        (src_total, src_enabled, src_errors),
        profiles_total,
        aggregates,
        (fetch_total_24h, fetch_ok_24h),
    ) = dashboard_counters(state, headers, &mut tx, day_ago).await?;
    let proxy_counts = aggregates.counts.clone();
    let (latency_min, latency_avg) = (aggregates.latency_min, aggregates.latency_avg);
    let ((recent_errors, recent_errors_error), (sources, sources_error)) =
        dashboard_triage_widgets(&mut tx, top_n.as_i64()).await;
    let (top_alive, top_fastest, schemes, countries) =
        dashboard_splits(state, headers, &mut tx, top_n.as_i64()).await?;
    let (latency_median, (probes_total_24h, probes_ok_24h), top_failures) =
        dashboard_probe_stats(state, headers, &mut tx, day_ago, top_n.as_i64()).await?;
    let now = fumox_core::models::now_ts();
    let (ingest_days, ingest_max) = dashboard_ingest(state, headers, &mut tx, day_ago, now).await?;
    let (server_cycle_age_secs, server_cycle_corrupt) =
        dashboard_server_cycle(state, headers, &mut tx, now).await?;

    tx.commit()
        .await
        .map_err(|err| server_error(state, headers, "dashboard.commit", &err))?;

    Ok(DashboardTemplate {
        lang: lang.clone(),
        langs: state.locales.choices().to_vec(),
        theme,
        active: "dashboard",
        csrf: state.csrf_for(headers),
        sources_total: src_total,
        sources_enabled: src_enabled,
        sources_with_errors: src_errors,
        profiles_total,
        proxy_counts,
        fetch_total_24h,
        fetch_ok_24h,
        server_cycle_age_secs,
        server_cycle_corrupt,
        recent_errors,
        recent_errors_error,
        sources,
        sources_error,
        top_alive,
        top_fastest,
        schemes,
        countries,
        latency_min,
        latency_avg,
        latency_median,
        probes_total_24h,
        probes_ok_24h,
        unprobeable: aggregates.unprobeable,
        quarantine_second_chance: aggregates.quarantine_second_chance,
        in_quarantine: aggregates.in_quarantine,
        never_checked: aggregates.never_checked,
        ingest_days,
        ingest_max,
        top_n,
        top_failures,
    })
}

/// The dashboard's scalar counters, one snapshot: source totals, profile
/// count, per-status aggregates and the 24h fetch pair.
#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_counters(
    state: &AdminState,
    headers: &HeaderMap,
    conn: &mut sqlx::SqliteConnection,
    day_ago: i64,
) -> Result<
    (
        (i64, i64, i64),
        i64,
        fumox_core::repo::proxies::StatusAggregates,
        (i64, i64),
    ),
    Response,
> {
    let (src_total, src_enabled, src_errors): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(enabled), 0),
                COALESCE(SUM(error_class IS NOT NULL), 0) FROM sources",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|err| server_error(state, headers, "dashboard.sources", &err))?;

    let profiles_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM profiles")
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| server_error(state, headers, "dashboard.profiles", &err))?;

    // The proxy counters come from one grouped pass over the table, so
    // the breakdown by status and the scalar counters cannot disagree
    let aggregates = fumox_core::repo::proxies::status_aggregates(&mut *conn)
        .await
        .map_err(|err| server_error(state, headers, "dashboard.status_aggregates", &err))?;

    let (fetch_total_24h, fetch_ok_24h): (i64, i64) =
        fumox_core::repo::fetch_log::success_counts_since(&mut *conn, day_ago)
            .await
            .map_err(|err| server_error(state, headers, "dashboard.fetch_24h", &err))?;

    Ok((
        (src_total, src_enabled, src_errors),
        profiles_total,
        aggregates,
        (fetch_total_24h, fetch_ok_24h),
    ))
}

/// The two triage widgets: they read the same snapshot but degrade
/// independently; a failed read leaves its block empty with an inline
/// note naming the class of the failure (`*_error`) instead of taking
/// the screen down.
async fn dashboard_triage_widgets(
    conn: &mut sqlx::SqliteConnection,
    limit: i64,
) -> (
    (Vec<SourceErrorRow>, Option<String>),
    (Vec<SourceStatRow>, Option<String>),
) {
    let (recent_errors, recent_errors_error): (Vec<SourceErrorRow>, Option<String>) =
        match sqlx::query_as(
            "SELECT id, name, error_class, last_error, last_fetched_at FROM sources
             WHERE error_class IS NOT NULL
             ORDER BY COALESCE(last_fetched_at, 0) DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        {
            Ok(rows) => (rows, None),
            Err(err) => {
                tracing::warn!(error = %err, "the dashboard source-errors widget failed to load");
                (Vec::new(), Some(load_failure_reason(&err.into())))
            }
        };

    let (sources, sources_error): (Vec<SourceStatRow>, Option<String>) = match source_health_split(
        &mut *conn,
    )
    .await
    {
        Ok(rows) => (rows, None),
        Err(err) => {
            tracing::warn!(error = %err, "the dashboard per-source health widget failed to load");
            (Vec::new(), Some(load_failure_reason(&err)))
        }
    };

    (
        (recent_errors, recent_errors_error),
        (sources, sources_error),
    )
}

/// What a degraded triage widget tells the operator: the class of the
/// failure. The database's own message names columns, tables and file
/// paths, so it stays in the `tracing::warn!` line each branch writes;
/// the page gets the class, which is what can be acted on without
/// quoting the schema back at the operator.
fn load_failure_reason(err: &fumox_core::Error) -> String {
    match err {
        fumox_core::Error::Sqlx(err) => sqlx_failure_reason(err),
        fumox_core::Error::Migration(_) => "database migration error".to_string(),
        _ => "database error".to_string(),
    }
}

/// The class of a driver failure, by variant.
fn sqlx_failure_reason(err: &sqlx::Error) -> String {
    match err {
        sqlx::Error::Database(db) => sqlite_failure_reason(db.code().as_deref()),
        sqlx::Error::Io(_) => "connection I/O error".to_string(),
        sqlx::Error::PoolTimedOut => "connection pool timeout".to_string(),
        sqlx::Error::PoolClosed => "connection pool closed".to_string(),
        _ => "unexpected read error".to_string(),
    }
}

/// The class of a SQLite failure. sqlx reports the *extended* result code as
/// a decimal string; only its low byte, the primary result code, is the class
/// of the failure (https://www.sqlite.org/rescode.html).
fn sqlite_failure_reason(code: Option<&str>) -> String {
    match sqlite_primary_code(code) {
        Some(primary) => sqlite_primary_failure_reason(primary).to_string(),
        None => "database error".to_string(),
    }
}

/// The primary result code out of the extended one the driver reports.
fn sqlite_primary_code(code: Option<&str>) -> Option<i32> {
    code.and_then(|code| code.parse::<i32>().ok())
        .map(|code| code & 0xff)
}

/// The class of an SQLite primary result code. Dedicated texts exist only for
/// the classes an operator can act on; the rest stay generic. Result codes are
/// disjoint across the groups, so the group order does not change the answer.
fn sqlite_primary_failure_reason(primary: i32) -> &'static str {
    if let Some(reason) = sqlite_statement_failure_reason(primary) {
        return reason;
    }
    if let Some(reason) = sqlite_lock_failure_reason(primary) {
        return reason;
    }
    if let Some(reason) = sqlite_memory_failure_reason(primary) {
        return reason;
    }
    if let Some(reason) = sqlite_storage_failure_reason(primary) {
        return reason;
    }
    if let Some(reason) = sqlite_path_failure_reason(primary) {
        return reason;
    }
    "database error"
}

/// A malformed statement or a schema that no longer matches the query.
fn sqlite_statement_failure_reason(primary: i32) -> Option<&'static str> {
    match primary {
        1 => Some("SQL logic error"), // SQLITE_ERROR
        17 => Some("schema changed"), // SQLITE_SCHEMA
        _ => None,
    }
}

/// Contention: another connection holds the database or table lock.
fn sqlite_lock_failure_reason(primary: i32) -> Option<&'static str> {
    match primary {
        5 => Some("database is locked"), // SQLITE_BUSY
        6 => Some("table is locked"),    // SQLITE_LOCKED
        _ => None,
    }
}

fn sqlite_memory_failure_reason(primary: i32) -> Option<&'static str> {
    (primary == 7).then_some("out of memory") // SQLITE_NOMEM
}

/// The file behind the database: read-only, unbounded I/O, corruption,
/// exhaustion or a foreign file.
fn sqlite_storage_failure_reason(primary: i32) -> Option<&'static str> {
    match primary {
        8 => Some("read-only database"),                // SQLITE_READONLY
        10 => Some("disk I/O error"),                   // SQLITE_IOERR
        11 => Some("database disk image is malformed"), // SQLITE_CORRUPT
        13 => Some("database or disk is full"),         // SQLITE_FULL
        26 => Some("file is not a database"),           // SQLITE_NOTADB
        _ => None,
    }
}

/// The configured path cannot be opened at all.
fn sqlite_path_failure_reason(primary: i32) -> Option<&'static str> {
    (primary == 14).then_some("unable to open the database file") // SQLITE_CANTOPEN
}

#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_splits(
    state: &AdminState,
    headers: &HeaderMap,
    conn: &mut sqlx::SqliteConnection,
    limit: i64,
) -> Result<
    (
        Vec<TopAliveRow>,
        Vec<TopFastestRow>,
        Vec<SchemeSplitRow>,
        Vec<CountrySplitRow>,
    ),
    Response,
> {
    // `ready` is the tunnel-verified tier (strict subset of `alive`, set
    // only by a successful T2), so the oldest-`created_at` top surfaces
    // the proxies that have stayed end-to-end working the longest. The
    // picked ids come from a CTE, so the LIMIT applies before the
    // source-links fan-out joins in their names
    let top_alive: Vec<TopAliveRow> = sqlx::query_as(
        "WITH picked AS (
             SELECT id FROM proxies WHERE status = ?
             ORDER BY created_at ASC, id ASC LIMIT ?
         )
         SELECT p.id, p.name, p.scheme, p.host, p.port, p.latency_ms, p.geo_country,
                p.created_at,
                COALESCE(GROUP_CONCAT(s.name, ', '), '') AS source_names
         FROM picked
         JOIN proxies p ON p.id = picked.id
         JOIN proxy_source_links l ON l.proxy_id = p.id
         JOIN sources s ON s.id = l.source_id
         GROUP BY p.id
         ORDER BY p.created_at ASC, p.id ASC",
    )
    .bind(ProxyStatus::Ready.as_str())
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(|err| server_error(state, headers, "dashboard.top_alive", &err))?;

    // Same CTE shape as top_alive: pick the ready rows with a speed
    // measurement first (fastest first, ties broken deterministically),
    // then join the source names. Only measured rows can appear — an
    // unmeasured proxy is not "fast".
    let top_fastest: Vec<TopFastestRow> = sqlx::query_as(
        "WITH picked AS (
             SELECT id FROM proxies WHERE status = ? AND speed_mbps IS NOT NULL
             ORDER BY speed_mbps DESC, id ASC LIMIT ?
         )
         SELECT p.id, p.name, p.scheme, p.host, p.port, p.speed_mbps, p.latency_ms,
                p.geo_country,
                COALESCE(GROUP_CONCAT(s.name, ', '), '') AS source_names
         FROM picked
         JOIN proxies p ON p.id = picked.id
         JOIN proxy_source_links l ON l.proxy_id = p.id
         JOIN sources s ON s.id = l.source_id
         GROUP BY p.id
         ORDER BY p.speed_mbps DESC, p.id ASC",
    )
    .bind(ProxyStatus::Ready.as_str())
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(|err| server_error(state, headers, "dashboard.top_fastest", &err))?;

    let schemes = scheme_split(&mut *conn)
        .await
        .map_err(|err| server_error(state, headers, "dashboard.scheme_split", &err))?;
    let countries = country_split(&mut *conn, limit)
        .await
        .map_err(|err| server_error(state, headers, "dashboard.country_split", &err))?;

    Ok((top_alive, top_fastest, schemes, countries))
}

#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_probe_stats(
    state: &AdminState,
    headers: &HeaderMap,
    conn: &mut sqlx::SqliteConnection,
    day_ago: i64,
    limit: i64,
) -> Result<(Option<i64>, (i64, i64), Vec<(String, i64)>), Response> {
    // Latency of the live pool (`alive` and `ready`). SQLite has no
    // median builtin, so it is a separate window-function query
    let latency_median = fumox_core::repo::proxies::latency_median(&mut *conn)
        .await
        .map_err(|err| server_error(state, headers, "dashboard.latency_median", &err))?;

    // Speed probes are excluded (see `probe::success_counts_since`): they
    // measure transfer bandwidth, not liveness
    let (probes_total_24h, probes_ok_24h): (i64, i64) =
        fumox_core::repo::probe::success_counts_since(&mut *conn, day_ago)
            .await
            .map_err(|err| server_error(state, headers, "dashboard.probes_24h", &err))?;

    let top_failures: Vec<(String, i64)> =
        fumox_core::repo::probe::top_failure_reasons(&mut *conn, day_ago, limit)
            .await
            .map_err(|err| server_error(state, headers, "dashboard.top_failures", &err))?;

    Ok((
        latency_median,
        (probes_total_24h, probes_ok_24h),
        top_failures,
    ))
}

/// Ingest dynamics: proxies created per day over the last 7 days,
/// zero-filled for gap days (the chart must not silently skip a day),
/// with the largest per-day value for the bar scale.
#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_ingest(
    state: &AdminState,
    headers: &HeaderMap,
    conn: &mut sqlx::SqliteConnection,
    day_ago: i64,
    now: i64,
) -> Result<(Vec<(i64, i64)>, i64), Response> {
    let rows: Vec<IngestDayRow> = sqlx::query_as(
        "SELECT (created_at / 86400) * 86400 AS day, COUNT(*) AS created
         FROM proxies
         WHERE created_at >= ?
         GROUP BY day ORDER BY day",
    )
    .bind(day_ago - 6 * 86_400)
    .fetch_all(&mut *conn)
    .await
    .map_err(|err| server_error(state, headers, "dashboard.ingest_days", &err))?;
    let ingest_days = fill_ingest_days(&rows, now);
    let ingest_max = ingest_days
        .iter()
        .map(|(_, count)| *count)
        .max()
        .unwrap_or(0);
    Ok((ingest_days, ingest_max))
}

/// Age of the scheduler's last sweep, read from the meta table: the
/// stamp is written at sweep start, so a hung sweep shows as aging. A
/// negative clock skew clamps to zero rather than rendering "-3 s". A
/// stamp that does not parse is its own "corrupt" state, not the clean
/// "no sweep yet".
#[allow(clippy::result_large_err)] // the Err is a finished Response, by design
async fn dashboard_server_cycle(
    state: &AdminState,
    headers: &HeaderMap,
    conn: &mut sqlx::SqliteConnection,
    now: i64,
) -> Result<(Option<i64>, bool), Response> {
    let server_cycle_raw =
        fumox_core::repo::meta_get(&mut *conn, fumox_core::repo::probe::meta::SERVER_CYCLE_KEY)
            .await
            .map_err(|err| server_error(state, headers, "dashboard.server_cycle", &err))?;
    let (server_cycle_age_secs, server_cycle_corrupt) = match server_cycle_raw {
        Some(raw) => match raw.parse::<i64>() {
            Ok(ts) => (Some((now - ts).max(0)), false),
            Err(_) => {
                tracing::warn!(
                    key = fumox_core::repo::probe::meta::SERVER_CYCLE_KEY,
                    raw_len = raw.len(),
                    "unparseable server cycle stamp"
                );
                (None, true)
            }
        },
        None => (None, false),
    };
    Ok((server_cycle_age_secs, server_cycle_corrupt))
}

/// The 7-day ingest series, oldest first, zero-filled for gap days: a
/// day with no creations must still render as an empty column, not be
/// skipped silently.
fn fill_ingest_days(rows: &[IngestDayRow], now: i64) -> Vec<(i64, i64)> {
    let first_day = (now / 86_400) * 86_400 - 6 * 86_400;
    let mut ingest_days: Vec<(i64, i64)> = Vec::with_capacity(7);
    for offset in 0..7 {
        let day = first_day + offset * 86_400;
        let created = rows
            .iter()
            .find(|row| row.day == day)
            .map_or(0, |row| row.created);
        ingest_days.push((day, created));
    }
    ingest_days
}

/// The per-status SUM columns the split queries select, one bound
/// `COALESCE(SUM(...), 0)` per status, generated from [`ProxyStatus::all`]
/// so a new status joins every split instead of silently dropping out of
/// the buckets (the bucket-sum test in this module fails until the row
/// struct grows the matching column).
fn status_sum_sql(column: &str) -> String {
    ProxyStatus::all()
        .iter()
        .map(|status| format!("COALESCE(SUM({column} = ?), 0) AS {}", status.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Per-source health counters (single aggregate over the join table).
async fn source_health_split<'e, E>(executor: E) -> Result<Vec<SourceStatRow>, fumox_core::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let status_sums = status_sum_sql("p.status");
    let mut query = sqlx::query_as::<_, SourceStatRow>(sqlx::AssertSqlSafe(format!(
        "SELECT s.id, s.name, s.enabled,
                {status_sums},
                COUNT(DISTINCT p.id) AS total,
                MIN(CASE WHEN p.status = ? THEN p.created_at END) AS oldest_ready_at
         FROM sources s
         LEFT JOIN proxy_source_links l ON l.source_id = s.id
         LEFT JOIN proxies p ON p.id = l.proxy_id
         GROUP BY s.id
         ORDER BY alive DESC, total DESC, s.name COLLATE NOCASE",
    )));
    for status in ProxyStatus::all() {
        query = query.bind(status.as_str());
    }
    Ok(query
        .bind(ProxyStatus::Ready.as_str())
        .fetch_all(executor)
        .await?)
}

/// Grouped health counters per scheme, largest bucket first (`scheme` is
/// never NULL, so the value binds to a plain `String`).
async fn scheme_split<'e, E>(executor: E) -> Result<Vec<SchemeSplitRow>, fumox_core::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let status_sums = status_sum_sql("status");
    let mut query = sqlx::query_as::<_, SchemeSplitRow>(sqlx::AssertSqlSafe(format!(
        "SELECT scheme AS value,
                {status_sums},
                COUNT(*) AS total
         FROM proxies
         GROUP BY scheme
         ORDER BY total DESC, value ASC",
    )));
    for status in ProxyStatus::all() {
        query = query.bind(status.as_str());
    }
    Ok(query.fetch_all(executor).await?)
}

/// Grouped health counters per country, largest bucket first; proxies
/// without a resolved country land in the trailing NULL bucket. `limit`
/// caps the rows returned by the SQL (the dashboard widget uses it to
/// match the operator's configurable Top-N setting).
async fn country_split<'e, E>(
    executor: E,
    limit: i64,
) -> Result<Vec<CountrySplitRow>, fumox_core::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let status_sums = status_sum_sql("status");
    let mut query = sqlx::query_as::<_, CountrySplitRow>(sqlx::AssertSqlSafe(format!(
        "SELECT geo_country AS value,
                {status_sums},
                COUNT(*) AS total
         FROM proxies
         GROUP BY geo_country
         ORDER BY total DESC, value IS NULL, value ASC
         LIMIT ?",
    )));
    for status in ProxyStatus::all() {
        query = query.bind(status.as_str());
    }
    Ok(query.bind(limit).fetch_all(executor).await?)
}

/// Human-readable byte size for fetch logs (units follow the UI language).
pub fn fmt_bytes(lang: &Lang, bytes: i64) -> String {
    let units: [&str; 4] = [
        lang.t("common.unit_b"),
        lang.t("common.unit_kb"),
        lang.t("common.unit_mb"),
        lang.t("common.unit_gb"),
    ];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", units[0])
    } else {
        format!("{value:.1} {}", units[unit])
    }
}

/// A byte count that may not be there: the formatted size or the neutral
/// `common.na` placeholder. One definition for every card and fragment,
/// so the empty state cannot drift between them.
pub(super) fn fmt_opt_bytes(lang: &Lang, bytes: Option<i64>) -> String {
    bytes
        .map(|bytes| fmt_bytes(lang, bytes))
        .unwrap_or_else(|| lang.t("common.na").to_string())
}

/// The tail every masked secret ends with. It marks a value as a mask,
/// so a form can tell a mask from a typed secret.
pub const MASK_TAIL: &str = "••••";

/// Credential masking for lists and forms: first three
/// characters plus a fixed tail; short values are hidden entirely.
pub fn mask_secret(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if value.chars().count() <= 3 {
        return MASK_TAIL.to_string();
    }
    let prefix: String = value.chars().take(3).collect();
    format!("{prefix}…{MASK_TAIL}")
}

/// Flag emoji for a stored ISO country code.
pub fn flag_for(country: &Option<String>) -> String {
    country
        .as_deref()
        .and_then(fumox_core::geo::flag_emoji)
        .unwrap_or_default()
}

/// Short correlation id of one admin 500: 8 hex characters, enough to
/// grep the log for the exact failure behind a message the operator
/// saw, and to tell two failures apart.
fn error_id() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    // Sub-second clock plus a process-wide sequence (mixed with a fixed
    // odd constant, so two ids never collide by cancellation): no crypto
    // is wanted here, only uniqueness within the deployment's log
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u32, |d| d.subsec_nanos());
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{:08x}", nanos ^ seq.wrapping_mul(0x9E37_79B9))
}

/// Standard 500 for unexpected failures. `ctx` names the read or write
/// that failed, so the log line says which query broke without the
/// reader reverse-engineering the call stack; [`error_id`] ties the line
/// to the response the operator saw. HTMX requests keep the 500 (htmx
/// does not swap error bodies, so the page survives) with the failure
/// delivered as an error toast through `HX-Trigger`; a plain browser
/// gets the error page in the common layout.
pub fn server_error(
    state: &AdminState,
    headers: &HeaderMap,
    ctx: &str,
    err: &impl std::fmt::Display,
) -> Response {
    let lang = state.locales.lang_from_headers(headers);
    let id = error_id();
    tracing::error!(error_id = %id, query = ctx, error = %err, "admin handler failed");
    if is_htmx(headers) {
        let message = lang.t("err.internal").to_string();
        let mut response = (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            format!("{message}\n{}\n", lang.t("err.error_id").replace("{}", &id)),
        )
            .into_response();
        response
            .headers_mut()
            .insert("HX-Trigger", toast_trigger("error", &message));
        return response;
    }
    render_html(
        lang.clone(),
        "error.html",
        &ErrorPage {
            lang,
            langs: state.locales.choices().to_vec(),
            theme: theme::from_headers(headers),
            active: "error",
            csrf: state.csrf_for(headers),
            error_id: id,
        },
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

/// Error page in the common layout: what a plain browser gets instead of
/// a bare text 500 (see [`server_error`]).
#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    /// The correlation id the log line carries (see [`error_id`]).
    error_id: String,
}

impl_i18n!(ErrorPage);

/// Why a submitted form could not be turned into a model.
#[derive(Debug)]
pub(super) enum FormError {
    /// Per-field errors, shown next to the fields.
    Validation(Vec<(String, String)>),
    /// The row behind the form could not be read: a missing entity or a
    /// database failure. Neither is a form error, so neither is rendered
    /// as one.
    Server(fumox_core::Error),
}

/// The response for a form whose row could not be read: a missing entity
/// is a 404, a database failure is a 500. `not_found_key` doubles as the
/// log context: it already names the entity the read was for.
pub(super) fn row_error_response(
    state: &AdminState,
    headers: &HeaderMap,
    err: &fumox_core::Error,
    not_found_key: &str,
) -> Response {
    match err {
        fumox_core::Error::NotFound(_) => {
            not_found(state.locales.lang_from_headers(headers), not_found_key)
        }
        other => server_error(state, headers, not_found_key, other),
    }
}

/// 404 page for unknown entities; `what_key` selects the translated noun.
pub fn not_found(lang: Lang, what_key: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{}\n", lang.t(what_key)),
    )
        .into_response()
}

/// Percent-encode a string into unreserved ASCII so it can travel inside a
/// response header. Header bytes are decoded by the browser as Latin-1
/// (isomorphic decode), so raw UTF-8, e.g. a Russian toast message, would
/// arrive as mojibake; percent-encoded UTF-8 survives the wire intact and is
/// restored client-side with `decodeURIComponent`.
pub(super) fn header_safe(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// A [`HeaderValue`] from a string this module has made wire-safe
/// ([`header_safe`], a toast level code word, the toast envelope). Such
/// bytes are always visible ASCII, which `HeaderValue::from_str` cannot
/// actually refuse; the `Err` arm exists only because the type system
/// cannot see that, and it degrades by dropping the header (with a log
/// line) instead of panicking a live request handler.
fn wire_safe_header_value(value: &str) -> Option<HeaderValue> {
    match HeaderValue::from_str(value) {
        Ok(value) => Some(value),
        Err(err) => {
            tracing::warn!(
                error = %err,
                len = value.len(),
                "wire-safe header value refused, dropping the header"
            );
            None
        }
    }
}

/// Response for a mutating action: HTMX callers receive the fragment plus
/// a toast event; plain browsers are redirected back. The toast message
/// rides in the `HX-Trigger` header percent-encoded ([`header_safe`]).
pub fn action_response(
    is_htmx: bool,
    redirect_to: &str,
    fragment_html: String,
    toast: &str,
) -> Response {
    action_response_with_level(is_htmx, redirect_to, fragment_html, toast, "ok")
}

/// [`action_response`] with an `error`-level toast, for form-driven
/// actions that fail validation and still land the browser back on the
/// list.
pub fn action_response_err(
    is_htmx: bool,
    redirect_to: &str,
    fragment_html: String,
    toast: &str,
) -> Response {
    action_response_with_level(is_htmx, redirect_to, fragment_html, toast, "error")
}

fn action_response_with_level(
    is_htmx: bool,
    redirect_to: &str,
    fragment_html: String,
    toast: &str,
    level: &str,
) -> Response {
    if is_htmx {
        let mut response = (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            fragment_html,
        )
            .into_response();
        response
            .headers_mut()
            .insert("HX-Trigger", toast_trigger(level, toast));
        response
    } else {
        // Plain-browser path: an HTMX-only toast would be lost here, so
        // the message rides back on the redirect URL and the layout shows
        // it once on load (see base.html)
        flash_redirect(redirect_to, toast, level)
    }
}

/// Redirect carrying one toast for the plain-browser path.
///
/// The message rides in a response header, not in the URL: the
/// middleware in `crate::admin` moves it into the session's slot and
/// strips the header, so the text never reaches the browser, the address
/// bar or the history. The page asks for it once after the redirect.
pub(super) fn flash_redirect(redirect_to: &str, toast: &str, level: &str) -> Response {
    let mut response = Redirect::to(redirect_to).into_response();
    let headers = response.headers_mut();
    if let Some(value) = wire_safe_header_value(&header_safe(toast)) {
        headers.insert(crate::admin::flash::FLASH_HEADER, value);
    }
    if let Some(value) = wire_safe_header_value(level) {
        headers.insert(crate::admin::flash::FLASH_LEVEL_HEADER, value);
    }
    response
}

/// `HX-Trigger` value for one toast. The message is percent-encoded for
/// the same reason as [`header_safe`] (header bytes are Latin-1 on the
/// wire, raw UTF-8 would mojibake) and because a raw `"` in the message
/// would break the JSON envelope.
pub(super) fn toast_trigger(level: &str, message: &str) -> HeaderValue {
    let payload = format!(
        "{{\"toast\": {{\"message\": \"{}\", \"level\": \"{level}\"}}}}",
        header_safe(message)
    );
    // An empty object parses as JSON for the client but carries no toast
    // event: the degradation of an envelope that (impossibly) was refused
    // as a header value, so a broken toast cannot break the response
    wire_safe_header_value(&payload).unwrap_or_else(|| HeaderValue::from_static("{}"))
}

fn is_htmx(headers: &HeaderMap) -> bool {
    headers.get("HX-Request").is_some()
}

/// Parse the `_csrf`-less business fields of a urlencoded form; used by
/// handlers that receive the raw body as a string map.
pub type FormMap = std::collections::HashMap<String, String>;

/// Query parameters that keep duplicates and their original order.
///
/// [`FormMap`] is a `HashMap`, so a repeating key silently collapses to the
/// last value, which broke the proxy list's multi-select status filter
/// (`?status=alive&status=quarantine` filtered on one status only; security
/// audit, 2026-09-05). Screens with a multi-select filter extract this.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(transparent)]
pub struct QueryPairs(Vec<(String, String)>);

impl QueryPairs {
    /// First value for `key`, matching `HashMap::get` for single-valued
    /// parameters.
    pub fn get(&self, key: &str) -> Option<&String> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Every value for a repeating `key`, in query-string order.
    pub fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a String> + 'a {
        self.0.iter().filter(move |(k, _)| k == key).map(|(_, v)| v)
    }
}

/// Pagination window used across list screens.
pub const PAGE_SIZE: i64 = 50;
pub const MAX_PAGE_SIZE: i64 = 200;

/// Field/count caps for admin-stored input. A single POST is bounded by
/// the CSRF buffer (1 MiB) and the router-wide `DefaultBodyLimit`; these
/// caps keep what actually reaches SQLite, and every later re-render of
/// it, proportionate to what the forms legitimately hold.
pub mod caps {
    /// Source/profile URL length (matches the fetcher's `MAX_URL_LEN`).
    pub const URL: usize = 2048;
    /// Stored pipeline JSON, in bytes.
    pub const PIPELINE_BYTES: usize = 64 * 1024;
    /// Source/profile display name, in characters.
    pub const NAME_MAX: usize = 200;
    /// Shortest cache TTL a source may carry, in seconds.
    pub const TTL_MIN: i64 = 60;
    /// Longest cache TTL a source may carry, in seconds.
    pub const TTL_MAX: i64 = 86_400;
    /// Access token cap, in bytes.
    pub const ACCESS_TOKEN: usize = 128;
    /// Minimum length of an access token, in characters. The profile
    /// form and the import path apply the same floor: the token guards a
    /// public endpoint, so a guessable one is refused (F8).
    pub const TOKEN_MIN: usize = 16;
    /// Tags per source.
    pub const TAGS: usize = 20;
    /// One tag.
    pub const TAG_BYTES: usize = 100;
    /// Country codes per profile.
    pub const COUNTRIES: usize = 64;
    /// Header lines per source.
    pub const HEADER_LINES: usize = 32;
    /// Total bytes of all header key/value text per source.
    pub const HEADER_BYTES: usize = 8 * 1024;
    /// Sources or profiles accepted by one import request.
    pub const IMPORT_ROWS: usize = 500;
    /// Size of one import document (the JSON payload), in bytes.
    ///
    /// The payload travels inside a urlencoded form, where every byte may
    /// cost three (`"` → `%22`), so the 1 MiB transport limit still holds
    /// for the largest accepted document (256 KiB → 768 KiB encoded).
    pub const IMPORT_BODY_BYTES: usize = 256 * 1024;
    /// URLs DNS-vetted per import request; the rest are re-vetted at fetch
    /// time (the fetch path re-vets every request anyway).
    pub const IMPORT_DNS_VET: usize = 25;
    /// Overall deadline of one import's DNS-vetting window: per-URL
    /// timeouts alone do not bound it, 25 lookups add up.
    pub const IMPORT_DNS_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
}

/// Slug rules shared by the source and profile forms and the import
/// validation: starts alphanumeric, then `[A-Za-z0-9_-]`, total length
/// 2–64. Plain predicate, equivalent to
/// `^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$`: ASCII-only and anchored, so a
/// match is pure ASCII and byte length equals character length; fixed
/// literals, so there is no runtime failure to propagate.
fn is_valid_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    (2..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// The id of a repo row: what the shared slug-uniqueness check compares
/// against the row being edited. Both slug tables (`sources`, `profiles`)
/// key their rows by a string id.
trait RowId {
    fn row_id(&self) -> &str;
}

impl RowId for fumox_core::models::Source {
    fn row_id(&self) -> &str {
        &self.id
    }
}

impl RowId for fumox_core::models::Profile {
    fn row_id(&self) -> &str {
        &self.id
    }
}

/// Validate the optional `slug` field shared by the source and profile
/// forms: format rules ([`is_valid_slug`]), then uniqueness. `lookup`
/// resolves the row of one slug table already holding the value; the
/// future is built eagerly but only awaited after the format check
/// passes, and a DB error counts as "free" (the slug still fails the
/// table's UNIQUE constraint at save time). A row that is not
/// `existing_id` (the row being edited) means the slug is taken. Empty
/// input yields `None`; problems are pushed as `slug`-field errors.
async fn validate_slug<T, F>(
    slug_raw: &str,
    existing_id: Option<&str>,
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
    lookup: F,
) -> Option<String>
where
    F: std::future::Future<Output = fumox_core::Result<Option<T>>>,
    T: RowId,
{
    if slug_raw.is_empty() {
        return None;
    }
    if let Err(message) = validate_slug_format(slug_raw, lang) {
        errors.push(("slug".into(), message));
        return Some(slug_raw.to_string());
    }
    match lookup.await {
        Ok(Some(other)) if other.row_id() != existing_id.unwrap_or_default() => {
            errors.push(("slug".into(), lang.t("val.slug_taken").into()));
        }
        Ok(_) => {}
        // A DB failure counts as "free" (the UNIQUE constraint still holds
        // at save time), but the warn keeps a persistently broken lookup
        // visible instead of silently disabling the check
        Err(err) => {
            tracing::warn!(error = %err, "slug uniqueness lookup failed, skipping check");
        }
    }
    Some(slug_raw.to_string())
}

/// Shared field validators: the source form, the profile form and the
/// import path enforce the same rules, so a configuration file cannot
/// plant an object the form would refuse (and the other way round). Each
/// validator answers with the localized message; the form attaches it to
/// its field, the import prefixes it with the offending row.
///
/// Validate a display name: not empty, at most [`caps::NAME_MAX`]
/// characters.
pub(super) fn validate_name(name: &str, lang: &Lang) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(lang.t("val.required").into());
    }
    if trimmed.chars().count() > caps::NAME_MAX {
        return Err(lang
            .t("val.field_too_long")
            .replace("{}", &caps::NAME_MAX.to_string()));
    }
    Ok(())
}

/// Validate a cache TTL: within [`caps::TTL_MIN`]..=[`caps::TTL_MAX`].
pub(super) fn validate_ttl(seconds: i64, lang: &Lang) -> Result<(), String> {
    if (caps::TTL_MIN..=caps::TTL_MAX).contains(&seconds) {
        Ok(())
    } else {
        Err(ttl_range_message(lang))
    }
}

/// The localized TTL-range message with the actual bounds substituted:
/// the numbers live next to [`caps::TTL_MIN`] / [`caps::TTL_MAX`], the
/// catalogs carry only `{min}` / `{max}` placeholders, so a cap change
/// cannot leave a stale range in the error text.
pub(super) fn ttl_range_message(lang: &Lang) -> String {
    lang.t_named(
        "val.ttl_range",
        &[
            ("min", caps::TTL_MIN.to_string()),
            ("max", caps::TTL_MAX.to_string()),
        ],
    )
}

/// Validate a slug's format (the uniqueness check is per table and stays
/// with the caller).
pub(super) fn validate_slug_format(slug: &str, lang: &Lang) -> Result<(), String> {
    if is_valid_slug(slug) {
        Ok(())
    } else {
        Err(lang.t("val.slug_format").into())
    }
}

/// Validate an access token: at most [`caps::ACCESS_TOKEN`] bytes and
/// only the unreserved ASCII the serve link embeds unescaped.
pub(super) fn validate_token(token: &str, lang: &Lang) -> Result<(), String> {
    if token.len() > caps::ACCESS_TOKEN {
        return Err(lang
            .t("val.field_too_long")
            .replace("{}", &caps::ACCESS_TOKEN.to_string()));
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))
    {
        return Err(lang.t("val.token_format").into());
    }
    Ok(())
}

/// Validate a tag list: at most [`caps::TAGS`] tags, each at most
/// [`caps::TAG_BYTES`] bytes.
pub(super) fn validate_tags(tags: &[String], lang: &Lang) -> Result<(), String> {
    if tags.len() > caps::TAGS {
        return Err(lang
            .t("val.too_many_tags")
            .replace("{}", &caps::TAGS.to_string()));
    }
    if tags.iter().any(|tag| tag.len() > caps::TAG_BYTES) {
        return Err(lang
            .t("val.field_too_long")
            .replace("{}", &caps::TAG_BYTES.to_string()));
    }
    Ok(())
}

/// Validate a header map: at most [`caps::HEADER_LINES`] entries, at most
/// [`caps::HEADER_BYTES`] bytes in total, and every name/value the HTTP
/// layer would accept.
pub(super) fn validate_header_map(
    headers: &std::collections::BTreeMap<String, String>,
    lang: &Lang,
) -> Result<(), String> {
    if headers.len() > caps::HEADER_LINES {
        return Err(lang
            .t("val.too_many_headers")
            .replace("{}", &caps::HEADER_LINES.to_string()));
    }
    let total: usize = headers.iter().map(|(k, v)| k.len() + v.len()).sum();
    if total > caps::HEADER_BYTES {
        return Err(lang
            .t("val.headers_too_long")
            .replace("{}", &caps::HEADER_BYTES.to_string()));
    }
    for (key, value) in headers {
        if axum::http::HeaderName::try_from(key.as_str()).is_err()
            || axum::http::HeaderValue::try_from(value.as_str()).is_err()
        {
            return Err(lang.t("val.header_invalid").replace("{}", key));
        }
    }
    Ok(())
}

/// Validate a country allowlist and return it normalized (uppercase,
/// without repeats): at most [`caps::COUNTRIES`] codes, each parsed by
/// the shared [`fumox_core::models::CountryCode`] rule (exactly two ASCII
/// letters), so a code the forms accept cannot be refused by the import
/// path or the cleanup forms, and the other way round.
pub(super) fn validate_countries(countries: &[String], lang: &Lang) -> Result<Vec<String>, String> {
    let mut normalized: Vec<String> = Vec::with_capacity(countries.len());
    for code in countries {
        let code = code.trim();
        if code.is_empty() {
            continue;
        }
        let Some(upper) = fumox_core::models::CountryCode::parse(code) else {
            return Err(lang.t("val.country_format").replace("{}", code));
        };
        let upper = upper.as_str().to_string();
        if !normalized.contains(&upper) {
            normalized.push(upper);
        }
    }
    if normalized.len() > caps::COUNTRIES {
        return Err(lang
            .t("val.too_many_countries")
            .replace("{}", &caps::COUNTRIES.to_string()));
    }
    Ok(normalized)
}

/// Compact size of a pipeline document, the measure both form builders
/// apply to the *generated* JSON and the import path to every stored
/// document (the stored JSON is re-rendered into every edit form and
/// recompiled by the preview, so a form or a file could otherwise plant a
/// pipeline up to the 1 MiB body limit, 16× the form cap). Measuring the
/// raw mode's pretty textarea text instead would refuse documents the
/// import accepts and reject them again on every later save.
fn pipeline_size(pipeline: &serde_json::Value) -> usize {
    serde_json::to_string(pipeline).map_or(usize::MAX, |text| text.len())
}

/// Validate + build the stored pipeline value from the shared pipeline
/// widget fields (`pipeline_mode`, the widget rows, the raw `pipeline`
/// textarea) of the source and profile forms. In builder mode the JSON is
/// generated from the widget fields server-side (a stale `pipeline`
/// textarea, if any, is ignored); in raw mode the textarea is the input.
/// Problems are pushed onto `errors` as `pipeline`-field messages; `None`
/// means no stored pipeline (or one that failed validation).
fn pipeline_from_form(
    form: &[(String, String)],
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
) -> Option<serde_json::Value> {
    // The last value of a repeated key wins, the same semantics as
    // `FormMap`
    let get = |key: &str| -> String {
        form.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    if get("pipeline_mode") == "builder" {
        let emitted = BuilderState::from_form(form).emit()?;
        // The issues name the input to fix; the validator reads the
        // document without the values the typed schema could not hold, so
        // one unreadable value does not mask the rest of the pipeline
        let issues = emitted.issues().to_vec();
        // The builder carries its own wording of the oversize message:
        // the fix is to drop widget rows, not to shorten a text field
        pipeline_document(
            emitted.document(),
            emitted.readable(),
            issues,
            lang,
            errors,
            "val.pipeline_builder_too_long",
        )
    } else {
        let pipeline_raw = get("pipeline");
        if pipeline_raw.trim().is_empty() {
            None
        } else {
            match serde_json::from_str::<serde_json::Value>(&pipeline_raw) {
                Ok(value) => pipeline_document(
                    &value,
                    &value,
                    Vec::new(),
                    lang,
                    errors,
                    "val.pipeline_too_long",
                ),
                Err(err) => {
                    errors.push((
                        "pipeline".into(),
                        lang.t("val.invalid_json").replace("{}", &err.to_string()),
                    ));
                    None
                }
            }
        }
    }
}

/// The tail both form modes share: the cap is measured on the compact
/// JSON (the stored form, the same measure the import path applies, so a
/// document of an accepted size is not refused again on every later
/// save), an oversized document is refused before the validator reads
/// it, then the document is compiled and every issue lands on the
/// `pipeline` field. `readable` is what the validator reads (the builder
/// strips the values its typed schema cannot hold); `issues` carries the
/// field issues collected before the compile pass; `too_long_key` is the
/// mode's own oversize wording.
fn pipeline_document(
    value: &serde_json::Value,
    readable: &serde_json::Value,
    issues: Vec<PipelineIssue>,
    lang: &Lang,
    errors: &mut Vec<(String, String)>,
    too_long_key: &str,
) -> Option<serde_json::Value> {
    if pipeline_size(value) > caps::PIPELINE_BYTES {
        errors.push((
            "pipeline".into(),
            lang.t(too_long_key)
                .replace("{}", &caps::PIPELINE_BYTES.to_string()),
        ));
        return None;
    }
    let mut issues = issues;
    if let Err(found) = CompiledPipeline::from_json(Some(readable)) {
        issues.extend(found);
    }
    if !issues.is_empty() {
        for issue in issues {
            errors.push(("pipeline".into(), lang.t_args(issue.key, &issue.args)));
        }
        return None;
    }
    Some(value.clone())
}

/// Render a typed URL problem in the panel language. The fetcher layer
/// returns [`fetcher::UrlProblem`] variants and knows no catalog keys;
/// this is the only place that maps them onto the `val.url_*` section of
/// the locales (the source form and the import validation render it).
fn url_problem_message(lang: &Lang, problem: &fetcher::UrlProblem) -> String {
    let (key, args): (&'static str, Vec<String>) = match problem {
        fetcher::UrlProblem::TooLong(limit) => ("val.url_too_long", vec![limit.to_string()]),
        fetcher::UrlProblem::Invalid(message) => ("val.url_invalid", vec![message.clone()]),
        fetcher::UrlProblem::Scheme(scheme) => ("val.url_scheme", vec![scheme.clone()]),
        fetcher::UrlProblem::NoHost => ("val.url_no_host", Vec::new()),
        fetcher::UrlProblem::Ssrf { reason, .. } => ("val.url_ssrf", vec![reason.clone()]),
    };
    lang.t_args(key, &args)
}

/// Clamp a requested page size into the allowed range.
pub fn clamp_limit(requested: Option<i64>) -> i64 {
    requested.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE)
}

/// Fetch the source list for form selects (id + name), enabled first.
pub async fn all_sources_for_selects(
    pool: &fumox_core::db::DbPool,
) -> Result<Vec<(String, String, bool)>, fumox_core::Error> {
    let list = fumox_core::repo::sources::list(pool, false).await?;
    Ok(list
        .into_iter()
        .map(|s| (s.id.clone(), s.name.clone(), s.enabled))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_header_is_ascii_and_decodes_to_the_message() {
        // Russian text (raw UTF-8 would mojibake in a Latin-1 header) plus
        // JSON-breaking characters
        let message = "источник включён, \"quote\" \\ backslash";
        let response = action_response(true, "/admin/sources/x", String::new(), message);

        let header = response
            .headers()
            .get("HX-Trigger")
            .expect("HX-Trigger must be set")
            .to_str()
            .expect("header must be visible ASCII")
            .to_string();

        // Undo the percent-encoding exactly like the admin JS does
        let bytes: Vec<u8> = {
            let mut out = Vec::new();
            let mut rest = header.as_bytes();
            while !rest.is_empty() {
                if rest[0] == b'%' && rest.len() >= 3 {
                    out.push(
                        u8::from_str_radix(std::str::from_utf8(&rest[1..3]).unwrap(), 16).unwrap(),
                    );
                    rest = &rest[3..];
                } else {
                    out.push(rest[0]);
                    rest = &rest[1..];
                }
            }
            out
        };
        let decoded = String::from_utf8(bytes).unwrap();
        assert!(decoded.contains(&format!("\"message\": \"{message}\"")));
    }

    #[test]
    fn plain_browser_gets_a_redirect_without_toast_header() {
        let response = action_response(false, "/admin/sources", String::new(), "готово");
        assert!(response.headers().get("HX-Trigger").is_none());
        assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
        // The toast rides in a response header, not in the URL: the
        // redirect target stays clean, so nothing of the message ends up
        // in the address bar or the history
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("plain path must redirect")
            .to_str()
            .unwrap();
        assert_eq!(location, "/admin/sources");
        let flash = response
            .headers()
            .get(crate::admin::flash::FLASH_HEADER)
            .expect("the toast must ride along")
            .to_str()
            .unwrap();
        // Percent-encoded so the wire stays ASCII
        assert_eq!(flash, "%D0%B3%D0%BE%D1%82%D0%BE%D0%B2%D0%BE");
        assert!(
            response
                .headers()
                .get(crate::admin::flash::FLASH_LEVEL_HEADER)
                .is_some()
        );
    }

    #[test]
    fn flash_redirect_keeps_the_target_query() {
        let response = flash_redirect("/admin/proxies?page=2", "done", "error");
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("flash_redirect must carry a Location")
            .to_str()
            .unwrap();
        assert_eq!(location, "/admin/proxies?page=2");
        assert_eq!(
            response
                .headers()
                .get(crate::admin::flash::FLASH_LEVEL_HEADER)
                .unwrap(),
            "error"
        );
    }

    #[test]
    fn pct_and_bar_width_hold_at_the_boundaries() {
        assert_eq!(pct_of(1, 0), 0);
        assert_eq!(pct_of(1, 4), 25);
        assert_eq!(bar_width_of(1, 100), 1);
        assert_eq!(bar_width_of(0, 100), 0);
        assert_eq!(bar_width_of(100, 0), 0);
    }

    #[test]
    fn ingest_days_are_oldest_first_and_zero_filled() {
        let now = 10 * 86_400 + 3_600; // mid of the last day
        let today = 10 * 86_400;
        // Rows for today and two days ago; yesterday has no row at all
        let rows = [
            IngestDayRow {
                day: today - 2 * 86_400,
                created: 5,
            },
            IngestDayRow {
                day: today,
                created: 9,
            },
        ];
        let days = fill_ingest_days(&rows, now);
        assert_eq!(days.len(), 7);
        assert_eq!(days[0].0, today - 6 * 86_400);
        assert_eq!(days[6].0, today);
        for pair in days.windows(2) {
            assert_eq!(pair[1].0, pair[0].0 + 86_400);
        }
        // The skipped day is zero; the present days carry their counts
        assert_eq!(days[4], (today - 2 * 86_400, 5));
        assert_eq!(days[5], (today - 86_400, 0));
        assert_eq!(days[6], (today, 9));
        let ingest_max = days.iter().map(|(_, count)| *count).max().unwrap_or(0);
        assert_eq!(ingest_max, 9);
    }

    #[test]
    fn query_pairs_keep_every_value_of_a_repeating_key() {
        use axum::extract::Query;

        let uri: axum::http::Uri =
            "/admin/proxies?status=unknown&status=alive&page=2&status=quarantine"
                .parse()
                .expect("uri parses");
        let Query(pairs) = Query::<QueryPairs>::try_from_uri(&uri).expect("query parses");
        assert_eq!(
            pairs.all("status").collect::<Vec<_>>(),
            vec!["unknown", "alive", "quarantine"]
        );
        // Single-valued lookups keep HashMap-like semantics
        assert_eq!(pairs.get("page").map(String::as_str), Some("2"));
        assert_eq!(pairs.get("missing"), None);

        // For contrast: `FormMap` keeps only the last value
        let Query(map) = Query::<FormMap>::try_from_uri(&uri).expect("query parses");
        assert_eq!(map.get("status").map(String::as_str), Some("quarantine"));
    }

    /// The embedded catalogs, without touching a locales directory.
    fn test_lang() -> Lang {
        crate::admin::i18n::Locales::load(std::path::Path::new("/nonexistent")).default_lang()
    }

    /// The shared pipeline form validation: raw mode takes the textarea
    /// verbatim, reports broken JSON as a `pipeline`-field error and
    /// stores a well-formed document as-is.
    #[test]
    fn pipeline_from_form_accepts_raw_json_and_reports_bad_input() {
        let lang = test_lang();

        // No mode field = raw mode; an empty textarea stores no pipeline
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&[], &lang, &mut errors), None);
        assert!(errors.is_empty(), "{errors:?}");

        let form = vec![("pipeline".to_string(), r#"{"version": 1}"#.to_string())];
        let mut errors = Vec::new();
        let pipeline = pipeline_from_form(&form, &lang, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            pipeline.as_ref(),
            Some(&serde_json::json!({ "version": 1 }))
        );

        // Broken JSON is reported on the pipeline field
        let form = vec![("pipeline".to_string(), "{oops".to_string())];
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&form, &lang, &mut errors), None);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].0, "pipeline");
        assert!(errors[0].1.contains("key must be a string"), "{errors:?}");

        // The cap fires on the compact JSON, the measure the import path
        // applies
        let oversized = serde_json::json!({
            "version": 1,
            "rename": [{
                "match": "x".repeat(caps::PIPELINE_BYTES),
                "replace": "y",
                "target": "name",
            }],
        });
        let form = vec![("pipeline".to_string(), oversized.to_string())];
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&form, &lang, &mut errors), None);
        assert!(
            errors
                .iter()
                .any(|(field, message)| field == "pipeline" && message.contains("65536")),
            "{errors:?}"
        );

        // A document that fits is accepted in its pretty rendering too
        let fits = serde_json::json!({
            "version": 1,
            "rename": [{
                "match": "chrome",
                "replace": "firefox",
                "target": "name",
            }],
        });
        let form = vec![("pipeline".to_string(), fits.to_string())];
        let mut errors = Vec::new();
        assert_eq!(
            pipeline_from_form(&form, &lang, &mut errors),
            Some(fits.clone()),
            "{errors:?}"
        );
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// Builder mode: an empty widget emits nothing, a filled row is
    /// generated server-side into the stored JSON, and the generated
    /// document is held to the same cap (measured compact, via
    /// `pipeline_size`).
    #[test]
    fn pipeline_from_form_builds_from_widget_rows_in_builder_mode() {
        let lang = test_lang();

        // No widget rows: the generated document is only `{"version": 1}`,
        // which the builder drops (nothing configured)
        let form = vec![("pipeline_mode".to_string(), "builder".to_string())];
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&form, &lang, &mut errors), None);
        assert!(errors.is_empty(), "{errors:?}");

        let form: Vec<(String, String)> = [
            ("pipeline_mode", "builder"),
            ("ped_rename_0_match", "chrome"),
            ("ped_rename_0_replace", "firefox"),
            ("ped_rename_0_target", "param"),
            ("ped_rename_0_key", "fp"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let mut errors = Vec::new();
        let pipeline = pipeline_from_form(&form, &lang, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        let pipeline = pipeline.expect("a filled widget row must store a pipeline");
        assert_eq!(pipeline["rename"][0]["match"], "chrome");

        // The builder ignores a stale raw textarea
        let form: Vec<(String, String)> = [
            ("pipeline_mode", "builder"),
            ("pipeline", "{oops"),
            ("ped_rename_0_match", "chrome"),
            ("ped_rename_0_replace", "firefox"),
            ("ped_rename_0_target", "param"),
            ("ped_rename_0_key", "fp"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let mut errors = Vec::new();
        assert!(pipeline_from_form(&form, &lang, &mut errors).is_some());
        assert!(
            errors.is_empty(),
            "the stale textarea must be ignored: {errors:?}"
        );

        // Enough rows to push the generated compact JSON past the cap:
        // refused with the builder's own oversize wording
        let mut form: Vec<(String, String)> =
            vec![("pipeline_mode".to_string(), "builder".to_string())];
        for i in 0..256usize {
            form.push((format!("ped_rename_{i}_match"), "x".repeat(300)));
            form.push((format!("ped_rename_{i}_replace"), "y".to_string()));
            form.push((format!("ped_rename_{i}_target"), "name".to_string()));
        }
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&form, &lang, &mut errors), None);
        assert!(
            errors
                .iter()
                .any(|(field, message)| field == "pipeline" && message.contains("65536")),
            "{errors:?}"
        );
    }

    /// A mistyped cap is reported from the field that holds it, and the
    /// rest of the pipeline is still checked: one unreadable value must
    /// not mask the problems around it.
    #[test]
    fn pipeline_from_form_reports_a_mistyped_cap_from_the_field() {
        let lang = test_lang();
        let form: Vec<(String, String)> = [
            ("pipeline_mode", "builder"),
            ("ped_limit", "set"),
            ("ped_limit_count", "many"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let mut errors = Vec::new();
        assert_eq!(pipeline_from_form(&form, &lang, &mut errors), None);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].0, "pipeline");
        assert!(errors[0].1.contains("many"), "{errors:?}");
    }

    /// The slug rules are shared: the same format rules the import path
    /// applies, checked by a plain predicate.
    #[test]
    fn slug_rules_hold_the_shared_format_rules() {
        assert!(is_valid_slug("ab"));
        assert!(is_valid_slug("a-b_c9"));
        assert!(!is_valid_slug("a")); // too short
        assert!(!is_valid_slug("-ab")); // must start alphanumeric
        assert!(!is_valid_slug("a b")); // space outside the charset
        assert!(!is_valid_slug(&"a".repeat(65))); // too long
        assert!(is_valid_slug(&"a".repeat(64)));
    }

    /// The uniqueness half of the shared slug validation, against a stub
    /// lookup: the row found is free when it is the row being edited,
    /// taken when it belongs to another row, and a failed lookup counts
    /// as free (the table's UNIQUE constraint still holds at save time).
    #[tokio::test]
    async fn validate_slug_judges_uniqueness_from_the_lookup_row() {
        struct Row(&'static str);
        impl RowId for Row {
            fn row_id(&self) -> &str {
                self.0
            }
        }
        let found =
            |row: Option<Row>| std::future::ready::<fumox_core::Result<Option<Row>>>(Ok(row));
        let lang = test_lang();

        let mut errors = Vec::new();
        let slug = validate_slug(
            "same",
            Some("row-1"),
            &lang,
            &mut errors,
            found(Some(Row("row-1"))),
        )
        .await;
        assert_eq!(slug, Some("same".to_string()));
        assert!(errors.is_empty(), "{errors:?}");

        let mut errors = Vec::new();
        validate_slug(
            "taken",
            Some("row-1"),
            &lang,
            &mut errors,
            found(Some(Row("row-2"))),
        )
        .await;
        assert_eq!(
            errors,
            vec![("slug".to_string(), lang.t("val.slug_taken").to_string())]
        );

        let mut errors = Vec::new();
        validate_slug(
            "any",
            Some("row-1"),
            &lang,
            &mut errors,
            std::future::ready::<fumox_core::Result<Option<Row>>>(Err(fumox_core::Error::Config(
                "db down".into(),
            ))),
        )
        .await;
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// The credential mask is a fixed shape: three leading characters
    /// plus a fixed tail, a short value hidden entirely. The prefix is
    /// counted in characters, so a non-ASCII secret keeps three of them
    /// and never splits one in half.
    #[test]
    fn mask_secret_keeps_a_three_character_prefix() {
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("abc"), "••••");
        assert_eq!(mask_secret("abcd"), "abc…••••");
        assert_eq!(mask_secret("abcdef"), "abc…••••");
        assert_eq!(mask_secret("ключ"), "клю…••••");
        assert_eq!(mask_secret("日本語のトークン"), "日本語…••••");
        assert_eq!(mask_secret("鍵"), "••••");
    }

    /// The split aggregates bucket every proxy status: the per-status SUM
    /// predicates are generated from `ProxyStatus::all()`, so a row's
    /// buckets always sum to its total. A status missing from the
    /// predicates (or a row struct missing the column) breaks the sum
    /// here instead of silently disappearing from the dashboard.
    #[tokio::test]
    async fn the_dashboard_splits_bucket_every_status() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig::default(),
            Default::default(),
        )
        .await;
        let pool = state.pool.clone();

        // One proxy of every status, split over two schemes and two
        // countries, all linked to one source (the per-source table joins
        // through the links)
        sqlx::query(
            "INSERT INTO sources (id, name, url, enabled, created_at, updated_at)
             VALUES ('src-1', 'one', 'https://one.example/list', 1, 1, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (index, status) in ProxyStatus::all().iter().enumerate() {
            sqlx::query(
                "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, geo_country, created_at, updated_at)
                 VALUES (?, ?, ?, 'h.example.com', 443, 'c', ?, ?, 1, 1)",
            )
            .bind(format!("fp-{index}"))
            .bind(if index % 2 == 0 { "vless" } else { "ss" })
            .bind(format!("p-{index}"))
            .bind(status.as_str())
            .bind(if index % 2 == 0 { "DE" } else { "FR" })
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at)
                 VALUES ((SELECT id FROM proxies WHERE fingerprint = ?), 'src-1', 1)",
            )
            .bind(format!("fp-{index}"))
            .execute(&pool)
            .await
            .unwrap();
        }

        let scheme_bucket = |row: &SchemeSplitRow, status: &str| match status {
            "unknown" => row.unknown,
            "alive" => row.alive,
            "ready" => row.ready,
            "quarantine" => row.quarantine,
            "removed" => row.removed,
            other => unreachable!("every ProxyStatus needs a bucket column: {other}"),
        };
        let country_bucket = |row: &CountrySplitRow, status: &str| match status {
            "unknown" => row.unknown,
            "alive" => row.alive,
            "ready" => row.ready,
            "quarantine" => row.quarantine,
            "removed" => row.removed,
            other => unreachable!("every ProxyStatus needs a bucket column: {other}"),
        };
        let source_bucket = |row: &SourceStatRow, status: &str| match status {
            "unknown" => row.unknown,
            "alive" => row.alive,
            "ready" => row.ready,
            "quarantine" => row.quarantine,
            "removed" => row.removed,
            other => unreachable!("every ProxyStatus needs a bucket column: {other}"),
        };

        let schemes = scheme_split(&pool).await.unwrap();
        for row in &schemes {
            let bucketed: i64 = ProxyStatus::all()
                .iter()
                .map(|status| scheme_bucket(row, status.as_str()))
                .sum();
            assert_eq!(
                bucketed, row.total,
                "scheme {} must bucket every proxy",
                row.value
            );
        }
        let countries = country_split(&pool, i64::MAX).await.unwrap();
        for row in &countries {
            let bucketed: i64 = ProxyStatus::all()
                .iter()
                .map(|status| country_bucket(row, status.as_str()))
                .sum();
            assert_eq!(
                bucketed, row.total,
                "country {:?} must bucket every proxy",
                row.value
            );
        }
        let sources = source_health_split(&pool).await.unwrap();
        assert_eq!(sources.len(), 1);
        for row in &sources {
            let bucketed: i64 = ProxyStatus::all()
                .iter()
                .map(|status| source_bucket(row, status.as_str()))
                .sum();
            assert_eq!(
                bucketed, row.total,
                "source {} must bucket every proxy",
                row.name
            );
            // The oldest-ready stamp rides the same bound parameters
            assert!(row.oldest_ready_at.is_some(), "{row:?}");
        }
        for status in ProxyStatus::all() {
            let counted: i64 = schemes
                .iter()
                .map(|row| scheme_bucket(row, status.as_str()))
                .sum();
            assert_eq!(
                counted,
                1,
                "status {} must land in a bucket",
                status.as_str()
            );
        }
    }

    /// The fastest-proxies top includes only ready rows that have a speed
    /// measurement, fastest first; an unmeasured ready row and a fast
    /// non-ready row must not appear.
    #[tokio::test]
    async fn the_dashboard_fastest_top_uses_measured_ready_rows_only() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig::default(),
            Default::default(),
        )
        .await;
        let pool = state.pool.clone();
        sqlx::query(
            "INSERT INTO sources (id, name, url, enabled, created_at, updated_at)
             VALUES ('src-fast', 'fast', 'https://fast.example/list', 1, 1, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (fp, status, speed) in [
            ("fp-slow", "ready", Some(2.5)),
            ("fp-fast", "ready", Some(88.8)),
            ("fp-no-speed", "ready", None),
            ("fp-alive-fast", "alive", Some(99.9)),
        ] {
            sqlx::query(
                "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, speed_mbps, created_at, updated_at)
                 VALUES (?, 'vless', ?, 'h.example.com', 443, 'c', ?, ?, 1, 1)",
            )
            .bind(fp)
            .bind(fp)
            .bind(status)
            .bind(speed)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at)
                 VALUES ((SELECT id FROM proxies WHERE fingerprint = ?), 'src-fast', 1)",
            )
            .bind(fp)
            .execute(&pool)
            .await
            .unwrap();
        }

        let headers = HeaderMap::new();
        let mut conn = pool.acquire().await.unwrap();
        let (_, fastest, _, _) = dashboard_splits(&state, &headers, &mut conn, 10)
            .await
            .unwrap();
        let names: Vec<&str> = fastest.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, vec!["fp-fast", "fp-slow"]);
    }

    /// The dashboard page as the operator receives it, body included. A
    /// degraded widget must never take the page down, so the status is
    /// asserted here once for every degradation test below.
    async fn dashboard_page(state: &AdminState) -> String {
        let response = dashboard(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a degraded widget must not fail the whole page"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body readable");
        String::from_utf8(bytes.to_vec()).expect("the page is UTF-8")
    }

    /// A triage widget that could not be read has to say why. The page
    /// degrades (empty block, inline note) and the note names the class
    /// of the failure — never the database's own text, which quotes the
    /// schema back at the operator and belongs in the log line.
    ///
    /// Only the source-errors read breaks here: `sources.last_error` is
    /// read by no other dashboard query, so the rest of the page is
    /// unaffected and the note is this widget's alone.
    #[tokio::test]
    async fn a_failed_source_errors_read_names_the_failure_on_the_page() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig::default(),
            Default::default(),
        )
        .await;
        sqlx::query("ALTER TABLE sources DROP COLUMN last_error")
            .execute(&state.pool)
            .await
            .unwrap();

        let page = dashboard_page(&state).await;
        let lang = state.locales.lang_from_headers(&HeaderMap::new());

        assert!(
            page.contains("SQL logic error"),
            "the note must name the class of the failed read"
        );
        assert!(
            !page.contains("last_error"),
            "the page must not quote the database's own text"
        );
        assert!(
            !page.contains(lang.t("dash.load_failed")),
            "the note must carry the reason, not the bare catalog line"
        );
    }

    /// Both triage reads keep the reason they failed with, so the note
    /// can name it: a dropped error cannot be recovered downstream.
    #[tokio::test]
    async fn both_triage_widgets_keep_the_reason_their_read_failed_with() {
        let (_dir, state) = crate::admin::test_admin_state(
            fumox_core::config::AdminConfig::default(),
            Default::default(),
        )
        .await;
        // Both reads go through `sources`; every child table is empty, so
        // the drop does not trip a foreign key
        sqlx::query("DROP TABLE sources")
            .execute(&state.pool)
            .await
            .unwrap();

        let mut conn = state.pool.acquire().await.unwrap();
        let ((recent_errors, recent_errors_error), (sources, sources_error)) =
            dashboard_triage_widgets(&mut conn, 10).await;

        assert!(recent_errors.is_empty(), "{recent_errors:?}");
        assert!(sources.is_empty(), "{sources:?}");
        assert_eq!(recent_errors_error.as_deref(), Some("SQL logic error"));
        assert_eq!(sources_error.as_deref(), Some("SQL logic error"));
    }

    /// The dashboard's SQL carries no status string literals: every
    /// status value is generated from `ProxyStatus::all()` and bound as a
    /// parameter, so a new status cannot be missed by a query the enum
    /// does not know about.
    #[test]
    fn the_dashboard_sql_carries_no_status_literals() {
        let source = include_str!("mod.rs");
        for status in ProxyStatus::all() {
            for predicate in [
                format!("status = '{}'", status.as_str()),
                format!("status IN ('{}'", status.as_str()),
            ] {
                assert!(
                    !source.contains(&predicate),
                    "the dashboard SQL must bind {predicate:?}, not inline it"
                );
            }
        }
    }

    /// A driver error carrying a SQLite result code, as the driver reports
    /// it (the extended code, decimal).
    #[derive(Debug)]
    struct FakeDbError {
        code: Option<&'static str>,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("boom")
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "boom"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.map(std::borrow::Cow::Borrowed)
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn db_error(code: Option<&'static str>) -> sqlx::Error {
        sqlx::Error::Database(Box::new(FakeDbError { code }))
    }

    fn reason_for(code: Option<&'static str>) -> String {
        load_failure_reason(&fumox_core::Error::Sqlx(db_error(code)))
    }

    #[test]
    fn load_failure_maps_sqlite_primary_codes_to_operator_texts() {
        // Pins every mapped primary result code to the exact text the
        // operator sees (https://www.sqlite.org/rescode.html).
        for (primary, expected) in [
            (1, "SQL logic error"),                   // SQLITE_ERROR
            (5, "database is locked"),                // SQLITE_BUSY
            (6, "table is locked"),                   // SQLITE_LOCKED
            (7, "out of memory"),                     // SQLITE_NOMEM
            (8, "read-only database"),                // SQLITE_READONLY
            (10, "disk I/O error"),                   // SQLITE_IOERR
            (11, "database disk image is malformed"), // SQLITE_CORRUPT
            (13, "database or disk is full"),         // SQLITE_FULL
            (14, "unable to open the database file"), // SQLITE_CANTOPEN
            (17, "schema changed"),                   // SQLITE_SCHEMA
            (26, "file is not a database"),           // SQLITE_NOTADB
        ] {
            assert_eq!(sqlite_primary_failure_reason(primary), expected);
        }
    }

    #[test]
    fn load_failure_reaches_the_page_through_the_driver_error() {
        for (code, expected) in [
            ("1", "SQL logic error"),
            ("5", "database is locked"),
            ("6", "table is locked"),
            ("7", "out of memory"),
            ("8", "read-only database"),
            ("10", "disk I/O error"),
            ("11", "database disk image is malformed"),
            ("13", "database or disk is full"),
            ("14", "unable to open the database file"),
            ("17", "schema changed"),
            ("26", "file is not a database"),
        ] {
            assert_eq!(reason_for(Some(code)), expected, "SQLite code {code}");
        }
    }

    #[test]
    fn load_failure_masks_extended_codes_to_the_primary_class() {
        assert_eq!(sqlite_primary_code(Some("517")), Some(5));
        assert_eq!(sqlite_primary_code(Some("8")), Some(8));
        assert_eq!(sqlite_primary_code(None), None);
        assert_eq!(sqlite_primary_code(Some("not-a-code")), None);
        // SQLITE_BUSY_RECOVERY (261) and SQLITE_BUSY_SNAPSHOT (517) are
        // both SQLITE_BUSY (5); SQLITE_READONLY_RECOVERY (264) is
        // SQLITE_READONLY (8)
        assert_eq!(reason_for(Some("261")), "database is locked");
        assert_eq!(reason_for(Some("517")), "database is locked");
        assert_eq!(reason_for(Some("264")), "read-only database");
    }

    #[test]
    fn load_failure_falls_back_on_absent_or_unparseable_codes() {
        assert_eq!(reason_for(None), "database error");
        assert_eq!(reason_for(Some("not-a-code")), "database error");
        // A primary code with no dedicated text falls back too
        assert_eq!(reason_for(Some("9")), "database error");
    }

    #[test]
    fn load_failure_maps_non_database_driver_errors() {
        assert_eq!(
            load_failure_reason(&fumox_core::Error::Sqlx(sqlx::Error::Io(
                std::io::Error::other("disk gone")
            ))),
            "connection I/O error"
        );
        assert_eq!(
            load_failure_reason(&fumox_core::Error::Sqlx(sqlx::Error::PoolTimedOut)),
            "connection pool timeout"
        );
        assert_eq!(
            load_failure_reason(&fumox_core::Error::Sqlx(sqlx::Error::PoolClosed)),
            "connection pool closed"
        );
        assert_eq!(
            load_failure_reason(&fumox_core::Error::Sqlx(sqlx::Error::RowNotFound)),
            "unexpected read error"
        );
    }

    #[test]
    fn load_failure_maps_non_driver_errors() {
        assert_eq!(
            load_failure_reason(&fumox_core::Error::Migration(
                sqlx::migrate::MigrateError::VersionMissing(0)
            )),
            "database migration error"
        );
        for err in [
            fumox_core::Error::Database("x".into()),
            fumox_core::Error::NotFound("x".into()),
            fumox_core::Error::Config("x".into()),
            fumox_core::Error::Parse("x".into()),
        ] {
            assert_eq!(load_failure_reason(&err), "database error");
        }
    }
}
