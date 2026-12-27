//! Probe overview screen and the SSE event stream.

use super::server_error;
use crate::admin::AdminState;
use crate::admin::i18n::{Lang, impl_i18n};
use crate::admin::presentation::fmt_opt_ts_element;
use crate::admin::render_html;
use crate::admin::theme::{self, Theme};
use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use fumox_core::config::ProbeConfig;
use fumox_core::models::ProxyStatus;
use fumox_core::probe_backlog::{
    BacklogDiagnostic, BacklogInputs, BacklogLevel, compute_backlog, heartbeat_stale_after,
    meow_stale_after,
};
use fumox_core::repo::probe::meta::{
    Heartbeat as HeartbeatRecord, LastRotation, MeowMemory, ServerRetentionStamp,
};
use fumox_core::repo::proxies::QuarantineQueueRow;
use fumox_core::repo::{meta_get_many, probe as probe_repo, proxies};
use futures_util::Stream;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Lifetime cap on a single SSE connection: even with `keep_alive`
/// keepalive pings, a slow-loris client that never reads from the stream
/// would otherwise sit on a per-IP admin slot forever. The stream closes
/// 10 minutes after connect regardless of traffic, with one advisory
/// event before it goes. The browser-side `EventSource` reconnects on
/// its own when the socket closes, so this is harmless to the UI.
const SSE_MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(600);

/// One `meta` stamp as the panel reads it.
///
/// The three states are kept apart on purpose: "the daemon has not
/// written this yet" and "the daemon wrote something nobody can read"
/// are different facts, and the second one is a problem the operator
/// has to see.
#[derive(Debug)]
enum MetaRecord<T> {
    /// No row for the key: the daemon has not written it (yet).
    Missing,
    /// A row exists but does not parse: a daemon that wrote a shape
    /// this build does not know, or a write that was cut short.
    Unreadable,
    /// The parsed record.
    Value(T),
}

/// Parse one JSON `meta` payload. A record that does not parse is
/// logged and reported as [`MetaRecord::Unreadable`] instead of being
/// dropped silently.
fn meta_record<T: DeserializeOwned>(key: &str, raw: Option<&str>) -> MetaRecord<T> {
    match raw {
        None => MetaRecord::Missing,
        Some(text) => match serde_json::from_str::<T>(text) {
            Ok(value) => MetaRecord::Value(value),
            Err(err) => {
                tracing::warn!(key, error = %err, "probe meta record is unreadable");
                MetaRecord::Unreadable
            }
        },
    }
}

/// The same for the plain-text stamps (`meow_last_ok`).
fn meta_ts_record(key: &str, raw: Option<&str>) -> MetaRecord<i64> {
    match raw {
        None => MetaRecord::Missing,
        Some(text) => match text.trim().parse::<i64>() {
            Ok(ts) => MetaRecord::Value(ts),
            Err(err) => {
                tracing::warn!(key, error = %err, "probe meta record is unreadable");
                MetaRecord::Unreadable
            }
        },
    }
}

/// Parsed `probe_heartbeat` meta value. The wire parsing goes through the
/// shared [`fumox_core::repo::probe::meta::Heartbeat`] contract; this view
/// adds the staleness verdict the card renders.
struct Heartbeat {
    ts: i64,
    pid: u32,
    version: String,
    /// Effective beat period reported by the daemon. `None` for records
    /// written before the field existed; the staleness check then falls
    /// back to the server's own config.
    interval_secs: Option<u64>,
    /// Effective cycle period reported by the daemon (same contract as
    /// `interval_secs`): the meow-contact staleness must threshold against
    /// the cycle the daemon actually runs, not this server's config copy.
    cycle_interval_secs: Option<u64>,
    alive: bool,
}

/// Parsed `meow_last_ok` contact stamp with its staleness verdict. A
/// historical timestamp alone must not render as "available": the card
/// used to show green for a contact from any point in the past.
struct MeowContact {
    ts: i64,
    alive: bool,
}

/// RSS as a share of the limit, when meow-rs resolved one.
fn percent_of_limit(mem: &MeowMemory) -> Option<f64> {
    (mem.os_limit_bytes > 0).then_some(mem.rss_bytes as f64 * 100.0 / mem.os_limit_bytes as f64)
}

/// Human-readable byte count, one decimal above a KiB.
///
/// Unlike the settings page's whole-unit formatter (that one renders file
/// sizes), RSS moves continuously, so exact divisibility would print
/// `10412 KiB`. Limits run into gibibytes, so those print as `2.0 GiB`
/// rather than `2048.0 MiB`.
fn fmt_rss_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * KIB;
    const GIB: f64 = 1024.0 * MIB;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// The kernel RSS line, e.g. `RSS 24.5 MiB · 1.2% / 2.0 GiB`.
///
/// Plain text, and it has to stay that way: `probe.html` renders it through
/// an escaping handle, so any markup folded in here (a `time` element, say)
/// reaches the reader as literal `<time ...>` source. The timestamp is
/// rendered by the template instead, through `ts(..) | safe`.
fn rss_line(mem: &MeowMemory) -> String {
    let mut line = format!("RSS {}", fmt_rss_bytes(mem.rss_bytes));
    if let Some(pct) = percent_of_limit(mem) {
        line.push_str(&format!(
            " · {pct:.1}% / {}",
            fmt_rss_bytes(mem.os_limit_bytes)
        ));
    }
    line
}

#[derive(Template)]
#[template(path = "probe.html")]
struct ProbeTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    proxy_counts: Vec<(String, i64)>,
    heartbeat: Option<Heartbeat>,
    /// The heartbeat record exists but does not parse: the card shows it
    /// as a dead daemon with its own wording, and the banner calls it
    /// out as such.
    heartbeat_unreadable: bool,
    meow_last_ok: Option<MeowContact>,
    /// The meow contact record exists but does not parse.
    meow_unreadable: bool,
    /// Last retention run of the probe daemon (`last_rotation` meta),
    /// rendered with the current journal row counts.
    last_rotation: Option<LastRotation>,
    /// Last *server-side* retention pass (`server_retention` meta): the
    /// scheduler sweeps the two journals the server itself writes. Kept
    /// separate from the daemon's stamp — its `probe_results` counter is
    /// the daemon's own metric — and named as its own source in the card.
    server_retention: Option<ServerRetentionStamp>,
    /// Current `probe_results` / `fetch_log` sizes, read against the
    /// rotation stamp: a fresh stamp on a growing table is still a leak.
    journal_probe_rows: i64,
    journal_fetch_rows: i64,
    /// The configured lifetime caps of the same two tables (`[retention]`
    /// block), rendered next to the row counters: a row count alone says
    /// nothing about whether the daemon is keeping up with the rotation.
    retention_probe_days: u32,
    retention_fetch_days: u32,
    /// `[retention].removed_proxies_days`: the TTL after which the
    /// server's own sweep wipes the `removed` tier. `0` renders nothing —
    /// an off purge must not read as a zero-days one.
    retention_removed_days: u32,
    /// Kernel RSS as published by the probe daemon (`meow_memory` meta,
    /// parsed through the shared `repo::probe::meta::MeowMemory` contract).
    meow_memory: Option<MeowMemory>,
    /// Check-coverage buckets (`none`/`t1_only`/`t2_only`/`both`), fixed
    /// order, zero-filled, each links into the filtered proxy browser.
    coverage: Vec<(String, i64)>,
    /// Whether `[network].speed_enabled` is on: the speed card renders its
    /// numbers only then, otherwise every counter would read as a
    /// worrying zero.
    speed_enabled: bool,
    /// Rows carrying a speed measurement (`speed_mbps` set), retired
    /// ones excluded.
    speed_measured: i64,
    /// Of those [`Self::speed_measured`]: rows whose measurement is older
    /// than `[network].speed_interval_secs` — the next T2 cycle re-measures
    /// them, so a high number here is latency of the re-measure queue,
    /// not data loss.
    speed_stale: i64,
    /// Failed `speed`-kind journal attempts over the last 24 h.
    speed_fail_24h: i64,
    /// Failed `trace`-kind journal attempts over the last 24 h.
    trace_fail_24h: i64,
    /// True count of proxies in `status = 'quarantine'` (from
    /// `proxy_counts`). The `queue` table view is truncated to 50 rows,
    /// so it cannot be used to size the card.
    quarantine_count: i64,
    queue: Vec<QuarantineQueueRow>,
    /// Read-only view of `[probe]` settings used by the banner and the
    /// config-snapshot line. Sourced from `AdminState::probe` so the
    /// banner always sees the same config the rest of the page would.
    probe_view: ProbeView,
    /// Backlog diagnostic for the banner, always present: the level
    /// (`Ok` when nothing fired) says what the banner has to say, the
    /// block renders on every page.
    backlog: BacklogDiagnostic,
}

/// Read-only DTO of the `[probe]` block: only the fields the
/// `/admin/probe` page actually surfaces (the config-snapshot line).
/// Decouples the template from `ProbeConfig`'s serde internals.
#[derive(Clone, Copy, Debug)]
struct ProbeView {
    cycle_interval_secs: u64,
    concurrency: usize,
}

impl ProbeView {
    fn from(cfg: &ProbeConfig) -> Self {
        Self {
            cycle_interval_secs: cfg.cycle_interval_secs,
            concurrency: cfg.concurrency,
        }
    }
}

/// CSS modifier suffix appended to `.flash`. `None` would also
/// work, but the existing `.flash` style is reserved for neutral
/// info bars, every diagnostic lands in a warning/danger variant.
fn backlog_level_class(level: BacklogLevel) -> &'static str {
    match level {
        BacklogLevel::Ok => "ok",
        BacklogLevel::Warning => "warning",
        BacklogLevel::Danger => "danger",
    }
}

/// `probe.level_*` key for the level label inside the title.
fn backlog_level_key(level: BacklogLevel) -> &'static str {
    match level {
        BacklogLevel::Ok => "probe.level_ok",
        BacklogLevel::Warning => "probe.level_warning",
        BacklogLevel::Danger => "probe.level_danger",
    }
}

impl ProbeTemplate {
    fn proxy_total(&self) -> i64 {
        self.proxy_counts.iter().map(|(_, count)| count).sum()
    }
    /// Number of quarantined proxies shown in the queue table below
    /// (`min(quarantine_count, 50)`).
    fn queue_shown(&self) -> i64 {
        self.queue.len() as i64
    }
    /// The truncation hint of the quarantine card: how many rows the
    /// table shows and how many there are in total. The two numbers are
    /// the ones the card shows next to it, so the hint cannot be read as
    /// "50 of 50" next to a card that counts 60.
    fn queue_hint(&self) -> String {
        self.lang
            .t("probe.queue_nearest")
            .replacen("{}", &self.queue_shown().to_string(), 1)
            .replacen("{}", &self.quarantine_count.to_string(), 1)
    }
    /// The kernel RSS line for the card, empty when there is no reading.
    fn mem_line(&self) -> String {
        self.meow_memory.as_ref().map_or_else(String::new, rss_line)
    }

    /// When the reading was taken, for the template to render as a `time`
    /// element beside the rest of the line.
    fn mem_ts(&self) -> i64 {
        self.meow_memory.as_ref().map_or(0, |mem| mem.ts)
    }

    /// Whether a reading is worth showing at all.
    fn has_mem(&self) -> bool {
        self.meow_memory.is_some()
    }
    /// The next scheduled check for a quarantined proxy.
    fn next_check(&self, row: &QuarantineQueueRow) -> String {
        fmt_opt_ts_element(row.ladder_at)
    }

    /// Ladder step label: *second chance* or *recheck N*.
    fn step_label(&self, row: &QuarantineQueueRow) -> String {
        if row.ladder_step < 1 {
            self.lang.t("probe.step_second_chance").to_string()
        } else {
            self.lang
                .t_args("probe.step_recheck", &[row.ladder_step.to_string()])
        }
    }

    /// Localized bucket label for the coverage panel.
    fn coverage_label(&self, bucket: &str) -> String {
        let key = match bucket {
            "none" => "px.checks_none",
            "t1_only" => "px.checks_t1_only",
            "t2_only" => "px.checks_t2_only",
            "both" => "px.checks_both",
            _ => "px.checks_none",
        };
        self.lang.t(key).to_string()
    }

    /// CSS modifier for the backlog banner: `ok`, `warning`, or `danger`.
    fn backlog_level_class(&self) -> &'static str {
        backlog_level_class(self.backlog.level)
    }

    /// Localized level label embedded in the banner title
    /// (`probe.level_warning` / `probe.level_danger`).
    fn backlog_level_label(&self) -> String {
        self.lang
            .t(backlog_level_key(self.backlog.level))
            .to_string()
    }

    /// Pre-localized text for a single backlog factor. The factor's
    /// numeric placeholders are filled by the template via the
    /// `factor_<key>` keys (see locales).
    fn backlog_factor_text(&self, idx: &usize) -> String {
        let b = &self.backlog;
        let Some(factor) = b.factors.get(*idx) else {
            return String::new();
        };
        let key = format!("probe.factor_{}", factor.key);
        match factor.key {
            "deep_queue" => self.lang.t_named(
                &key,
                &[
                    ("count", b.quarantine_count.to_string()),
                    (
                        "ratio",
                        (b.quarantine_count / b.due_capacity.max(1) as i64).to_string(),
                    ),
                ],
            ),
            "due_overflow" => self.lang.t_named(
                &key,
                &[
                    ("due", b.due_count.to_string()),
                    ("sample", b.due_capacity.to_string()),
                ],
            ),
            "stale_oldest" => {
                // Rounded up: a queue 25 h old must not read as "1 day
                // waited" where it already waited two. The trigger fires
                // only past 80 % of the window, so the ceiling is >= 1
                let days = b
                    .oldest_quarantined_age_secs
                    .map(|s| s.max(0).saturating_add(86_399) / 86_400)
                    .unwrap_or(0);
                // The clamped value the heuristic actually compared
                // against, not the raw setting
                self.lang.t_named(
                    &key,
                    &[
                        ("days", days.to_string()),
                        ("limit", b.stale_days.to_string()),
                    ],
                )
            }
            "heartbeat_dead" => {
                // The age the heuristic compared against, taken from the
                // diagnostic so the figure and the verdict come from one
                // place
                let secs = b.heartbeat_age_secs.unwrap_or(0);
                self.lang.t_named(&key, &[("secs", secs.to_string())])
            }
            // Both drain-bearing arms read the figure off the model
            // instead of recomputing it: there is no second formula on
            // the rendering side that could drift from the one the
            // gate used. `drain_minutes` is `Some` in both arms by
            // construction. A missing figure is the `all_idle` arm
            "drain_over_target" | "all_ok" => self.lang.t_named(
                &key,
                &[
                    ("count", b.quarantine_count.to_string()),
                    ("drain", b.drain_minutes.unwrap_or(0).to_string()),
                    ("target", b.target_drain_minutes.to_string()),
                ],
            ),
            // The cycle took nothing: report that, with the numbers the
            // operator needs to see it, instead of a cause the page
            // cannot support
            "all_idle" => self.lang.t_named(
                &key,
                &[
                    ("count", b.quarantine_count.to_string()),
                    ("sample", b.due_capacity.to_string()),
                    ("due", b.due_count.to_string()),
                    ("target", b.target_drain_minutes.to_string()),
                ],
            ),
            _ => self.lang.t(&key).to_string(),
        }
    }

    /// Pre-localized text for a single tuning recommendation. The
    /// `probe.rec_<key>` entry carries the wording; `args` carries the
    /// values, so no recommendation is formatted in English here.
    fn backlog_rec_label(&self, idx: &usize) -> String {
        self.backlog
            .recs
            .get(*idx)
            .map(|r| self.lang.t_named(&format!("probe.rec_{}", r.key), &r.args))
            .unwrap_or_default()
    }
}

impl_i18n!(ProbeTemplate);

/// The five `meta` stamps the overview renders, after parsing: the
/// cards' view models plus the "exists but does not parse" flags the
/// banner needs.
struct ProbeMetaStamps {
    heartbeat: Option<Heartbeat>,
    heartbeat_unreadable: bool,
    meow_last_ok: Option<MeowContact>,
    meow_unreadable: bool,
    meow_memory: Option<MeowMemory>,
    last_rotation: Option<LastRotation>,
    server_retention: Option<ServerRetentionStamp>,
}

/// Parse the meta stamps fetched by [`meta_get_many`] into their view
/// models, with the staleness verdicts the cards render. The meow-contact
/// verdict thresholds against the cycle period the daemon itself reported,
/// so the heartbeat is parsed first and feeds that verdict.
fn parse_probe_meta(
    meta: &HashMap<String, String>,
    now: i64,
    probe: &ProbeConfig,
) -> ProbeMetaStamps {
    let heartbeat_record = meta_record::<HeartbeatRecord>(
        probe_repo::meta::HEARTBEAT_KEY,
        meta.get(probe_repo::meta::HEARTBEAT_KEY)
            .map(String::as_str),
    );
    let heartbeat_unreadable = matches!(heartbeat_record, MetaRecord::Unreadable);
    let heartbeat = match heartbeat_record {
        MetaRecord::Value(hb) => Some(Heartbeat {
            ts: hb.ts,
            pid: hb.pid,
            version: hb.version,
            // Same threshold the banner applies, so the card and
            // the banner can never call the same daemon alive in
            // one place and dead in the other
            alive: now - hb.ts <= heartbeat_stale_after(probe, hb.interval_secs),
            interval_secs: hb.interval_secs,
            cycle_interval_secs: hb.cycle_interval_secs,
        }),
        MetaRecord::Missing | MetaRecord::Unreadable => None,
    };

    let meow_record = meta_ts_record(
        probe_repo::meta::MEOW_LAST_OK_KEY,
        meta.get(probe_repo::meta::MEOW_LAST_OK_KEY)
            .map(String::as_str),
    );
    let meow_unreadable = matches!(meow_record, MetaRecord::Unreadable);
    let meow_last_ok = match meow_record {
        MetaRecord::Value(ts) => Some(MeowContact {
            ts,
            // Without this verdict a contact from last month rendered as
            // a green "available". The cycle period the daemon reported in
            // its own heartbeat outranks this server's config copy
            alive: now - ts
                <= meow_stale_after(
                    probe,
                    heartbeat.as_ref().and_then(|hb| hb.cycle_interval_secs),
                ),
        }),
        MetaRecord::Missing | MetaRecord::Unreadable => None,
    };

    let meow_memory = match meta_record::<MeowMemory>(
        probe_repo::meta::MEOW_MEMORY_KEY,
        meta.get(probe_repo::meta::MEOW_MEMORY_KEY)
            .map(String::as_str),
    ) {
        MetaRecord::Value(mem) => Some(mem),
        MetaRecord::Missing | MetaRecord::Unreadable => None,
    };

    let last_rotation = match meta_record::<LastRotation>(
        probe_repo::meta::LAST_ROTATION_KEY,
        meta.get(probe_repo::meta::LAST_ROTATION_KEY)
            .map(String::as_str),
    ) {
        MetaRecord::Value(rot) => Some(rot),
        MetaRecord::Missing | MetaRecord::Unreadable => None,
    };

    let server_retention = match meta_record::<ServerRetentionStamp>(
        probe_repo::meta::SERVER_RETENTION_KEY,
        meta.get(probe_repo::meta::SERVER_RETENTION_KEY)
            .map(String::as_str),
    ) {
        MetaRecord::Value(stamp) => Some(stamp),
        MetaRecord::Missing | MetaRecord::Unreadable => None,
    };

    ProbeMetaStamps {
        heartbeat,
        heartbeat_unreadable,
        meow_last_ok,
        meow_unreadable,
        meow_memory,
        last_rotation,
        server_retention,
    }
}

/// Probe overview: status aggregates, daemon heartbeat,
/// meow-rs status and the quarantine queue. The read-only config tables
/// live on the Settings page.
pub async fn probe_overview(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let pool = &state.pool;
    let now = fumox_core::models::now_ts();

    // Every read below is independent of every other one: the four meta
    // stamps, the counters and the queue come from separate queries and
    // none of them waits for another. One `try_join!` runs them
    // concurrently (SQLite reads run concurrently in WAL mode) and
    // leaves one error site instead of nine
    let network = state.network();
    let (
        proxy_counts,
        coverage,
        queue,
        due_count,
        oldest_quarantined_at,
        meta,
        speed_measured,
        speed_stale,
        journal_failures,
    ) = match tokio::try_join!(
        proxies::count_by_status(pool),
        proxies::count_by_check_coverage(pool),
        proxies::list_quarantine_queue(pool, 50),
        proxies::count_due_quarantine(pool, now),
        proxies::oldest_quarantined_at(pool),
        meta_get_many(
            pool,
            &[
                probe_repo::meta::HEARTBEAT_KEY,
                probe_repo::meta::MEOW_LAST_OK_KEY,
                probe_repo::meta::MEOW_MEMORY_KEY,
                probe_repo::meta::LAST_ROTATION_KEY,
                probe_repo::meta::SERVER_RETENTION_KEY,
            ],
        ),
        proxies::count_speed_measured(pool),
        // "Stale" is measured against the re-measure interval the probe
        // itself works with, not a hardcoded day: the card's verdict and
        // the daemon's next due row must agree on what old means
        proxies::count_speed_stale(
            pool,
            now.saturating_sub(i64::try_from(network.speed_interval_secs).unwrap_or(i64::MAX)),
        ),
        probe_repo::failure_counts_by_kind(
            pool,
            &[probe_repo::SPEED_KIND, probe_repo::TRACE_KIND],
            now.saturating_sub(24 * 3600),
        ),
    ) {
        Ok(reads) => reads,
        Err(err) => return server_error(&state, &headers, "probe.overview", &err),
    };

    // The journal row counts are two COUNT scans of a growing table, so
    // they are cached for a minute instead of running on every render
    let (journal_probe_rows, journal_fetch_rows) = match state.journal_counts.get(pool).await {
        Ok(counts) => counts,
        Err(err) => return server_error(&state, &headers, "probe.journal_counts", &err),
    };

    let stamps = parse_probe_meta(&meta, now, &state.probe());
    let ProbeMetaStamps {
        heartbeat,
        heartbeat_unreadable,
        meow_last_ok,
        meow_unreadable,
        meow_memory,
        last_rotation,
        server_retention,
    } = stamps;

    // True population count for the quarantine card. `proxy_counts` already
    // ran; pull the entry out instead of issuing another query. The status
    // name travels through the shared enum contract, not a literal, so a
    // wire-name change cannot orphan the lookup. Missing status (e.g. empty
    // DB) collapses to 0
    let quarantine_count = proxy_counts
        .iter()
        .find(|(status, _)| status == ProxyStatus::Quarantine.as_str())
        .map(|(_, count)| *count)
        .unwrap_or(0);

    let oldest_quarantined_age_secs = oldest_quarantined_at.map(|ts| (now - ts).max(0));
    let heartbeat_age_secs = heartbeat.as_ref().map(|hb| (now - hb.ts).max(0));

    let probe_view = ProbeView::from(&state.probe());
    let retention = state.retention();
    let backlog = compute_backlog(
        &BacklogInputs {
            quarantine_count,
            due_count,
            oldest_quarantined_age_secs,
            heartbeat_age_secs,
            reported_heartbeat_secs: heartbeat.as_ref().and_then(|hb| hb.interval_secs),
            heartbeat_unreadable,
        },
        &state.probe(),
    );

    let langs = state.locales.choices().to_vec();
    render_html(
        lang.clone(),
        "probe.html",
        &ProbeTemplate {
            lang,
            langs,
            theme,
            active: "probe",
            csrf: state.csrf_for(&headers),
            proxy_counts,
            heartbeat,
            heartbeat_unreadable,
            meow_last_ok,
            meow_unreadable,
            last_rotation,
            server_retention,
            journal_probe_rows,
            journal_fetch_rows,
            retention_probe_days: retention.probe_results_days,
            retention_fetch_days: retention.fetch_log_days,
            retention_removed_days: retention.removed_proxies_days,
            meow_memory,
            coverage,
            speed_enabled: network.speed_enabled,
            speed_measured,
            speed_stale,
            speed_fail_24h: journal_failures
                .get(probe_repo::SPEED_KIND)
                .copied()
                .unwrap_or(0),
            trace_fail_24h: journal_failures
                .get(probe_repo::TRACE_KIND)
                .copied()
                .unwrap_or(0),
            quarantine_count,
            queue,
            probe_view,
            backlog,
        },
        StatusCode::OK,
    )
}

/// One step of the SSE event loop: what the connection does next.
/// Extracted from the stream builder so the time-dependent branches are
/// testable under a paused clock ([`sse_step`]).
#[derive(Debug)]
enum SseStep {
    /// An event from the bus, ready to forward.
    Event(crate::events::Event),
    /// The consumer fell behind and events were skipped. Logged inside
    /// the step; the connection carries on with the next retained one.
    Lagged,
    /// The connection's lifetime cap expired: a planned rotation. The
    /// step carries the advisory event the stream yields before it ends,
    /// so the client can tell the close from a dropped socket.
    Rotate(SseEvent),
    /// The bus closed: the server is going away, there is nothing to
    /// advise about.
    Closed,
}

/// The advisory event a connection ends with when its lifetime cap
/// expires: a named event with a short `retry`, so the browser
/// reconnects promptly and knows the close was the server's own.
fn rotate_event() -> SseEvent {
    SseEvent::default()
        .event("rotate")
        .data("connection lifetime reached; the browser reconnects")
        .retry(Duration::from_secs(3))
}

/// A stream polled inside a [`tracing::Span`]: every poll enters the
/// span, so the events logged inside the loop inherit its fields. The
/// `tracing` crate's own `Instrument` covers futures only (stream
/// support lives in `tracing-futures`, which is not carried), so the
/// wrapper lives here.
struct PolledInSpan<S> {
    inner: Pin<Box<S>>,
    span: tracing::Span,
}

impl<S: Stream> Stream for PolledInSpan<S> {
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let _enter = this.span.enter();
        this.inner.as_mut().poll_next(cx)
    }
}

/// One select over the bus and the connection lifetime. `lifetime` is
/// the same sleep on every call — polled across events, never reset —
/// so the cap stays a cap on the whole connection, not an idle timeout.
async fn sse_step(
    receiver: &mut tokio::sync::broadcast::Receiver<crate::events::Event>,
    lifetime: Pin<&mut tokio::time::Sleep>,
) -> SseStep {
    // `biased` with the cap first: an elapsed sleep stays ready on every
    // later poll and a busy bus keeps `recv()` ready on every iteration,
    // so a random branch order lets the connection outlive the cap under
    // steady traffic — the case the cap exists for. The cap is the
    // shutdown future of this select, and tokio's own guidance is to poll
    // it before the stream that may never go quiet. `recv()` stays cancel
    // safe, so losing the poll race to the cap drops no event.
    tokio::select! {
        biased;
        _ = lifetime => SseStep::Rotate(rotate_event()),
        event = receiver.recv() => match event {
            Ok(event) => SseStep::Event(event),
            // Lagged: the consumer lost events, not state, every fetch.*
            // event merely tells the page to refresh a fragment that
            // polls on its own, so the only cost is a delayed update
            // Logged so a persistently slow consumer stays visible
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    skipped,
                    "SSE client lagged; dropped event(s), a delayed refresh at most"
                );
                SseStep::Lagged
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => SseStep::Closed,
        },
    }
}

/// Logged when the SSE stream body is dropped without reaching one of
/// its planned ends: the response body is cancelled when the client
/// closes the socket, and that cancellation is the one exit the event
/// loop cannot log itself. A planned end disarms the guard first.
struct SseDisconnectGuard {
    conn: String,
    planned: bool,
}

impl Drop for SseDisconnectGuard {
    fn drop(&mut self) {
        if !self.planned {
            tracing::debug!(
                conn = %self.conn,
                "SSE stream dropped mid-flight: the client disconnected"
            );
        }
    }
}

/// SSE endpoint: forwards scheduler fetch events from the event bus to
/// the browser. The events are one-shot notifications: the browser reacts
/// to `fetch.*` by refreshing fragments that poll on their own cadence
/// anyway, and without JS those fragments keep working. SSE is a pure
/// enhancement, so a missed event only delays an update.
pub async fn events_stream(
    State(state): State<AdminState>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let mut receiver = state.events.subscribe();
    let conn = fumox_core::models::new_id();
    tracing::debug!(conn = %conn, "SSE client subscribed to the admin event bus");
    // The stream body logs its own ends and needs the id for that, while
    // the span below keeps it for the events forwarded in between
    let stream_conn = conn.clone();
    let stream = async_stream::stream! {
        // One sleep for the whole connection: created once here, pinned,
        // and polled across every forwarded event, so the stream never
        // outlives SSE_MAX_CONNECTION_LIFETIME (10 min) even under steady
        // traffic. The browser's EventSource reconnects on its own, and
        // the reconnect passes auth again
        let lifetime = tokio::time::sleep(SSE_MAX_CONNECTION_LIFETIME);
        tokio::pin!(lifetime);
        let mut exit = SseDisconnectGuard {
            conn: stream_conn.clone(),
            planned: false,
        };
        loop {
            match sse_step(&mut receiver, lifetime.as_mut()).await {
                SseStep::Event(event) => yield Ok(SseEvent::default()
                    .event(event.name)
                    .data(event.data.to_string())),
                SseStep::Lagged => {}
                SseStep::Rotate(event) => {
                    yield Ok(event);
                    // A planned end logs its own reason and disarms the
                    // disconnect guard before the stream returns
                    exit.planned = true;
                    tracing::debug!(
                        conn = %stream_conn,
                        "SSE connection ended: the lifetime cap was reached"
                    );
                    break;
                }
                SseStep::Closed => {
                    exit.planned = true;
                    tracing::debug!(
                        conn = %stream_conn,
                        "SSE connection ended: the event bus closed"
                    );
                    break;
                }
            }
        }
    };

    Sse::new(PolledInSpan {
        inner: Box::pin(stream),
        // Every warn inside the loop inherits the connection id, so a
        // slow or wedged client is traceable to its socket in the log
        span: tracing::info_span!("admin_sse", conn = %conn),
    })
    .keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

// Unit tests for the panel-side reading of the probe stamps. The cycle
// model itself lives in `fumox_core::probe_backlog` with its own tests.
#[cfg(test)]
mod tests {
    use super::*;

    /// A stamp that is not there is a daemon that has not written it
    /// yet, and a stamp that does not parse is a different fact: the
    /// panel has to be able to tell them apart.
    #[test]
    fn an_unreadable_record_is_not_a_missing_one() {
        let missing: MetaRecord<HeartbeatRecord> =
            meta_record(probe_repo::meta::HEARTBEAT_KEY, None);
        assert!(matches!(missing, MetaRecord::Missing));

        let broken: MetaRecord<HeartbeatRecord> =
            meta_record(probe_repo::meta::HEARTBEAT_KEY, Some("{not json"));
        assert!(matches!(broken, MetaRecord::Unreadable));

        let good: MetaRecord<HeartbeatRecord> = meta_record(
            probe_repo::meta::HEARTBEAT_KEY,
            Some(r#"{"ts":17,"pid":3,"version":"0.1.0"}"#),
        );
        match good {
            MetaRecord::Value(hb) => {
                assert_eq!(hb.ts, 17);
                assert_eq!(hb.pid, 3);
            }
            other => panic!("a parsable record must parse: {other:?}"),
        }
    }

    /// The plain-text stamp (`meow_last_ok`) fails the same way, and a
    /// number written with surrounding whitespace still parses.
    #[test]
    fn the_text_stamp_reads_a_timestamp_or_nothing() {
        assert!(matches!(
            meta_ts_record(probe_repo::meta::MEOW_LAST_OK_KEY, None),
            MetaRecord::Missing
        ));
        assert!(matches!(
            meta_ts_record(probe_repo::meta::MEOW_LAST_OK_KEY, Some("later")),
            MetaRecord::Unreadable
        ));
        match meta_ts_record(probe_repo::meta::MEOW_LAST_OK_KEY, Some(" 42 ")) {
            MetaRecord::Value(ts) => assert_eq!(ts, 42),
            other => panic!("a numeric stamp must parse: {other:?}"),
        }
    }

    /// Regression: the line once shipped a `time` element and the
    /// escaping handle rendered its markup as literal source; the
    /// timestamp belongs to the template (`ts(..) | safe`), the line
    /// stays plain text.
    #[test]
    fn rss_line_carries_no_markup() {
        let mem = MeowMemory {
            rss_bytes: 25_780_224,
            os_limit_bytes: 2_147_483_648,
            ts: 1_700_000_000,
        };
        let line = rss_line(&mem);
        assert!(!line.contains('<'), "markup leaked into the line: {line}");
        assert!(!line.contains('>'), "markup leaked into the line: {line}");
        // The whole line, character for character: the card renders it
        // verbatim, so the exact shape (separators, one decimal, the
        // gibibyte limit) is part of the contract
        assert_eq!(line, "RSS 24.6 MiB · 1.2% / 2.0 GiB");
        // A missing limit hides the share instead of dividing by zero
        let no_limit = MeowMemory {
            os_limit_bytes: 0,
            ..mem
        };
        assert_eq!(rss_line(&no_limit), "RSS 24.6 MiB");
    }

    /// The byte formatter's unit ladder: kibibytes print without a
    /// decimal (they move too fast for one to matter), sub-kibibyte
    /// counts stay in plain bytes.
    #[test]
    fn fmt_rss_bytes_steps_through_the_units() {
        assert_eq!(fmt_rss_bytes(500_000), "488 KiB");
        assert_eq!(fmt_rss_bytes(512), "512 B");
    }

    /// The lifetime cap ends the connection even on a silent bus: on the
    /// paused clock the only timer is the cap, so the step must end
    /// exactly at it, and the exit is a planned rotation with an
    /// advisory event, not a bare close.
    #[tokio::test(start_paused = true)]
    async fn the_connection_ends_at_the_lifetime_cap_with_an_advisory() {
        // The sender stays alive: a `Closed` verdict cannot masquerade as
        // the cap firing
        let (_tx, mut rx) = tokio::sync::broadcast::channel::<crate::events::Event>(4);
        let lifetime = tokio::time::sleep(SSE_MAX_CONNECTION_LIFETIME);
        tokio::pin!(lifetime);
        let started = tokio::time::Instant::now();
        match sse_step(&mut rx, lifetime.as_mut()).await {
            SseStep::Rotate(_) => {}
            other => panic!("the cap must end the step with a rotation: {other:?}"),
        }
        assert_eq!(
            started.elapsed(),
            SSE_MAX_CONNECTION_LIFETIME,
            "the step must end exactly at the cap, not before and not by closure"
        );
    }

    /// Lagged is not a hangup: the skipped events are logged and the
    /// next retained one is delivered on the following step.
    #[tokio::test(start_paused = true)]
    async fn a_lagged_consumer_receives_the_next_retained_event() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<crate::events::Event>(2);
        // Six events through two buffer slots: the receiver lags by four,
        // keeps the last two, and the first step reports the lag
        for i in 0..6 {
            tx.send(crate::events::Event {
                name: "fetch.done",
                data: serde_json::json!({ "i": i }),
            })
            .unwrap();
        }
        let lifetime = tokio::time::sleep(SSE_MAX_CONNECTION_LIFETIME);
        tokio::pin!(lifetime);
        assert!(
            matches!(sse_step(&mut rx, lifetime.as_mut()).await, SseStep::Lagged),
            "an overfull buffer must report the lag first"
        );
        match sse_step(&mut rx, lifetime.as_mut()).await {
            SseStep::Event(event) => {
                assert_eq!(event.name, "fetch.done");
                assert_eq!(
                    event.data["i"], 4,
                    "the oldest retained event, not a newer one"
                );
            }
            other => panic!("the next retained event must be delivered: {other:?}"),
        }
    }

    /// Regression: the lifetime cap has to win against a bus that is
    /// always ready. An elapsed `Sleep` stays ready on every later poll,
    /// and a `recv()` on a bus that always holds an unread event is ready
    /// on every iteration too, so an unbiased `select!` lets the cap lose
    /// the coin flip step after step and the connection outlives
    /// `SSE_MAX_CONNECTION_LIFETIME` under steady traffic — the one case
    /// the cap exists for. One step only catches that half the time, so
    /// the run below counts every step that forwarded an event instead of
    /// rotating, against a bus that never runs dry.
    #[tokio::test(start_paused = true)]
    async fn the_cap_wins_over_a_bus_that_is_always_ready() {
        // 64 unread events in a 128-slot ring: `recv()` is ready on every
        // step below, and no step can lag
        let (tx, mut rx) = tokio::sync::broadcast::channel::<crate::events::Event>(128);
        for i in 0..64 {
            tx.send(crate::events::Event {
                name: "fetch.done",
                data: serde_json::json!({ "i": i }),
            })
            .unwrap();
        }
        let lifetime = tokio::time::sleep(SSE_MAX_CONNECTION_LIFETIME);
        tokio::pin!(lifetime);
        // Past the deadline before the first step: steady traffic is
        // exactly the state where both branches are ready from here on
        let started = tokio::time::Instant::now();
        tokio::time::advance(SSE_MAX_CONNECTION_LIFETIME + Duration::from_secs(1)).await;
        assert!(
            started.elapsed() > SSE_MAX_CONNECTION_LIFETIME,
            "the clock must be past the deadline before the steps"
        );

        let mut forwarded_past_the_cap = 0usize;
        for _ in 0..64 {
            match sse_step(&mut rx, lifetime.as_mut()).await {
                // Counted, not `break`: the stream ends on this step, so a
                // step that forwards an event past the deadline is exactly
                // the overrun this test exists to rule out
                SseStep::Rotate(_) => {}
                SseStep::Event(_) => forwarded_past_the_cap += 1,
                other => panic!("a never-dry bus neither lags nor closes: {other:?}"),
            }
        }
        assert_eq!(
            forwarded_past_the_cap, 0,
            "the cap must win every step once the deadline has passed: \
             {forwarded_past_the_cap} of 64 steps forwarded an event after it"
        );
    }

    /// A minimal template for the panel-side helpers: embedded catalogs,
    /// no records, and an `Ok` backlog that never fired.
    fn base_template() -> ProbeTemplate {
        let lang =
            crate::admin::i18n::Locales::load(std::path::Path::new("/nonexistent-fumox-locales"))
                .resolve("en");
        let probe = ProbeConfig::default();
        ProbeTemplate {
            lang,
            langs: Vec::new(),
            theme: Theme::default(),
            active: "probe",
            csrf: String::new(),
            proxy_counts: Vec::new(),
            heartbeat: None,
            heartbeat_unreadable: false,
            meow_last_ok: None,
            meow_unreadable: false,
            last_rotation: None,
            server_retention: None,
            journal_probe_rows: 0,
            journal_fetch_rows: 0,
            retention_probe_days: 0,
            retention_fetch_days: 0,
            retention_removed_days: 0,
            meow_memory: None,
            coverage: Vec::new(),
            speed_enabled: false,
            speed_measured: 0,
            speed_stale: 0,
            speed_fail_24h: 0,
            trace_fail_24h: 0,
            quarantine_count: 0,
            queue: Vec::new(),
            probe_view: ProbeView {
                cycle_interval_secs: probe.cycle_interval_secs,
                concurrency: probe.concurrency,
            },
            backlog: compute_backlog(&BacklogInputs::default(), &probe),
        }
    }

    fn queue_row(ladder_step: i64) -> QuarantineQueueRow {
        QuarantineQueueRow {
            id: 1,
            name: "proxy".to_string(),
            host: "proxy.example".to_string(),
            port: 1080,
            scheme: "socks5".to_string(),
            quarantined_at: None,
            ladder_at: None,
            ladder_step,
        }
    }

    /// `proxy_total` is the headline number of the overview card: every
    /// status bucket has to be summed, not a constant.
    #[test]
    fn proxy_total_sums_every_status_bucket() {
        let mut tpl = base_template();
        tpl.proxy_counts = vec![("active".to_string(), 5), ("quarantine".to_string(), 2)];
        assert_eq!(tpl.proxy_total(), 7);
        tpl.proxy_counts.clear();
        assert_eq!(tpl.proxy_total(), 0);
    }

    /// Ladder step 0 is the second chance; step 1 and above are the Nth
    /// recheck. The boundary at 1 is the whole contract of the label.
    #[test]
    fn ladder_step_zero_is_second_chance_and_one_or_more_is_recheck_n() {
        let tpl = base_template();
        assert_eq!(
            tpl.step_label(&queue_row(0)),
            tpl.lang.t("probe.step_second_chance").to_string(),
            "step 0 is the second chance"
        );
        for step in [1_i64, 2, 5] {
            assert_eq!(
                tpl.step_label(&queue_row(step)),
                tpl.lang.t_args("probe.step_recheck", &[step.to_string()]),
                "step {step} is the Nth recheck"
            );
        }
    }

    /// `mem_ts` and `has_mem` follow the presence and timestamp of the
    /// `meow_memory` record: no record means hidden/zero, a record means
    /// shown with its real timestamp.
    #[test]
    fn memory_reading_presence_and_timestamp_come_from_the_record() {
        let mut tpl = base_template();
        assert!(!tpl.has_mem(), "no reading, nothing to show");
        assert_eq!(tpl.mem_ts(), 0);

        tpl.meow_memory = Some(MeowMemory {
            rss_bytes: 1_024,
            os_limit_bytes: 0,
            ts: 1_700_000_123,
        });
        assert!(tpl.has_mem(), "a reading must be shown");
        assert_eq!(tpl.mem_ts(), 1_700_000_123);
    }

    /// The deep-queue factor renders the depth over the per-cycle sample
    /// capacity (with the `max(1)` divide-by-zero guard), not a modulo or
    /// product.
    #[test]
    fn deep_queue_factor_reports_the_ratio_of_depth_to_sample() {
        let mut tpl = base_template();
        tpl.backlog = BacklogDiagnostic {
            level: BacklogLevel::Warning,
            factors: vec![fumox_core::probe_backlog::BacklogFactor { key: "deep_queue" }],
            recs: Vec::new(),
            target_drain_minutes: 60,
            quarantine_count: 10,
            due_count: 0,
            due_capacity: 3,
            oldest_quarantined_age_secs: None,
            heartbeat_age_secs: None,
            drain_minutes: None,
            stale_days: 7,
        };
        let expected = tpl.lang.t_named(
            "probe.factor_deep_queue",
            &[("count", "10".to_string()), ("ratio", "3".to_string())],
        );
        assert_eq!(tpl.backlog_factor_text(&0), expected);

        // A zero capacity falls back to 1: divide by one, not by zero
        tpl.backlog.due_capacity = 0;
        let expected = tpl.lang.t_named(
            "probe.factor_deep_queue",
            &[("count", "10".to_string()), ("ratio", "10".to_string())],
        );
        assert_eq!(tpl.backlog_factor_text(&0), expected);
    }

    /// The stale-oldest factor rounds the wait up to whole days: 25 h is
    /// two days, exactly 24 h is one, not a remainder or a product.
    #[test]
    fn stale_oldest_factor_rounds_up_to_whole_days() {
        let mut tpl = base_template();
        tpl.backlog = BacklogDiagnostic {
            level: BacklogLevel::Warning,
            factors: vec![fumox_core::probe_backlog::BacklogFactor {
                key: "stale_oldest",
            }],
            recs: Vec::new(),
            target_drain_minutes: 60,
            quarantine_count: 1,
            due_count: 0,
            due_capacity: 50,
            oldest_quarantined_age_secs: Some(90_000), // 25 h
            heartbeat_age_secs: None,
            drain_minutes: None,
            stale_days: 7,
        };
        let expected = tpl.lang.t_named(
            "probe.factor_stale_oldest",
            &[("days", "2".to_string()), ("limit", "7".to_string())],
        );
        assert_eq!(tpl.backlog_factor_text(&0), expected);

        tpl.backlog.oldest_quarantined_age_secs = Some(86_400); // exactly 24 h
        let expected = tpl.lang.t_named(
            "probe.factor_stale_oldest",
            &[("days", "1".to_string()), ("limit", "7".to_string())],
        );
        assert_eq!(tpl.backlog_factor_text(&0), expected);
    }

    /// The daemon heartbeat's alive verdict is the age `now - ts` against
    /// the stale threshold, not a sum with the timestamp.
    #[test]
    fn heartbeat_alive_verdict_measures_age_from_now() {
        let probe = ProbeConfig::default();
        let now = 1_000_000_i64;
        let stale_after = heartbeat_stale_after(&probe, None);
        let key = probe_repo::meta::HEARTBEAT_KEY;
        let mut meta = HashMap::new();

        meta.insert(
            key.to_string(),
            format!(r#"{{"ts":{},"pid":1,"version":"0.1.0"}}"#, now - 10),
        );
        let fresh = parse_probe_meta(&meta, now, &probe);
        let hb = fresh.heartbeat.expect("a parsable heartbeat record");
        assert!(hb.alive, "a beat 10 s old is alive");

        meta.insert(
            key.to_string(),
            format!(
                r#"{{"ts":{},"pid":1,"version":"0.1.0"}}"#,
                now - stale_after - 1
            ),
        );
        let old = parse_probe_meta(&meta, now, &probe);
        let hb = old.heartbeat.expect("a parsable heartbeat record");
        assert!(!hb.alive, "a beat past the stale threshold is dead");
    }

    /// The meow-rs contact's alive verdict is the age `now - ts` against
    /// its stale threshold, not a sum with the timestamp.
    #[test]
    fn meow_contact_alive_verdict_measures_age_from_now() {
        let probe = ProbeConfig::default();
        let now = 1_000_000_i64;
        let stale_after = meow_stale_after(&probe, None);
        let key = probe_repo::meta::MEOW_LAST_OK_KEY;
        let mut meta = HashMap::new();

        meta.insert(key.to_string(), (now - 10).to_string());
        let fresh = parse_probe_meta(&meta, now, &probe);
        let contact = fresh.meow_last_ok.expect("a parsable contact stamp");
        assert!(contact.alive, "a contact 10 s old is alive");

        meta.insert(key.to_string(), (now - stale_after - 1).to_string());
        let old = parse_probe_meta(&meta, now, &probe);
        let contact = old.meow_last_ok.expect("a parsable contact stamp");
        assert!(
            !contact.alive,
            "a contact past the stale threshold is stale"
        );
    }

    /// The advisory event at the lifetime cap has to be a named `rotate`
    /// event with its reconnect hint and short retry, not an empty default.
    #[tokio::test]
    async fn rotate_event_advises_reconnect_with_retry() {
        use axum::response::IntoResponse;
        use http_body_util::BodyExt;

        let response = Sse::new(futures_util::stream::once(async {
            Ok::<_, Infallible>(rotate_event())
        }))
        .into_response();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(
            text,
            "event: rotate\ndata: connection lifetime reached; the browser reconnects\nretry: 3000\n\n"
        );
    }

    /// The disconnect guard logs a stream dropped mid-flight, with the
    /// connection id, and stays silent on a planned end (the stream logs
    /// that itself).
    #[test]
    fn sse_disconnect_guard_logs_only_a_mid_flight_drop() {
        let (make_writer, captured) = fumox_core::logging::capture::captured_writer();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(make_writer)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        crate::test_support::stabilize_callsite_interests();
        tracing::callsite::rebuild_interest_cache();

        {
            let _mid_flight = SseDisconnectGuard {
                conn: "conn-mid".to_string(),
                planned: false,
            };
        }
        {
            let _planned = SseDisconnectGuard {
                conn: "conn-planned".to_string(),
                planned: true,
            };
        }

        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("SSE stream dropped mid-flight"),
            "a mid-flight drop must be logged: {logs}"
        );
        assert!(
            logs.contains("conn-mid"),
            "the log carries the connection id: {logs}"
        );
        assert!(
            !logs.contains("conn-planned"),
            "a planned end is logged by the stream, not the guard: {logs}"
        );
    }
}
