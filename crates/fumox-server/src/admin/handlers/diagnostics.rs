//! Diagnostics screen and its JSON API.
//!
//! One read-only report over the invariants the database analysis turned
//! up: unchecked retired proxies, post-removal journal rows, settled
//! priority-queue entries, quarantine pressure, the `t2_unverified` flood,
//! live source links on removed rows, and the physical database shape.
//! The same report backs the HTML page and `/admin/diagnostics.json`, so
//! an operator and a monitoring scrape read identical numbers.

use super::server_error;
use crate::admin::AdminState;
use crate::admin::i18n::{Lang, impl_i18n};
use crate::admin::render_html;
use crate::admin::theme::{self, Theme};
use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fumox_core::models::now_ts;
use fumox_core::repo::probe as probe_repo;
use fumox_core::repo::{meta_get_many, proxies};
use serde::Serialize;
use std::collections::BTreeMap;

/// Overall severity of one check or of the whole report.
fn overall_status(checks: &[DiagnosticCheck]) -> &'static str {
    if checks.iter().any(|check| check.status == "error") {
        "error"
    } else if checks.iter().any(|check| check.status == "warn") {
        "warn"
    } else {
        "ok"
    }
}

/// One invariant or threshold check shown in the page's check table and in
/// the JSON `checks` array.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticCheck {
    pub id: &'static str,
    /// `ok` | `warn` | `error`.
    pub status: &'static str,
    pub value: i64,
    /// Threshold the value is compared against; `None` when the check has
    /// no single numeric bound (e.g. the overflow guard is disabled).
    pub limit: Option<i64>,
}

/// A named counter used for the by-status/by-kind/error tables.
#[derive(Debug, Clone, Serialize)]
pub struct NamedCount {
    pub name: String,
    pub count: i64,
}

/// Subset of a probe kind that failed with a specific refusal class. Only
/// `t2_unverified` carries it, so JSON omits the field for other kinds.
#[derive(Debug, Clone, Serialize)]
pub struct RefusedCounts {
    pub total: i64,
    pub last_24h: i64,
}

/// Probe journal counts split into the all-time total and the last 24 h.
#[derive(Debug, Clone, Serialize)]
pub struct KindDiagnostic {
    pub kind: String,
    pub total: i64,
    pub last_24h: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<RefusedCounts>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyDiagnostics {
    pub total: i64,
    pub by_status: Vec<NamedCount>,
    pub retire_pending: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemovedDiagnostics {
    pub total: i64,
    pub without_probe: i64,
    pub with_links: i64,
    pub links: i64,
    pub updated_after_removal: i64,
    pub results_after_removal: i64,
    pub results_after_removal_24h: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantineDiagnostics {
    pub count: i64,
    pub soft_limit: Option<i64>,
    pub hard_limit: Option<i64>,
    pub due_now: i64,
    pub ladder_advanced: i64,
    pub oldest_quarantined_at: Option<i64>,
    pub oldest_age_secs: Option<i64>,
    pub min_ladder_at: Option<i64>,
    pub max_ladder_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueueDiagnostics {
    pub total: i64,
    pub settled: i64,
    pub unknown: i64,
    pub oldest_requested_at: Option<i64>,
    pub by_status: Vec<NamedCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResultDiagnostics {
    pub total: i64,
    pub by_kind: Vec<KindDiagnostic>,
    pub top_t2_unverified_errors_24h: Vec<NamedCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseDiagnostics {
    pub size_bytes: i64,
    pub freelist_bytes: i64,
    pub freelist_percent: i64,
    pub page_count: i64,
    pub page_size: i64,
    pub freelist_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsConfig {
    pub sample_size: u32,
    pub fail_limit: u32,
    pub cycle_interval_secs: u64,
    pub second_chance_min_hours: u64,
    pub second_chance_spread_hours: u64,
    pub quarantine_overflow_multiple: u32,
    pub quarantine_soft_limit: Option<i64>,
    pub quarantine_hard_limit: Option<i64>,
    pub probe_results_days: u32,
    pub fetch_log_days: u32,
    pub removed_proxies_days: u32,
    pub queue_stale_days: u64,
    pub retention_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetaDiagnostics {
    pub heartbeat_age_secs: Option<i64>,
    pub last_rotation_age_secs: Option<i64>,
    pub last_rotation_ok: Option<bool>,
    pub last_rotation_error: Option<String>,
    pub server_retention_age_secs: Option<i64>,
    pub server_retention_ok: Option<bool>,
    pub server_retention_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsReport {
    pub generated_at: i64,
    /// `ok` | `warn` | `error`: the worst check status.
    pub status: &'static str,
    pub checks: Vec<DiagnosticCheck>,
    pub proxies: ProxyDiagnostics,
    pub removed: RemovedDiagnostics,
    pub quarantine: QuarantineDiagnostics,
    pub queue: QueueDiagnostics,
    pub probe_results: ProbeResultDiagnostics,
    pub database: DatabaseDiagnostics,
    pub config: DiagnosticsConfig,
    pub meta: MetaDiagnostics,
}

/// Query every metric of the diagnostics report. The SQL is written to
/// stay on the existing indexes where possible: the removed-without-probe
/// check first filters the rare `last_checked_at IS NULL` rows before the
/// correlated `EXISTS`, and the post-removal check counts proxies with
/// `EXISTS` over the `(proxy_id, checked_at)` index instead of joining the
/// whole journal.
async fn build_report(state: &AdminState, now: i64) -> fumox_core::Result<DiagnosticsReport> {
    let pool = &state.pool;
    let day_ago = now.saturating_sub(24 * 3600);
    let probe = state.probe();
    let retention = state.retention();

    let status_rows = proxies::count_by_status(pool).await?;
    let proxies_total = status_rows.iter().map(|(_, count)| *count).sum::<i64>();
    let removed_total = status_rows
        .iter()
        .find(|(status, _)| status == "removed")
        .map_or(0, |(_, count)| *count);
    let by_status: Vec<NamedCount> = status_rows
        .into_iter()
        .map(|(name, count)| NamedCount { name, count })
        .collect();

    let (retire_pending,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM proxies WHERE retire_pending = 1")
            .fetch_one(pool)
            .await?;

    let removed_without_probe: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxies p
         WHERE p.status = 'removed'
           AND p.last_checked_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM probe_results r
               WHERE r.proxy_id = p.id
                 AND r.probe_kind IN ('tcp', 'tls', 't2', 't2_unverified')
           )",
    )
    .fetch_one(pool)
    .await?;

    let (removed_with_links, removed_links): (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT COUNT(DISTINCT l.proxy_id) FROM proxy_source_links l
              JOIN proxies p ON p.id = l.proxy_id WHERE p.status = 'removed'),
             (SELECT COUNT(*) FROM proxy_source_links l
              JOIN proxies p ON p.id = l.proxy_id WHERE p.status = 'removed')",
    )
    .fetch_one(pool)
    .await?;

    let updated_after_removal: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxies
         WHERE status = 'removed' AND removed_at IS NOT NULL AND updated_at > removed_at",
    )
    .fetch_one(pool)
    .await?;

    let results_after_removal: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxies p
         WHERE p.status = 'removed'
           AND p.removed_at IS NOT NULL
           AND EXISTS (
               SELECT 1 FROM probe_results r
               WHERE r.proxy_id = p.id AND r.checked_at > p.removed_at
           )",
    )
    .fetch_one(pool)
    .await?;
    let results_after_removal_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM proxies p
         WHERE p.status = 'removed'
           AND p.removed_at IS NOT NULL
           AND EXISTS (
               SELECT 1 FROM probe_results r
               WHERE r.proxy_id = p.id
                 AND r.checked_at > p.removed_at
                 AND r.checked_at >= ?
           )",
    )
    .bind(day_ago)
    .fetch_one(pool)
    .await?;

    let queue_status_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT p.status, COUNT(*)
         FROM probe_requests q
         JOIN proxies p ON p.id = q.proxy_id
         GROUP BY p.status
         ORDER BY p.status",
    )
    .fetch_all(pool)
    .await?;
    let queue_total = queue_status_rows
        .iter()
        .map(|(_, count)| *count)
        .sum::<i64>();
    let queue_unknown = queue_status_rows
        .iter()
        .find(|(status, _)| status == "unknown")
        .map_or(0, |(_, count)| *count);
    let queue_settled = queue_total.saturating_sub(queue_unknown);
    let queue_by_status: Vec<NamedCount> = queue_status_rows
        .into_iter()
        .map(|(name, count)| NamedCount { name, count })
        .collect();
    let oldest_requested_at: Option<i64> =
        sqlx::query_scalar("SELECT MIN(requested_at) FROM probe_requests")
            .fetch_one(pool)
            .await?;

    let total_kind_rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT probe_kind, COUNT(*) FROM probe_results GROUP BY probe_kind")
            .fetch_all(pool)
            .await?;
    let recent_kind_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT probe_kind, COUNT(*) FROM probe_results
         WHERE checked_at >= ? GROUP BY probe_kind",
    )
    .bind(day_ago)
    .fetch_all(pool)
    .await?;
    let mut kind_map: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for (kind, count) in total_kind_rows {
        kind_map.entry(kind).or_default().0 = count;
    }
    for (kind, count) in recent_kind_rows {
        kind_map.entry(kind).or_default().1 = count;
    }
    let probe_total = kind_map.values().map(|(total, _)| *total).sum::<i64>();
    let (t2_unverified_refused_total, t2_unverified_refused_24h): (i64, i64) = sqlx::query_as(
        "SELECT
                 COALESCE(SUM(error LIKE 'meow-rs refused the proxy:%'), 0),
                 COALESCE(SUM(checked_at >= ? AND error LIKE 'meow-rs refused the proxy:%'), 0)
             FROM probe_results WHERE probe_kind = ?",
    )
    .bind(day_ago)
    .bind(probe_repo::T2_UNVERIFIED_KIND)
    .fetch_one(pool)
    .await?;
    let mut by_kind: Vec<KindDiagnostic> = kind_map
        .into_iter()
        .map(|(kind, (total, last_24h))| {
            let refused =
                (kind.as_str() == probe_repo::T2_UNVERIFIED_KIND).then_some(RefusedCounts {
                    total: t2_unverified_refused_total,
                    last_24h: t2_unverified_refused_24h,
                });
            KindDiagnostic {
                kind,
                total,
                last_24h,
                refused,
            }
        })
        .collect();
    by_kind.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.kind.cmp(&b.kind)));

    let top_t2_unverified_errors_24h: Vec<NamedCount> = sqlx::query_as::<_, (String, i64)>(
        "SELECT error, COUNT(*) FROM probe_results
         WHERE probe_kind = ? AND checked_at >= ? AND error IS NOT NULL
         GROUP BY error
         ORDER BY COUNT(*) DESC, error ASC
         LIMIT 5",
    )
    .bind(probe_repo::T2_UNVERIFIED_KIND)
    .bind(day_ago)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|(name, count)| NamedCount { name, count })
    .collect();

    let quarantine: (i64, Option<i64>, Option<i64>, Option<i64>, i64, i64) = sqlx::query_as(
        "SELECT
             COUNT(*),
             MIN(quarantined_at),
             MIN(ladder_at),
             MAX(ladder_at),
             COALESCE(SUM(CASE WHEN ladder_step > 0 THEN 1 ELSE 0 END), 0),
             COALESCE(SUM(CASE WHEN ladder_at IS NOT NULL AND ladder_at <= ? THEN 1 ELSE 0 END), 0)
         FROM proxies WHERE status = 'quarantine'",
    )
    .bind(now)
    .fetch_one(pool)
    .await?;
    let (
        quarantine_count,
        oldest_quarantined_at,
        min_ladder_at,
        max_ladder_at,
        ladder_advanced,
        due_now,
    ) = quarantine;
    let oldest_age_secs = oldest_quarantined_at.map(|ts| (now - ts).max(0));
    let (soft_limit, hard_limit) = match probe.quarantine_overflow_limits() {
        Some((soft, hard)) => (Some(soft), Some(hard)),
        None => (None, None),
    };

    let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
        .fetch_one(pool)
        .await?;
    let page_size: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(pool)
        .await?;
    let freelist_count: i64 = sqlx::query_scalar("PRAGMA freelist_count")
        .fetch_one(pool)
        .await?;
    let size_bytes = page_count.saturating_mul(page_size);
    let freelist_bytes = freelist_count.saturating_mul(page_size);
    let freelist_percent = if page_count > 0 {
        freelist_count.saturating_mul(100) / page_count
    } else {
        0
    };

    let meta = meta_get_many(
        pool,
        &[
            probe_repo::meta::HEARTBEAT_KEY,
            probe_repo::meta::LAST_ROTATION_KEY,
            probe_repo::meta::SERVER_RETENTION_KEY,
        ],
    )
    .await?;
    let heartbeat_age_secs = meta
        .get(probe_repo::meta::HEARTBEAT_KEY)
        .and_then(|raw| serde_json::from_str::<probe_repo::meta::Heartbeat>(raw).ok())
        .map(|heartbeat| (now - heartbeat.ts).max(0));
    let last_rotation = meta
        .get(probe_repo::meta::LAST_ROTATION_KEY)
        .and_then(|raw| serde_json::from_str::<probe_repo::meta::LastRotation>(raw).ok());
    let server_retention = meta
        .get(probe_repo::meta::SERVER_RETENTION_KEY)
        .and_then(|raw| serde_json::from_str::<probe_repo::meta::ServerRetentionStamp>(raw).ok());

    let mut checks = Vec::new();
    checks.push(DiagnosticCheck {
        id: "removed_without_probe",
        status: if removed_without_probe > 0 {
            "error"
        } else {
            "ok"
        },
        value: removed_without_probe,
        limit: Some(0),
    });
    checks.push(DiagnosticCheck {
        id: "results_after_removed_24h",
        status: if results_after_removal_24h > 0 {
            "error"
        } else {
            "ok"
        },
        value: results_after_removal_24h,
        limit: Some(0),
    });
    checks.push(DiagnosticCheck {
        id: "settled_probe_requests",
        status: if queue_settled > 0 { "warn" } else { "ok" },
        value: queue_settled,
        limit: Some(0),
    });
    let quarantine_status = match (soft_limit, hard_limit) {
        (Some(_), Some(hard)) if quarantine_count > hard => "error",
        (Some(soft), Some(_)) if quarantine_count >= soft => "warn",
        _ => "ok",
    };
    checks.push(DiagnosticCheck {
        id: "quarantine_cap",
        status: quarantine_status,
        value: quarantine_count,
        limit: soft_limit,
    });
    checks.push(DiagnosticCheck {
        id: "t2_unverified_refused_24h",
        status: if t2_unverified_refused_24h > 0 {
            "error"
        } else {
            "ok"
        },
        value: t2_unverified_refused_24h,
        limit: Some(0),
    });
    checks.push(DiagnosticCheck {
        id: "db_freelist",
        status: if freelist_percent > 25 { "warn" } else { "ok" },
        value: freelist_percent,
        limit: Some(25),
    });
    let status = overall_status(&checks);

    Ok(DiagnosticsReport {
        generated_at: now,
        status,
        checks,
        proxies: ProxyDiagnostics {
            total: proxies_total,
            by_status,
            retire_pending,
        },
        removed: RemovedDiagnostics {
            total: removed_total,
            without_probe: removed_without_probe,
            with_links: removed_with_links,
            links: removed_links,
            updated_after_removal,
            results_after_removal,
            results_after_removal_24h,
        },
        quarantine: QuarantineDiagnostics {
            count: quarantine_count,
            soft_limit,
            hard_limit,
            due_now,
            ladder_advanced,
            oldest_quarantined_at,
            oldest_age_secs,
            min_ladder_at,
            max_ladder_at,
        },
        queue: QueueDiagnostics {
            total: queue_total,
            settled: queue_settled,
            unknown: queue_unknown,
            oldest_requested_at,
            by_status: queue_by_status,
        },
        probe_results: ProbeResultDiagnostics {
            total: probe_total,
            by_kind,
            top_t2_unverified_errors_24h,
        },
        database: DatabaseDiagnostics {
            size_bytes,
            freelist_bytes,
            freelist_percent,
            page_count,
            page_size,
            freelist_count,
        },
        config: DiagnosticsConfig {
            sample_size: probe.sample_size,
            fail_limit: probe.fail_limit,
            cycle_interval_secs: probe.cycle_interval_secs,
            second_chance_min_hours: probe.second_chance_min_hours,
            second_chance_spread_hours: probe.second_chance_spread_hours,
            quarantine_overflow_multiple: probe.quarantine_overflow_multiple,
            quarantine_soft_limit: soft_limit,
            quarantine_hard_limit: hard_limit,
            probe_results_days: retention.probe_results_days,
            fetch_log_days: retention.fetch_log_days,
            removed_proxies_days: retention.removed_proxies_days,
            queue_stale_days: probe.queue_stale_days,
            retention_interval_secs: probe.retention_interval_secs,
        },
        meta: MetaDiagnostics {
            heartbeat_age_secs,
            last_rotation_age_secs: last_rotation.as_ref().map(|r| (now - r.ts).max(0)),
            last_rotation_ok: last_rotation.as_ref().map(|r| r.ok),
            last_rotation_error: last_rotation.and_then(|r| r.error),
            server_retention_age_secs: server_retention.as_ref().map(|r| (now - r.ts).max(0)),
            server_retention_ok: server_retention.as_ref().map(|r| r.ok),
            server_retention_error: server_retention.and_then(|r| r.error),
        },
    })
}

/// Human-readable byte count, matching the probe page's formatting.
fn fmt_bytes(bytes: i64) -> String {
    let bytes = bytes.max(0) as f64;
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * KIB;
    const GIB: f64 = 1024.0 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.0} KiB", bytes / KIB)
    } else {
        format!("{:.0} B", bytes)
    }
}

/// Human-readable age for the retention/heartbeat rows.
fn fmt_age(secs: i64) -> String {
    let secs = secs.max(0);
    if secs >= 86_400 {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3_600)
    } else if secs >= 3_600 {
        format!("{}h {}m", secs / 3_600, (secs % 3_600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

#[derive(Template)]
#[template(path = "diagnostics.html")]
struct DiagnosticsTemplate {
    lang: Lang,
    langs: Vec<(String, String)>,
    theme: Theme,
    active: &'static str,
    csrf: String,
    report: DiagnosticsReport,
}

impl DiagnosticsTemplate {
    fn status_class(&self) -> &'static str {
        match self.report.status {
            "error" => "danger",
            "warn" => "warning",
            _ => "ok",
        }
    }

    fn status_title(&self) -> String {
        let key = match self.report.status {
            "error" => "diag.status_error",
            "warn" => "diag.status_warn",
            _ => "diag.status_ok",
        };
        self.lang.t(key).to_string()
    }

    fn check_label(&self, id: &str) -> String {
        let key = match id {
            "removed_without_probe" => "diag.check_removed_without_probe",
            "results_after_removed_24h" => "diag.check_results_after_removed_24h",
            "settled_probe_requests" => "diag.check_settled_probe_requests",
            "quarantine_cap" => "diag.check_quarantine_cap",
            "t2_unverified_refused_24h" => "diag.check_t2_unverified_refused_24h",
            "db_freelist" => "diag.check_db_freelist",
            _ => "diag.check",
        };
        self.lang.t(key).to_string()
    }

    fn level_label(&self, status: &str) -> String {
        let key = match status {
            "error" => "diag.level_error",
            "warn" => "diag.level_warn",
            _ => "diag.level_ok",
        };
        self.lang.t(key).to_string()
    }

    fn level_badge_class(&self, status: &str) -> &'static str {
        match status {
            "error" => "error",
            "warn" => "quarantine",
            _ => "alive",
        }
    }

    fn size_text(&self, bytes: &i64) -> String {
        fmt_bytes(*bytes)
    }

    fn age_text(&self, age: &Option<i64>) -> String {
        age.map_or_else(|| self.lang.t("diag.no_data").to_string(), fmt_age)
    }

    fn quarantine_limits_text(&self) -> String {
        match (
            self.report.quarantine.soft_limit,
            self.report.quarantine.hard_limit,
        ) {
            (Some(soft), Some(hard)) => format!("{soft} / {hard}"),
            _ => self.lang.t("diag.no_data").to_string(),
        }
    }

    fn last_rotation_badge_class(&self) -> &'static str {
        match self.report.meta.last_rotation_ok {
            Some(true) => "alive",
            Some(false) => "error",
            None => "neutral",
        }
    }

    fn last_rotation_text(&self) -> String {
        match self.report.meta.last_rotation_ok {
            Some(true) => self.lang.t("common.ok").to_string(),
            Some(false) => self.lang.t("common.error").to_string(),
            None => self.lang.t("diag.no_data").to_string(),
        }
    }

    fn server_retention_badge_class(&self) -> &'static str {
        match self.report.meta.server_retention_ok {
            Some(true) => "alive",
            Some(false) => "error",
            None => "neutral",
        }
    }

    fn server_retention_text(&self) -> String {
        match self.report.meta.server_retention_ok {
            Some(true) => self.lang.t("common.ok").to_string(),
            Some(false) => self.lang.t("common.error").to_string(),
            None => self.lang.t("diag.no_data").to_string(),
        }
    }
}

impl_i18n!(DiagnosticsTemplate);

/// Diagnostics HTML page: all invariants and counters of the report.
pub async fn diagnostics_overview(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let lang = state.locales.lang_from_headers(&headers);
    let theme = theme::from_headers(&headers);
    let report = match build_report(&state, now_ts()).await {
        Ok(report) => report,
        Err(err) => return server_error(&state, &headers, "diagnostics.overview", &err),
    };
    render_html(
        lang.clone(),
        "diagnostics.html",
        &DiagnosticsTemplate {
            lang,
            langs: state.locales.choices().to_vec(),
            theme,
            active: "diagnostics",
            csrf: state.csrf_for(&headers),
            report,
        },
        StatusCode::OK,
    )
}

/// Read-only JSON form of the diagnostics report for monitoring. The
/// route accepts the normal admin session cookie and a read-only scrape
/// can authenticate with `Authorization: Bearer <admin token>` instead
/// (see `require_auth`), so an external monitor needs no login dance.
pub async fn diagnostics_json(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    let report = match build_report(&state, now_ts()).await {
        Ok(report) => report,
        Err(err) => return server_error(&state, &headers, "diagnostics.json", &err),
    };
    match serde_json::to_vec(&report) {
        Ok(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            body,
        )
            .into_response(),
        Err(err) => server_error(&state, &headers, "diagnostics.json", &err),
    }
}
