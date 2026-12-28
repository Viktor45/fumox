//! `probe_results` journal: one row per health-check attempt (T1/T2).
//!
//! Also the probe priority queue (`probe_requests`): the server enqueues
//! freshly ingested `unknown` proxies at source-refresh time, the probe
//! drains the queue at the start of every cycle before falling back to
//! the random sample.

use crate::db::DbPool;
use crate::repo::proxies::{T1_EXCLUDED_SCHEMES, T1Candidate, t1_lane_predicate};
use sqlx::FromRow;
use std::collections::HashMap;

/// `probe_results.probe_kind` of a tunnel check that produced a verdict:
/// the engine answered and the tunnel either came up or died.
pub const T2_KIND: &str = "t2";

/// `probe_results.probe_kind` of a tunnel attempt that produced *no*
/// verdict because the tunnel engine was down (a ping, config-reload or
/// mid-batch failure): the separate label is what tells a log consumer
/// and the admin panel "the engine failed" apart from "the proxy
/// failed"; an unverified attempt never charges the fail budget.
pub const T2_UNVERIFIED_KIND: &str = "t2_unverified";

/// The T2 kinds as a SQL literal list. Every query that asks "did this
/// proxy get a tunnel attempt?" uses it, so an unverified attempt still
/// counts as an attempt and the recency queue advances past the row.
pub const T2_KINDS_SQL: &str = "'t2', 't2_unverified'";

/// Whether a `probe_kind` belongs to the T2 tier. The fail ladder
/// follows it: a T1 success must not wipe the counter a T2 failure
/// accumulated, and an unverified attempt keeps it too.
pub fn is_t2_kind(kind: &str) -> bool {
    matches!(kind, T2_KIND | T2_UNVERIFIED_KIND)
}

/// `probe_results.probe_kind` of a Cloudflare trace fetch: the
/// attempt to read the egress facts (`ip=`/`colo=`/`loc=`/`warp=`) through
/// a freshly delay-verified tunnel. Diagnostics only — the state machine
/// never sees it, exactly like the speed attempt below.
pub const TRACE_KIND: &str = "trace";

/// `probe_results.probe_kind` of a download-speed measurement:
/// the attempt to pull the synthetic payload through the tunnel. A failed
/// attempt journals the reason and leaves `speed_mbps`/`speed_at` alone;
/// the status machine is the tunnel check's alone (owner decision,
/// 2026-11-21).
pub const SPEED_KIND: &str = "speed";

// Cross-process `meta` payloads (probe daemon <-> admin panel)

/// Wire contracts of the `meta` stamps the probe daemon and the admin
/// panel exchange: every key name and JSON payload shape is defined once
/// here and used by both sides, so a rename is a compile error on both
/// sides instead of a panel card silently collapsing to `unknown`.
pub mod meta {
    use serde::{Deserialize, Serialize};

    /// `meta` key of the probe daemon heartbeat ([`Heartbeat`], JSON).
    pub const HEARTBEAT_KEY: &str = "probe_heartbeat";
    /// `meta` key of the last successful meow-rs contact (unix seconds
    /// as plain text).
    pub const MEOW_LAST_OK_KEY: &str = "meow_last_ok";
    /// `meta` key of the meow-rs memory stamp ([`MeowMemory`], JSON).
    pub const MEOW_MEMORY_KEY: &str = "meow_memory";
    /// `meta` key of the probe retention stamp ([`LastRotation`], JSON).
    pub const LAST_ROTATION_KEY: &str = "last_rotation";
    /// `meta` key of the server scheduler's own journal-retention stamp
    /// ([`ServerRetentionStamp`], JSON). A separate key on purpose: the
    /// server's sweep covers the two tables the *server* writes, and a
    /// server-side pass overwriting [`LAST_ROTATION_KEY`] used to zero the
    /// daemon's `probe_results` counter.
    pub const SERVER_RETENTION_KEY: &str = "server_retention";
    /// `meta` key of the server scheduler sweep stamp (unix seconds as
    /// plain text; deliberately not JSON, the reader only needs the age).
    pub const SERVER_CYCLE_KEY: &str = "server_cycle";
    /// `meta` key of the earliest unix second at which the T2 lanes may
    /// contact meow-rs again (plain text). The probe daemon mirrors its
    /// in-memory backoff gate here, so a restart resumes the saved pause
    /// instead of resetting it and hammering a still-down engine.
    pub const MEOW_RETRY_AT_KEY: &str = "meow_retry_at";
    /// `meta` key of the current meow-rs backoff length in seconds (plain
    /// text), mirrored next to [`MEOW_RETRY_AT_KEY`].
    pub const MEOW_BACKOFF_SECS_KEY: &str = "meow_backoff_secs";

    /// `probe_heartbeat`: the daemon's liveness stamp, upserted on every
    /// beat. `interval_secs` and `cycle_interval_secs` are the periods
    /// the daemon actually runs; server and probe may read different
    /// config files, so the panel thresholds staleness against these.
    /// Both optional: stamps written before the fields existed must still
    /// parse.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Heartbeat {
        pub ts: i64,
        #[serde(default)]
        pub pid: u32,
        #[serde(default = "unknown_version")]
        pub version: String,
        #[serde(default)]
        pub interval_secs: Option<u64>,
        #[serde(default)]
        pub cycle_interval_secs: Option<u64>,
    }

    /// Reader-side stand-in for a stamp that carries no `version`.
    fn unknown_version() -> String {
        "?".to_string()
    }

    /// `meow_memory`: the meow-rs kernel RSS, stamped after every T2
    /// batch that reloaded the engine. Purely observational.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct MeowMemory {
        pub rss_bytes: u64,
        pub os_limit_bytes: u64,
        pub ts: i64,
    }

    /// `last_rotation`: one run of the probe daemon's retention loop,
    /// including runs that deleted nothing, so the age of `ts` is the
    /// "retention is alive" signal. A failed run keeps the `ts` of the
    /// last *successful* run and carries `ok: false` with the error text,
    /// so a stale stamp reads as "retention has not succeeded lately".
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct LastRotation {
        pub ts: i64,
        #[serde(default)]
        pub probe_results: u64,
        #[serde(default)]
        pub fetch_log: u64,
        #[serde(default)]
        pub probe_requests: u64,
        /// Whether the rotation ran to completion; a stamp written before
        /// the field existed parses as successful.
        #[serde(default = "default_rotation_ok")]
        pub ok: bool,
        /// The failure of a run that ended early, `None` on success.
        #[serde(default)]
        pub error: Option<String>,
    }

    /// Reader-side default for stamps that carry no `ok` field: they were
    /// all written unconditionally, so they read as successful.
    fn default_rotation_ok() -> bool {
        true
    }

    /// `server_retention`: one server-side retention pass over the two
    /// journals the server itself writes (`fetch_log`,
    /// `probe_requests`). Same reporting contract as [`LastRotation`]
    /// minus the daemon-only `probe_results` counter.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ServerRetentionStamp {
        pub ts: i64,
        #[serde(default)]
        pub fetch_log: u64,
        #[serde(default)]
        pub probe_requests: u64,
        /// The proxies the pass deleted past the TTL window
        /// (`[retention].removed_proxies_days`); 0 for stamps from before
        /// the field existed or with the window off.
        #[serde(default)]
        pub proxies: u64,
        /// Whether the pass ran to completion; a stamp written before the
        /// field existed parses as successful.
        #[serde(default = "default_rotation_ok")]
        pub ok: bool,
        /// The failure of a pass that ended early, `None` on success.
        #[serde(default)]
        pub error: Option<String>,
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn heartbeat_round_trips() {
            let payload = Heartbeat {
                ts: 1_700_000_000,
                pid: 4242,
                version: "0.1.0".to_string(),
                interval_secs: Some(30),
                cycle_interval_secs: Some(60),
            };
            let raw = serde_json::to_string(&payload).unwrap();
            assert_eq!(serde_json::from_str::<Heartbeat>(&raw).unwrap(), payload);
        }

        /// Stamps written by older daemons (no beat/cycle periods) and
        /// hand-written fixtures (no pid/version) must still parse.
        #[test]
        fn heartbeat_parses_legacy_stamps() {
            let hb: Heartbeat =
                serde_json::from_str(r#"{"ts":123,"pid":7,"version":"x"}"#).unwrap();
            assert_eq!(hb.ts, 123);
            assert_eq!(hb.pid, 7);
            assert_eq!(hb.version, "x");
            assert_eq!(hb.interval_secs, None);
            assert_eq!(hb.cycle_interval_secs, None);

            let minimal: Heartbeat = serde_json::from_str(r#"{"ts":5}"#).unwrap();
            assert_eq!(minimal.pid, 0);
            assert_eq!(minimal.version, "?");
        }

        /// A stamp without the queue counter parses, and a stamp without
        /// the outcome pair reads as a successful run (written
        /// unconditionally before the field existed).
        #[test]
        fn last_rotation_parses_partial_and_round_trips() {
            let rot: LastRotation =
                serde_json::from_str(r#"{"ts":9,"probe_results":3,"fetch_log":1}"#).unwrap();
            assert_eq!(rot.ts, 9);
            assert_eq!(rot.probe_results, 3);
            assert_eq!(rot.fetch_log, 1);
            assert_eq!(rot.probe_requests, 0);
            assert!(rot.ok, "a legacy stamp has no failure on record");
            assert_eq!(rot.error, None);

            let full = LastRotation {
                ts: 9,
                probe_results: 3,
                fetch_log: 1,
                probe_requests: 2,
                ok: false,
                error: Some("probe_results: locked".to_string()),
            };
            let raw = serde_json::to_string(&full).unwrap();
            assert_eq!(serde_json::from_str::<LastRotation>(&raw).unwrap(), full);
        }

        /// The server-side retention stamp round-trips; a hand-written
        /// fixture without the outcome pair reads as a successful pass.
        #[test]
        fn server_retention_stamp_round_trips() {
            let minimal: ServerRetentionStamp = serde_json::from_str(r#"{"ts":5}"#).unwrap();
            assert_eq!(minimal.ts, 5);
            assert_eq!(minimal.fetch_log, 0);
            assert_eq!(minimal.probe_requests, 0);
            assert_eq!(minimal.proxies, 0);
            assert!(minimal.ok, "a legacy stamp has no failure on record");
            assert_eq!(minimal.error, None);

            let full = ServerRetentionStamp {
                ts: 5,
                fetch_log: 12,
                probe_requests: 3,
                proxies: 1,
                ok: false,
                error: Some("fetch_log: database is locked".to_string()),
            };
            let raw = serde_json::to_string(&full).unwrap();
            assert_eq!(
                serde_json::from_str::<ServerRetentionStamp>(&raw).unwrap(),
                full
            );
        }

        /// The on-wire JSON keeps the key names the hand-built payload
        /// always used.
        #[test]
        fn meow_memory_keeps_the_wire_keys() {
            let mem = MeowMemory {
                rss_bytes: 25_780_224,
                os_limit_bytes: 2_147_483_648,
                ts: 7,
            };
            let raw = serde_json::to_string(&mem).unwrap();
            assert_eq!(
                raw,
                r#"{"rss_bytes":25780224,"os_limit_bytes":2147483648,"ts":7}"#
            );
            assert_eq!(serde_json::from_str::<MeowMemory>(&raw).unwrap(), mem);
        }
    }
}

/// One probe attempt to be journaled.
#[derive(Debug, Clone)]
pub struct ProbeResultEntry<'a> {
    pub proxy_id: i64,
    pub checked_at: i64,
    pub ok: bool,
    /// Measured latency; `None` when the check failed.
    pub latency_ms: Option<i64>,
    /// Failure reason (logged for diagnostics).
    pub error: Option<&'a str>,
    /// `'tcp'` | `'tls'` | `'t2'`.
    pub probe_kind: &'a str,
}

/// Refresh the denormalised T2 recency stamp of the proxies whose
/// journal rows were just written: the stamp is the moment of the last
/// T2 *attempt*, verified or not, and never moves backwards, so a
/// replayed or out-of-order batch cannot make a proxy look older than
/// it is. It stays NULL for a proxy that never had a T2 attempt.
async fn stamp_last_t2_checked<'e, E>(
    executor: E,
    entries: &[ProbeResultEntry<'_>],
) -> crate::Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    // One stamp per proxy: the newest attempt of the batch wins
    let mut newest: Vec<(i64, i64)> = Vec::new();
    for entry in entries {
        if !is_t2_kind(entry.probe_kind) {
            continue;
        }
        match newest.iter_mut().find(|(id, _)| *id == entry.proxy_id) {
            Some((_, at)) => *at = (*at).max(entry.checked_at),
            None => newest.push((entry.proxy_id, entry.checked_at)),
        }
    }
    if newest.is_empty() {
        return Ok(());
    }
    let placeholders = vec!["(?, ?)"; newest.len()].join(", ");
    let sql = format!(
        "WITH stamps(id, at) AS (VALUES {placeholders})
         UPDATE proxies
            SET last_t2_checked_at = CASE
                    WHEN proxies.last_t2_checked_at IS NULL
                      OR proxies.last_t2_checked_at < stamps.at
                        THEN stamps.at
                    ELSE proxies.last_t2_checked_at
                END
           FROM stamps
          WHERE proxies.id = stamps.id
            AND proxies.status != 'removed'"
    );
    // sqlx 0.9 SqlSafeStr: placeholder-list format! only; data is bound
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
    for (id, at) in &newest {
        query = query.bind(id).bind(at);
    }
    query.execute(executor).await?;
    Ok(())
}

pub async fn insert(pool: &DbPool, entry: &ProbeResultEntry<'_>) -> crate::Result<()> {
    // The journal row and the recency stamp land in one transaction: an
    // insert that fails must not leave the stamp behind, and the stamp
    // must not move the queue past an attempt that was never journaled.
    // The conditional INSERT closes the removal race: a check that was
    // already in flight when reconcile retired the proxy must not leave a
    // `probe_results` row behind a terminal `removed` status.
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO probe_results
            (proxy_id, checked_at, ok, latency_ms, error, probe_kind)
         SELECT ?, ?, ?, ?, ?, ?
         WHERE NOT EXISTS (
             SELECT 1 FROM proxies WHERE id = ? AND status = 'removed'
         )",
    )
    .bind(entry.proxy_id)
    .bind(entry.checked_at)
    .bind(entry.ok)
    .bind(entry.latency_ms)
    .bind(entry.error)
    .bind(entry.probe_kind)
    .bind(entry.proxy_id)
    .execute(&mut *tx)
    .await?;
    stamp_last_t2_checked(&mut *tx, std::slice::from_ref(entry)).await?;
    tx.commit().await?;
    Ok(())
}

/// How many rows one journal statement carries. Six binds per row, so a
/// chunk of 100 stays well below the variable limit of every SQLite build
/// the project supports.
const JOURNAL_CHUNK: usize = 100;

/// Insert a batch of journal rows in one statement per chunk: the rows
/// land together or not at all, and the recency stamp goes into the same
/// transaction as the inserts. Rows of proxies that are already `removed`
/// are filtered out by the conditional INSERT, so a batch that raced with
/// reconcile retirement cannot leave post-removal journal rows behind.
pub async fn insert_many(pool: &DbPool, entries: &[ProbeResultEntry<'_>]) -> crate::Result<u64> {
    let mut written = 0u64;
    let mut tx = pool.begin().await?;
    for chunk in entries.chunks(JOURNAL_CHUNK) {
        let placeholders = vec!["(?, ?, ?, ?, ?, ?)"; chunk.len()].join(", ");
        let sql = format!(
            "WITH batch(proxy_id, checked_at, ok, latency_ms, error, probe_kind) AS (
                 VALUES {placeholders}
             )
             INSERT INTO probe_results
                 (proxy_id, checked_at, ok, latency_ms, error, probe_kind)
             SELECT proxy_id, checked_at, ok, latency_ms, error, probe_kind
             FROM batch
             WHERE NOT EXISTS (
                 SELECT 1 FROM proxies
                 WHERE proxies.id = batch.proxy_id
                   AND proxies.status = 'removed'
             )"
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for entry in chunk {
            query = query
                .bind(entry.proxy_id)
                .bind(entry.checked_at)
                .bind(entry.ok)
                .bind(entry.latency_ms)
                .bind(entry.error)
                .bind(entry.probe_kind);
        }
        written += query.execute(&mut *tx).await?.rows_affected();
    }
    stamp_last_t2_checked(&mut *tx, entries).await?;
    tx.commit().await?;
    Ok(written)
}

const PURGE_BATCH_SIZE: i64 = 1_000;

/// Delete probe history older than the cutoff (retention), in bounded
/// batches, one statement each: a single `DELETE` over the whole expired
/// population holds the write lock until the last row is gone and grows
/// the WAL with one giant commit, and the journal is the largest table
/// in the database (one row per check attempt), so this is the sweep
/// that must not monopolise the lock.
pub async fn purge_before(pool: &DbPool, cutoff: i64) -> crate::Result<u64> {
    super::purge_batched(
        pool,
        "DELETE FROM probe_results WHERE id IN (
             SELECT id FROM probe_results WHERE checked_at < ? ORDER BY id LIMIT ?
         )",
        Some(cutoff),
        PURGE_BATCH_SIZE,
    )
    .await
}

/// Total journal size. Reported on the probe page next to the rotation
/// stamp: a fresh stamp on a table that keeps growing is still a leak.
pub async fn count_all(pool: &DbPool) -> crate::Result<i64> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM probe_results")
        .fetch_one(pool)
        .await?;
    Ok(count)
}

/// `(total, ok)` health-check counts over a rolling window, the
/// dashboard's success-rate card. One grouped pass, so the two figures
/// cannot disagree. Speed probes are excluded: they measure transfer
/// bandwidth, not liveness, so they are not a check that can succeed.
pub async fn success_counts_since<'e, E>(executor: E, since_ts: i64) -> crate::Result<(i64, i64)>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row: (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(ok), 0) FROM probe_results
         WHERE checked_at > ? AND probe_kind != 'speed'",
    )
    .bind(since_ts)
    .fetch_one(executor)
    .await?;
    Ok(row)
}

/// The `probe_kind` of the most recent failed attempt for a proxy, or
/// `None` when it has none. Feeds the strict T2-priority rule: a T1
/// success must not wipe the fail counter accumulated by T2 failures,
/// so the caller needs to know what the last failure was.
///
/// `checked_at` has one-second resolution and the T1 sample and the T2
/// batch of one cycle both journal into it, so two failures can share a
/// timestamp; `id DESC` breaks the tie by insertion order (the column is
/// an `AUTOINCREMENT` primary key).
pub async fn last_failed_kind(pool: &DbPool, proxy_id: i64) -> crate::Result<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT probe_kind FROM probe_results
         WHERE proxy_id = ? AND ok = 0
         ORDER BY checked_at DESC, id DESC LIMIT 1",
    )
    .bind(proxy_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(kind,)| kind))
}

/// The ids of `ids` that already carry a failed T2 *verdict* older than
/// `before`. An unverified attempt does not count: no verdict was ever
/// produced for it, so it cannot make a later failure a repeat.
///
/// Feeds the suspect-batch rule: a batch in which every tunnel failed is
/// a verdict about the test endpoint, but a proxy that already failed a
/// real T2 check is not shielded by it a second time.
pub async fn ids_with_t2_failure_before(
    pool: &DbPool,
    ids: &[i64],
    before: i64,
) -> crate::Result<Vec<i64>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for chunk in ids.chunks(JOURNAL_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT DISTINCT proxy_id FROM probe_results
             WHERE ok = 0 AND probe_kind = ? AND checked_at < ?
               AND proxy_id IN ({placeholders})"
        );
        let mut query = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(T2_KIND)
            .bind(before);
        for id in chunk {
            query = query.bind(*id);
        }
        for (id,) in query.fetch_all(pool).await? {
            found.push(id);
        }
    }
    Ok(found)
}

/// Aggregate the most common probe failure reasons (`probe_results.error`)
/// over a rolling time window, ordered by hit count descending (the
/// admin dashboard's Top Failure Reasons widget). `since_ts` is the
/// lower bound on `checked_at` (Unix seconds, inclusive); errors with
/// `NULL` reason text are excluded, they are uninformative aggregates of
/// successful probes that stored no diagnostic.
pub async fn top_failure_reasons<'e, E>(
    executor: E,
    since_ts: i64,
    limit: i64,
) -> crate::Result<Vec<(String, i64)>>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT error, COUNT(*) AS hits FROM probe_results
         WHERE ok = 0 AND error IS NOT NULL AND checked_at >= ?
         GROUP BY error
         ORDER BY hits DESC, error ASC
         LIMIT ?",
    )
    .bind(since_ts)
    .bind(limit)
    .fetch_all(executor)
    .await?;
    Ok(rows)
}

/// Failure counts per `probe_kind` over a rolling window, only the kinds
/// asked for (the measurement diagnostics: `speed` / `trace`).
/// Kinds with no failures in the window come back absent — the caller
/// zero-fills the ones it renders. The kind set is built from bound
/// placeholders, so even a caller-supplied list cannot reach the SQL text.
pub async fn failure_counts_by_kind(
    pool: &DbPool,
    kinds: &[&str],
    since_ts: i64,
) -> crate::Result<HashMap<String, i64>> {
    if kinds.is_empty() {
        return Ok(HashMap::new());
    }
    let placeholders = vec!["?"; kinds.len()].join(", ");
    let sql = format!(
        "SELECT probe_kind, COUNT(*) FROM probe_results
         WHERE ok = 0 AND checked_at >= ? AND probe_kind IN ({placeholders})
         GROUP BY probe_kind"
    );
    // The interpolated part is the `?`-placeholder list built from
    // `kinds.len()`, the values themselves travel bound — audited safe
    let mut query = sqlx::query_as::<_, (String, i64)>(sqlx::AssertSqlSafe(sql)).bind(since_ts);
    for kind in kinds {
        query = query.bind(*kind);
    }
    let rows = query.fetch_all(pool).await?;
    Ok(rows.into_iter().collect())
}

/// One row of the proxy card's probe history: a preserved check attempt.
#[derive(Debug, FromRow)]
pub struct ProbeHistoryRow {
    pub checked_at: i64,
    pub ok: i64,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    pub probe_kind: String,
}

/// The last `limit` probe attempts of one proxy, newest first (proxy
/// card history table). The table rotates with
/// `[retention].probe_results_days`, so old attempts disappear from the
/// card exactly as they do from the coverage counters.
pub async fn recent_for_proxy(
    pool: &DbPool,
    proxy_id: i64,
    limit: i64,
) -> crate::Result<Vec<ProbeHistoryRow>> {
    let rows: Vec<ProbeHistoryRow> = sqlx::query_as(
        "SELECT checked_at, ok, latency_ms, error, probe_kind
         FROM probe_results WHERE proxy_id = ?
         ORDER BY checked_at DESC, id DESC LIMIT ?",
    )
    .bind(proxy_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Enqueue up to `limit` of `candidate_ids` for priority checking. Only
/// T1-probeable schemes are accepted (unprobeable schemes would clog the
/// queue forever); the row must still be `unknown` and still linked to a
/// source (see [`t1_lane_predicate`]): a row without a link is skipped
/// by every T1 lane, so queueing it would only leave a request nothing
/// will ever consume. `now` is Unix time in seconds. Re-enqueueing an
/// already-queued id is not a duplicate row: the upsert refreshes its
/// `requested_at`, raising the row's priority in the newest-first drain.
/// Returns the number of ids enqueued, re-queued ones included.
pub async fn enqueue_checks(
    pool: &DbPool,
    candidate_ids: &[i64],
    limit: u32,
    now: i64,
) -> crate::Result<u64> {
    let mut queued = 0u64;
    let mut remaining = i64::from(limit);
    // IN-lists are chunked so a huge ingest cannot blow the bound-variable
    // limit; the newest ids (highest rowid) win within the limit. The
    // per-chunk `ORDER BY p.id DESC LIMIT ?` can only see inside its own
    // chunk, so the chunks are walked newest-first (a caller-supplied
    // list longer than 500, a bulk revival of a whole country/ASN, would
    // otherwise spend the whole limit on the oldest ids). `dedup` keeps a
    // repeated id from being enqueued twice across a chunk boundary
    let mut newest_first = candidate_ids.to_vec();
    newest_first.sort_unstable_by(|a, b| b.cmp(a));
    newest_first.dedup();
    for chunk in newest_first.chunks(500) {
        if remaining <= 0 {
            break;
        }
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "INSERT INTO probe_requests (proxy_id, requested_at)
             SELECT p.id, ? FROM proxies p
             WHERE p.id IN ({placeholders})
               AND {}
             ORDER BY p.id DESC LIMIT ?
             ON CONFLICT(proxy_id) DO UPDATE SET requested_at = excluded.requested_at",
            t1_lane_predicate("p.status = 'unknown'")
        );
        // sqlx 0.9 SqlSafeStr: the format! only expands `?` placeholder
        // lists, all data flows through .bind()
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(now);
        for id in chunk {
            query = query.bind(id);
        }
        for scheme in T1_EXCLUDED_SCHEMES {
            query = query.bind(scheme);
        }
        query = query.bind(remaining);
        let inserted = query.execute(pool).await?.rows_affected();
        queued += inserted;
        remaining -= inserted as i64;
    }
    Ok(queued)
}

/// Drain the queue, newest first (fresh proxies check first). Returns
/// candidates that are still `unknown`, still linked to a source,
/// T1-probeable and not under a T2 block (`last_t2_failed_at IS NULL`,
/// migration 0007); everything else is skipped here and removed by
/// [`purge_settled_checks`].
pub async fn select_queued_checks(pool: &DbPool, limit: u32) -> crate::Result<Vec<T1Candidate>> {
    let sql = format!(
        "SELECT q.proxy_id AS id, p.scheme, p.host, p.port, p.params
         FROM probe_requests q
         JOIN proxies p ON p.id = q.proxy_id
         WHERE {}
           AND p.last_t2_failed_at IS NULL
         ORDER BY q.requested_at DESC, q.proxy_id DESC
         LIMIT ?",
        t1_lane_predicate("p.status = 'unknown'")
    );
    let mut query = sqlx::query_as::<_, T1Candidate>(sqlx::AssertSqlSafe(sql.as_str()));
    for scheme in T1_EXCLUDED_SCHEMES {
        query = query.bind(scheme);
    }
    query = query.bind(i64::from(limit));
    Ok(query.fetch_all(pool).await?)
}

/// Claim the given requests: delete them right before the checks run, so a
/// crash cannot turn a queued id into an endless retry loop. A proxy whose
/// claim was lost still reaches the probe through the random sample.
pub async fn claim_checks(pool: &DbPool, proxy_ids: &[i64]) -> crate::Result<u64> {
    let mut claimed = 0u64;
    for chunk in proxy_ids.chunks(500) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!("DELETE FROM probe_requests WHERE proxy_id IN ({placeholders})");
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for id in chunk {
            query = query.bind(id);
        }
        claimed += query.execute(pool).await?.rows_affected();
    }
    Ok(claimed)
}

/// How many entries are still waiting for their first check: the cycle
/// log compares this before and after a cycle, a queue that does not
/// drain is invisible in the check counters.
pub async fn queue_depth(pool: &DbPool) -> crate::Result<i64> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM probe_requests")
        .fetch_one(pool)
        .await?;
    Ok(count)
}

/// Drop requests for proxies that no longer need the priority lane (already
/// checked by the random path, quarantined or removed). Deleted proxies are
/// removed by the FK cascade.
pub async fn purge_settled_checks(pool: &DbPool) -> crate::Result<u64> {
    let affected = sqlx::query(
        "DELETE FROM probe_requests
         WHERE proxy_id IN (
             SELECT q.proxy_id FROM probe_requests q
             JOIN proxies p ON p.id = q.proxy_id
             WHERE p.status != 'unknown'
         )",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Bounded variant of [`purge_settled_checks`] for the probe cycle: one
/// statement removes at most `limit` settled requests, so a large queue
/// drains over several cycles without holding the write lock for a long
/// time. The probe cycle calls this every minute; the daily retention
/// sweep still owns the unbounded sweep as a backstop.
pub async fn purge_settled_checks_batch(pool: &DbPool, limit: i64) -> crate::Result<u64> {
    if limit <= 0 {
        return Ok(0);
    }
    let affected = sqlx::query(
        "DELETE FROM probe_requests
         WHERE proxy_id IN (
             SELECT q.proxy_id FROM probe_requests q
             JOIN proxies p ON p.id = q.proxy_id
             WHERE p.status != 'unknown'
             ORDER BY q.proxy_id
             LIMIT ?
         )",
    )
    .bind(limit)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Drop queue entries older than the cutoff (retention for the case when
/// the probe is offline for a long time).
pub async fn purge_requests_before(pool: &DbPool, cutoff: i64) -> crate::Result<u64> {
    let affected = sqlx::query("DELETE FROM probe_requests WHERE requested_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::tests::temp_pool;

    /// The SQL literal list and the predicate must name the same kinds:
    /// a kind added to one of them and forgotten in the other would
    /// leave a query that counts the wrong attempts.
    #[test]
    fn the_t2_kind_list_and_the_predicate_agree() {
        let listed: Vec<&str> = T2_KINDS_SQL
            .split(',')
            .map(|kind| kind.trim().trim_matches('\''))
            .collect();
        assert_eq!(listed, vec![T2_KIND, T2_UNVERIFIED_KIND]);
        for kind in listed {
            assert!(is_t2_kind(kind), "{kind} must be a T2 kind");
        }
        assert!(!is_t2_kind("tcp"));
        assert!(!is_t2_kind("tls"));
    }

    #[tokio::test]
    async fn insert_and_purge_history() {
        let (_dir, pool) = temp_pool().await;
        // probe_results has an FK to proxies; create the row first
        let id = insert_proxy(&pool, "fp1", "vless", "unknown", true).await;

        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 1000,
                ok: true,
                latency_ms: Some(42),
                error: None,
                probe_kind: "tcp",
            },
        )
        .await
        .unwrap();
        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 2000,
                ok: false,
                latency_ms: None,
                error: Some("timeout"),
                probe_kind: "tls",
            },
        )
        .await
        .unwrap();

        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM probe_results WHERE proxy_id = ?")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 2);

        assert_eq!(purge_before(&pool, 1500).await.unwrap(), 1);
        let (count,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM probe_results WHERE proxy_id = ?")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 1);
    }

    /// The conditional journal write skips a proxy already in `removed`:
    /// a check that raced with reconcile retirement must leave neither a
    /// post-removal journal row nor a moved T2 recency stamp. The batch
    /// path filters the same way and still writes the live rows.
    #[tokio::test]
    async fn journal_skips_removed_proxies_and_stamps_only_live_rows() {
        let (_dir, pool) = temp_pool().await;
        let live = insert_proxy(&pool, "fp-live", "vless", "alive", true).await;
        let removed = insert_proxy(&pool, "fp-removed", "vless", "removed", true).await;

        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: removed,
                checked_at: 100,
                ok: true,
                latency_ms: Some(42),
                error: None,
                probe_kind: T2_KIND,
            },
        )
        .await
        .unwrap();
        let (rows, stamp): (i64, Option<i64>) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM probe_results WHERE proxy_id = ?), last_t2_checked_at
             FROM proxies WHERE id = ?",
        )
        .bind(removed)
        .bind(removed)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(rows, 0, "a removed proxy must not gain a journal row");
        assert_eq!(stamp, None, "its T2 recency stamp must not move");

        let written = insert_many(
            &pool,
            &[
                ProbeResultEntry {
                    proxy_id: removed,
                    checked_at: 200,
                    ok: false,
                    latency_ms: None,
                    error: Some("late"),
                    probe_kind: T2_KIND,
                },
                ProbeResultEntry {
                    proxy_id: live,
                    checked_at: 300,
                    ok: true,
                    latency_ms: Some(9),
                    error: None,
                    probe_kind: T2_KIND,
                },
            ],
        )
        .await
        .unwrap();
        assert_eq!(written, 1, "only the live row is inserted");
        let (removed_rows, live_rows, removed_stamp, live_stamp): (
            i64,
            i64,
            Option<i64>,
            Option<i64>,
        ) = sqlx::query_as(
            "SELECT
                 (SELECT COUNT(*) FROM probe_results WHERE proxy_id = ?),
                 (SELECT COUNT(*) FROM probe_results WHERE proxy_id = ?),
                 (SELECT last_t2_checked_at FROM proxies WHERE id = ?),
                 (SELECT last_t2_checked_at FROM proxies WHERE id = ?)",
        )
        .bind(removed)
        .bind(live)
        .bind(removed)
        .bind(live)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(removed_rows, 0);
        assert_eq!(live_rows, 1);
        assert_eq!(removed_stamp, None);
        assert_eq!(live_stamp, Some(300));
    }

    /// The bounded settled-queue purge removes only rows of proxies that
    /// already left `unknown`, one batch at a time; the `unknown` request
    /// survives.
    #[tokio::test]
    async fn settled_queue_purge_batch_is_bounded_and_spares_unknown() {
        let (_dir, pool) = temp_pool().await;
        let unknown = insert_proxy(&pool, "fp-q-unknown", "vless", "unknown", true).await;
        let removed = insert_proxy(&pool, "fp-q-removed", "vless", "removed", true).await;
        let quarantine = insert_proxy(&pool, "fp-q-quarantine", "vless", "quarantine", true).await;
        for (id, at) in [(unknown, 1_i64), (removed, 2_i64), (quarantine, 3_i64)] {
            sqlx::query("INSERT INTO probe_requests (proxy_id, requested_at) VALUES (?, ?)")
                .bind(id)
                .bind(at)
                .execute(&pool)
                .await
                .unwrap();
        }

        assert_eq!(purge_settled_checks_batch(&pool, 1).await.unwrap(), 1);
        assert_eq!(purge_settled_checks_batch(&pool, 1).await.unwrap(), 1);
        assert_eq!(purge_settled_checks_batch(&pool, 1).await.unwrap(), 0);

        let left: Vec<i64> =
            sqlx::query_scalar("SELECT proxy_id FROM probe_requests ORDER BY proxy_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(left, vec![unknown], "only the unknown request remains");
    }

    /// The retention purge runs in bounded batches, so a journal larger
    /// than one batch is swept completely and the lock is released
    /// between the batches.
    #[tokio::test]
    async fn the_retention_purge_sweeps_more_than_one_batch() {
        let (_dir, pool) = temp_pool().await;
        let id = insert_proxy(&pool, "fp-purge", "vless", "alive", true).await;

        let expired = PURGE_BATCH_SIZE + 1;
        let mut entries: Vec<ProbeResultEntry<'_>> = Vec::with_capacity(expired as usize + 1);
        for _ in 0..expired {
            entries.push(ProbeResultEntry {
                proxy_id: id,
                checked_at: 1000,
                ok: true,
                latency_ms: None,
                error: None,
                probe_kind: "tcp",
            });
        }
        // One fresh row survives the sweep
        entries.push(ProbeResultEntry {
            proxy_id: id,
            checked_at: 2000,
            ok: true,
            latency_ms: None,
            error: None,
            probe_kind: "tcp",
        });
        insert_many(&pool, &entries).await.unwrap();

        assert_eq!(purge_before(&pool, 1500).await.unwrap(), expired as u64);
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM probe_results")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn last_failed_kind_returns_the_newest_failure() {
        let (_dir, pool) = temp_pool().await;
        let id = insert_proxy(&pool, "fp-kind", "vless", "alive", true).await;

        assert_eq!(last_failed_kind(&pool, id).await.unwrap(), None);

        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 1000,
                ok: false,
                latency_ms: None,
                error: Some("timeout"),
                probe_kind: "tcp",
            },
        )
        .await
        .unwrap();
        // A success in between does not hide the failure
        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 1100,
                ok: true,
                latency_ms: Some(30),
                error: None,
                probe_kind: "tcp",
            },
        )
        .await
        .unwrap();
        assert_eq!(
            last_failed_kind(&pool, id).await.unwrap().as_deref(),
            Some("tcp")
        );

        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 2000,
                ok: false,
                latency_ms: None,
                error: Some("invalid credential"),
                probe_kind: "t2",
            },
        )
        .await
        .unwrap();
        assert_eq!(
            last_failed_kind(&pool, id).await.unwrap().as_deref(),
            Some("t2")
        );
        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 3000,
                ok: false,
                latency_ms: None,
                error: Some("timeout"),
                probe_kind: "tls",
            },
        )
        .await
        .unwrap();
        assert_eq!(
            last_failed_kind(&pool, id).await.unwrap().as_deref(),
            Some("tls")
        );
    }

    #[tokio::test]
    async fn recent_for_proxy_returns_the_newest_attempts_capped() {
        let (_dir, pool) = temp_pool().await;
        let id = insert_proxy(&pool, "fp-history", "vless", "alive", true).await;
        for (at, ok, latency, error, kind) in [
            (1000, false, None, Some("timeout"), "tcp"),
            (1100, true, Some(30), None, "tcp"),
            (1200, false, None, Some("invalid credential"), "t2"),
        ] {
            insert(
                &pool,
                &ProbeResultEntry {
                    proxy_id: id,
                    checked_at: at,
                    ok,
                    latency_ms: latency,
                    error,
                    probe_kind: kind,
                },
            )
            .await
            .unwrap();
        }

        let rows = recent_for_proxy(&pool, id, 2).await.unwrap();
        assert_eq!(rows.len(), 2, "the cap holds");
        assert_eq!(rows[0].checked_at, 1200);
        assert_eq!(rows[0].probe_kind, "t2");
        assert_eq!(rows[0].error.as_deref(), Some("invalid credential"));
        assert_eq!(rows[0].ok, 0);
        assert_eq!(rows[1].checked_at, 1100);
        assert_eq!(rows[1].latency_ms, Some(30));

        let rows = recent_for_proxy(&pool, id, 20).await.unwrap();
        assert_eq!(
            rows.iter().map(|r| r.checked_at).collect::<Vec<_>>(),
            vec![1200, 1100, 1000]
        );

        let other = insert_proxy(&pool, "fp-history-2", "vless", "alive", true).await;
        assert!(recent_for_proxy(&pool, other, 20).await.unwrap().is_empty());
    }

    /// Two failures journaled in the same second (the T1 sample and the T2
    /// batch of one cycle both run on `alive` proxies) must resolve to the
    /// newest *inserted* row, not to an arbitrary one of the two.
    #[tokio::test]
    async fn last_failed_kind_breaks_same_second_ties_by_insertion_order() {
        let (_dir, pool) = temp_pool().await;

        let first = insert_proxy(&pool, "fp-tie1", "vless", "alive", true).await;
        for (kind, error) in [("tcp", "timeout"), ("t2", "invalid credential")] {
            insert(
                &pool,
                &ProbeResultEntry {
                    proxy_id: first,
                    checked_at: 2000,
                    ok: false,
                    latency_ms: None,
                    error: Some(error),
                    probe_kind: kind,
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(
            last_failed_kind(&pool, first).await.unwrap().as_deref(),
            Some("t2")
        );

        // The mirror order resolves to tcp: the tie-break is insertion
        // order (id DESC), not the probe_kind's own sort order
        let second = insert_proxy(&pool, "fp-tie2", "vless", "alive", true).await;
        for (kind, error) in [("t2", "invalid credential"), ("tcp", "timeout")] {
            insert(
                &pool,
                &ProbeResultEntry {
                    proxy_id: second,
                    checked_at: 2000,
                    ok: false,
                    latency_ms: None,
                    error: Some(error),
                    probe_kind: kind,
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(
            last_failed_kind(&pool, second).await.unwrap().as_deref(),
            Some("tcp")
        );
    }

    #[tokio::test]
    async fn top_failure_reasons_groups_by_error_and_orders_by_hits() {
        let (_dir, pool) = temp_pool().await;
        let id = insert_proxy(&pool, "fp-fail", "vless", "alive", false).await;

        // Five distinct failure reasons with hit counts 3, 5, 1 plus one
        // NULL (which must be excluded) and one row outside the window
        let cases: &[(i64, Option<&str>)] = &[
            (100, Some("timeout")),
            (110, Some("timeout")),
            (120, Some("timeout")),
            (200, Some("tls handshake failed")),
            (210, Some("tls handshake failed")),
            (220, Some("tls handshake failed")),
            (230, Some("tls handshake failed")),
            (240, Some("tls handshake failed")),
            (300, Some("reset by peer")),
            // Outside the window:
            (50, Some("timeout")),
            // Excluded (NULL reason):
            (400, None),
        ];
        for (ts, err) in cases {
            insert(
                &pool,
                &ProbeResultEntry {
                    proxy_id: id,
                    checked_at: *ts,
                    ok: false,
                    latency_ms: None,
                    error: *err,
                    probe_kind: "tcp",
                },
            )
            .await
            .unwrap();
        }

        // Ordered by hits desc, then by reason text asc (deterministic
        // tie-break)
        let top = top_failure_reasons(&pool, 100, 10).await.unwrap();
        assert_eq!(
            top,
            vec![
                ("tls handshake failed".to_string(), 5),
                ("timeout".to_string(), 3),
                ("reset by peer".to_string(), 1),
            ]
        );

        // The limit truncates the result regardless of hit counts
        let top2 = top_failure_reasons(&pool, 100, 2).await.unwrap();
        assert_eq!(top2.len(), 2);
        assert_eq!(top2[0].0, "tls handshake failed");
        assert_eq!(top2[1].0, "timeout");

        let empty = top_failure_reasons(&pool, 9_999_999, 10).await.unwrap();
        assert!(empty.is_empty());

        // Successful probes do not contribute (their `error` column is NULL)
        insert(
            &pool,
            &ProbeResultEntry {
                proxy_id: id,
                checked_at: 500,
                ok: true,
                latency_ms: Some(20),
                error: None,
                probe_kind: "tcp",
            },
        )
        .await
        .unwrap();
        let after_success = top_failure_reasons(&pool, 100, 10).await.unwrap();
        assert_eq!(after_success.len(), 3);
    }

    /// Minimal proxies fixture: rows are linked to a source unless
    /// `unlinked` is true (the link's FK needs the source row to exist).
    async fn insert_proxy(
        pool: &DbPool,
        fingerprint: &str,
        scheme: &str,
        status: &str,
        linked: bool,
    ) -> i64 {
        sqlx::query(
            "INSERT OR IGNORE INTO sources (id, name, url, enabled, cache_ttl_seconds, created_at, updated_at)
             VALUES ('srcA0000000', 's', 'https://example.com', 1, 3600, 1, 1)",
        )
        .execute(pool)
        .await
        .unwrap();
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, created_at, updated_at)
             VALUES (?, ?, 'n', 'h', 443, 'c', ?, 1, 1) RETURNING id",
        )
        .bind(fingerprint)
        .bind(scheme)
        .bind(status)
        .fetch_one(pool)
        .await
        .unwrap();
        if linked {
            sqlx::query("INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, 'srcA0000000', 1)")
                .bind(id)
                .execute(pool)
                .await
                .unwrap();
        }
        id
    }

    #[tokio::test]
    async fn queue_round_trip_filters_and_prioritizes_newest() {
        let (_dir, pool) = temp_pool().await;
        let trojan = insert_proxy(&pool, "fp-t1", "trojan", "unknown", true).await;
        let vless_old = insert_proxy(&pool, "fp-t2", "vless", "unknown", true).await;
        let tuic = insert_proxy(&pool, "fp-t3", "tuic", "unknown", true).await;
        let alive = insert_proxy(&pool, "fp-t4", "trojan", "alive", true).await;
        let unlinked = insert_proxy(&pool, "fp-t5", "trojan", "unknown", false).await;

        // Older request first, then a fresher one; unprobeable/alive limits
        enqueue_checks(&pool, &[vless_old, tuic, alive, unlinked], 10, 1000)
            .await
            .unwrap();
        enqueue_checks(&pool, &[trojan], 10, 2000).await.unwrap();

        // Re-enqueueing an already queued id does not duplicate the row;
        // the upsert refreshes its `requested_at` (and counts as one
        // enqueued id)
        assert_eq!(enqueue_checks(&pool, &[trojan], 10, 3000).await.unwrap(), 1);
        let (requested_at,): (i64,) =
            sqlx::query_as("SELECT requested_at FROM probe_requests WHERE proxy_id = ?")
                .bind(trojan)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(requested_at, 3000, "the re-enqueue refreshed the stamp");

        // A row without a source link is not queued at all: no T1 lane
        // would ever drain it, so the request would be dead weight
        let (queued_for_unlinked,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM probe_requests WHERE proxy_id = ?")
                .bind(unlinked)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(queued_for_unlinked, 0);

        let drained = select_queued_checks(&pool, 10).await.unwrap();
        let drained_ids: Vec<i64> = drained.iter().map(|c| c.id).collect();
        assert_eq!(drained_ids, vec![trojan, vless_old]);

        let one = select_queued_checks(&pool, 1).await.unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].id, trojan);

        assert_eq!(claim_checks(&pool, &drained_ids).await.unwrap(), 2);
        let left = select_queued_checks(&pool, 10).await.unwrap();
        assert!(left.is_empty());
    }

    /// Re-enqueueing an already queued id raises its priority: the
    /// upsert refreshes `requested_at`, and the drain (newest first)
    /// moves the row back to the head.
    #[tokio::test]
    async fn re_enqueueing_bumps_the_queue_priority() {
        let (_dir, pool) = temp_pool().await;
        let old = insert_proxy(&pool, "fp-bump-old", "trojan", "unknown", true).await;
        let fresh = insert_proxy(&pool, "fp-bump-new", "trojan", "unknown", true).await;

        enqueue_checks(&pool, &[old], 10, 1_000).await.unwrap();
        enqueue_checks(&pool, &[fresh], 10, 2_000).await.unwrap();
        let drain = || async {
            let drained: Vec<i64> = select_queued_checks(&pool, 10)
                .await
                .unwrap()
                .iter()
                .map(|c| c.id)
                .collect();
            drained
        };
        assert_eq!(drain().await, vec![fresh, old]);

        assert_eq!(enqueue_checks(&pool, &[old], 10, 3_000).await.unwrap(), 1);
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM probe_requests")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 2, "re-enqueueing must not duplicate");
        assert_eq!(drain().await, vec![old, fresh]);
    }

    /// The priority lane carries the T2 suppression flag too: migration
    /// 0007 puts a proxy under a T2 block "until the next successful T2",
    /// and the T2 recency selector is the only way back. Without the
    /// guard a queued row would leave the block on the next plain TCP
    /// success.
    #[tokio::test]
    async fn queue_drain_skips_rows_under_a_t2_block() {
        let (_dir, pool) = temp_pool().await;
        let free = insert_proxy(&pool, "fp-free", "trojan", "unknown", true).await;
        let blocked = insert_proxy(&pool, "fp-blocked", "trojan", "unknown", true).await;
        sqlx::query("UPDATE proxies SET last_t2_failed_at = 1_000 WHERE id = ?")
            .bind(blocked)
            .execute(&pool)
            .await
            .unwrap();

        enqueue_checks(&pool, &[free, blocked], 10, 2_000)
            .await
            .unwrap();
        let drained: Vec<i64> = select_queued_checks(&pool, 10)
            .await
            .unwrap()
            .iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(drained, vec![free], "the T2-blocked row stays in the queue");
    }

    /// The queue's own contract is "the newest ids win within the limit"
    /// (the daemon drains it newest-first), so that must hold across the
    /// 500-id chunk boundary too: a bulk revival population (1200 rows)
    /// handed over with a small limit must still enqueue the highest ids.
    #[tokio::test]
    async fn enqueue_prefers_the_newest_ids_across_chunk_boundaries() {
        let (_dir, pool) = temp_pool().await;
        sqlx::query(
            "INSERT OR IGNORE INTO sources (id, name, url, enabled, cache_ttl_seconds, created_at, updated_at)
             VALUES ('srcA0000000', 's', 'https://example.com', 1, 3600, 1, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        // 1200 linked, `unknown`, T1-probeable candidates in one statement
        // (a per-row helper would dominate the runtime of the test)
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1200)
             INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, created_at, updated_at)
             SELECT 'fp-bulk-' || x, 'trojan', 'n', 'h', 443, 'c', 'unknown', 1, 1 FROM cnt",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at)
             SELECT id, 'srcA0000000', 1 FROM proxies",
        )
        .execute(&pool)
        .await
        .unwrap();

        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM proxies ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(ids.len(), 1200);

        assert_eq!(enqueue_checks(&pool, &ids, 50, 1_000).await.unwrap(), 50);
        let queued: Vec<i64> =
            sqlx::query_scalar("SELECT proxy_id FROM probe_requests ORDER BY proxy_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            queued,
            ids[ids.len() - 50..].to_vec(),
            "the limit must be spent on the highest ids, not on the first chunk"
        );
    }

    /// The caller's limit holds across the chunking: enqueueing 600 of
    /// 1200 candidates fills the first 500-id chunk and spends the
    /// remaining 100 on the second one, so the queue holds exactly the
    /// 600 highest ids.
    #[tokio::test]
    async fn enqueue_spends_the_limit_across_both_chunks() {
        let (_dir, pool) = temp_pool().await;
        sqlx::query(
            "INSERT OR IGNORE INTO sources (id, name, url, enabled, cache_ttl_seconds, created_at, updated_at)
             VALUES ('srcA0000000', 's', 'https://example.com', 1, 3600, 1, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        // 1200 linked, `unknown`, T1-probeable candidates in one statement
        // (a per-row helper would dominate the runtime of the test)
        sqlx::query(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1200)
             INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, created_at, updated_at)
             SELECT 'fp-wide-' || x, 'trojan', 'n', 'h', 443, 'c', 'unknown', 1, 1 FROM cnt",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at)
             SELECT id, 'srcA0000000', 1 FROM proxies",
        )
        .execute(&pool)
        .await
        .unwrap();

        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM proxies ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(ids.len(), 1200);

        assert_eq!(enqueue_checks(&pool, &ids, 600, 1_000).await.unwrap(), 600);
        let queued: Vec<i64> =
            sqlx::query_scalar("SELECT proxy_id FROM probe_requests ORDER BY proxy_id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(queued.len(), 600);
        assert_eq!(
            queued,
            ids[ids.len() - 600..].to_vec(),
            "the 600 highest ids are queued: 500 from the first chunk, 100 from the second"
        );
        // The second chunk's share is exactly the band just below the
        // first chunk's lowest id: the limit was spent there, not restarted
        assert_eq!(
            queued.iter().take(100).copied().collect::<Vec<_>>(),
            ids[600..700].to_vec()
        );
    }

    #[tokio::test]
    async fn queue_purge_drops_settled_and_stale() {
        let (_dir, pool) = temp_pool().await;
        let fresh_unknown = insert_proxy(&pool, "fp-p1", "trojan", "unknown", true).await;
        let now_alive = insert_proxy(&pool, "fp-p2", "trojan", "unknown", true).await;
        enqueue_checks(&pool, &[fresh_unknown, now_alive], 10, 1000)
            .await
            .unwrap();
        sqlx::query("UPDATE proxies SET status = 'alive' WHERE id = ?")
            .bind(now_alive)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(purge_settled_checks(&pool).await.unwrap(), 1);
        let left = select_queued_checks(&pool, 10).await.unwrap();
        assert_eq!(
            left.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![fresh_unknown]
        );

        assert_eq!(purge_requests_before(&pool, 2000).await.unwrap(), 1);
        assert!(select_queued_checks(&pool, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn queue_cascade_on_proxy_delete() {
        let (_dir, pool) = temp_pool().await;
        let id = insert_proxy(&pool, "fp-p3", "trojan", "unknown", true).await;
        enqueue_checks(&pool, &[id], 10, 1000).await.unwrap();
        sqlx::query("DELETE FROM proxies WHERE id = ?")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(select_queued_checks(&pool, 10).await.unwrap().is_empty());
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM probe_requests")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    /// Only a real verdict counts as an earlier T2 failure, and only one
    /// older than the batch that asks: the batch journals its own `t2`
    /// rows while the checks run, so a lookup that ignored the bound
    /// would call every row of the batch a repeat offender.
    #[tokio::test]
    async fn earlier_t2_failures_are_found_only_below_the_bound() {
        let (_dir, pool) = temp_pool().await;
        let repeat = insert_proxy(&pool, "fp-r1", "vless", "alive", true).await;
        let unverified = insert_proxy(&pool, "fp-r2", "vless", "alive", true).await;
        let succeeded = insert_proxy(&pool, "fp-r3", "vless", "alive", true).await;
        let fresh = insert_proxy(&pool, "fp-r4", "vless", "alive", true).await;

        for (id, checked_at, ok, kind) in [
            (repeat, 1000, false, T2_KIND),
            // The batch's own failure, at the bound: not an earlier verdict
            (repeat, 2000, false, T2_KIND),
            // No verdict was ever produced for this row
            (unverified, 1000, false, T2_UNVERIFIED_KIND),
            (succeeded, 1000, true, T2_KIND),
            // A T1 failure is not a tunnel verdict
            (fresh, 1000, false, "tcp"),
        ] {
            sqlx::query(
                "INSERT INTO probe_results (proxy_id, checked_at, ok, probe_kind)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(id)
            .bind(checked_at)
            .bind(ok)
            .bind(kind)
            .execute(&pool)
            .await
            .unwrap();
        }

        let ids = [repeat, unverified, succeeded, fresh];
        let mut found = ids_with_t2_failure_before(&pool, &ids, 2000).await.unwrap();
        found.sort_unstable();
        assert_eq!(found, vec![repeat]);
        assert!(
            ids_with_t2_failure_before(&pool, &[], 2000)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
