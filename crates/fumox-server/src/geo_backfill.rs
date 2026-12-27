//! Backfill of the `proxies.geo_*` columns.
//!
//! Ingestion resolves geo facts for every proxy it upserts, but a row can
//! still end up without them: it predates a geo database (or the server
//! ran with `[geo].enabled = false`), or its host lookup failed once and
//! the stamp came back partial. This module walks such rows, oldest id
//! first, resolves each host and stores what came back. The criterion is
//! per fact (see [`proxies::list_missing_geo`]), so a row holding a
//! country but no ASN gets another chance, and a fact no loaded database
//! can answer is never asked for.
//!
//! Lookups run with the same bounded concurrency as the ingest path, the
//! pass bounded by a wall-clock budget. A row whose lookup failed is
//! marked and the next passes leave it alone until the retry window
//! ([`proxies::GEO_RETRY_WINDOW_SECS`]) passed: a host no database knows
//! must not take the budget away from rows that were never tried. Rows
//! the budget did not reach stay missing and are retried by the next pass
//! (the startup one ([`backfill_missing_geo_within_budget`]) and the
//! periodic one the scheduler runs).

use fumox_core::db::DbPool;
use fumox_core::geo::{GEO_LOOKUP_CONCURRENCY, GeoFactMask, GeoInfo, GeoResolver};
use fumox_core::repo::proxies::{self, GeoStamp};
use std::sync::Arc;
use std::time::Duration;

/// How many rows to pull from the database per pass.
const BATCH: i64 = 500;

/// Fill geo facts for every proxy row that has none, bounded by `budget`
/// (pass `config.geo.startup_download_budget()`). Never blocks startup:
/// call sites spawn it as a background task.
pub async fn backfill_missing_geo_within_budget(
    pool: DbPool,
    geo: Arc<GeoResolver>,
    budget: Duration,
) {
    if !geo.is_active() {
        tracing::debug!("geo resolver inactive, skipping geo backfill");
        return;
    }
    backfill_pass(geo.as_ref(), &pool, geo.fact_mask(), budget).await;
}

/// [`backfill_missing_geo_within_budget`] around any [`GeoLookup`] with an
/// explicit fact mask: the shared tail of the pass (the walk, the
/// remaining count, the summary). The tests drive it with fake resolvers,
/// so the lookup shape and the second-pass no-op are observable without a
/// MaxMind database on the machine.
async fn backfill_pass<G: GeoLookup>(geo: &G, pool: &DbPool, mask: GeoFactMask, budget: Duration) {
    let started = std::time::Instant::now();
    let updated = run_backfill(geo, pool, budget, mask).await;
    let remaining = count_remaining(pool, mask).await;
    log_pass_summary(started, updated, remaining);
}

/// How many rows still miss a fact this pass could fill, or `None` when
/// even the count failed (already logged).
async fn count_remaining(pool: &DbPool, mask: GeoFactMask) -> Option<i64> {
    match proxies::count_missing_geo(pool, mask).await {
        Ok(count) => Some(count),
        Err(err) => {
            tracing::warn!(error = %err, "geo backfill: cannot count remaining rows");
            None
        }
    }
}

/// The pass summary. Rows the resolver could not answer (or the budget
/// did not reach) stay missing; the summary names how many, so a
/// directory without a usable database is visible.
fn log_pass_summary(started: std::time::Instant, updated: usize, remaining: Option<i64>) {
    if updated > 0 || remaining != Some(0) {
        tracing::info!(
            updated,
            remaining = ?remaining,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "geo backfill pass finished"
        );
    } else {
        tracing::debug!("geo backfill: nothing to fill");
    }
}

/// The one [`GeoResolver`] call the backfill makes. The real resolver
/// implements it as-is; the seam exists so the lookup *shape* (concurrent,
/// capped, budget-bounded, id-ordered) is observable in tests without a
/// MaxMind database, like the seam ingest resolves its stamps through.
trait GeoLookup {
    /// Resolve one host, `None` when nothing is known about it.
    fn resolve_host(
        &self,
        host: &str,
    ) -> impl std::future::Future<Output = Option<Arc<GeoInfo>>> + Send;
}

impl GeoLookup for GeoResolver {
    fn resolve_host(
        &self,
        host: &str,
    ) -> impl std::future::Future<Output = Option<Arc<GeoInfo>>> + Send {
        self.resolve(host)
    }
}

/// Walk every row missing a fact this installation can still fill, oldest
/// id first: at most [`GEO_LOOKUP_CONCURRENCY`] lookups in flight, no
/// lookups once `budget` has elapsed. Returns how many rows it filled.
///
/// A row whose lookup failed is marked (see [`proxies::mark_geo_attempt`])
/// and left out of the next passes until the retry window passed: a
/// hopeless host must not take the budget away from the rows that were
/// never tried.
async fn run_backfill<G: GeoLookup>(
    geo: &G,
    pool: &DbPool,
    budget: Duration,
    mask: GeoFactMask,
) -> usize {
    let deadline = std::time::Instant::now() + budget;
    let mut cursor = 0i64;
    let mut updated = 0usize;
    loop {
        if std::time::Instant::now() >= deadline {
            warn_budget_elapsed(budget, updated);
            break;
        }
        // Both dead ends below are logged where they happen; the walk just
        // ends, the next pass retries what is left
        let Some(page) = fetch_page(pool, cursor, mask).await else {
            break;
        };
        let stamps = resolve_page(geo, &page.rows, deadline).await;
        let Some(tx) = open_batch_tx(pool).await else {
            break;
        };
        updated += commit_batch(tx, &page.rows, &stamps, &mut cursor).await;
        if !page.has_more {
            break;
        }
    }
    updated
}

/// The budget ran out mid-walk: name it, so a backlog bigger than the
/// budget is visible instead of a pass that silently ends early.
fn warn_budget_elapsed(budget: Duration, updated: usize) {
    tracing::warn!(
        budget_secs = budget.as_secs(),
        updated,
        "geo backfill: budget elapsed before every row missing a fact was \
         examined; the rest stay missing and are retried by the next pass"
    );
}

/// One page of the walk: the rows to resolve and whether the table
/// continues past them.
struct Page {
    /// `(id, host)` pairs, oldest id first, at most [`BATCH`] of them.
    rows: Vec<(i64, String)>,
    /// The listing returned a row beyond the page, so the walk continues
    /// from the last id the page holds.
    has_more: bool,
}

/// The next page of the walk, or `None` when it is over: the listing
/// failed (already logged) or there is nothing more to fill.
async fn fetch_page(pool: &DbPool, cursor: i64, mask: GeoFactMask) -> Option<Page> {
    // One row over the batch size: a short page no longer means "the
    // table is exhausted", the retry window can leave holes in it
    let mut rows = match proxies::list_missing_geo(pool, cursor, BATCH + 1, mask, now()).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(error = %err, "geo backfill: cannot list rows");
            return None;
        }
    };
    if rows.is_empty() {
        return None;
    }
    let has_more = rows.len() as i64 > BATCH;
    rows.truncate(BATCH as usize);
    Some(Page { rows, has_more })
}

/// Resolve every host of a page, oldest id first: at most
/// [`GEO_LOOKUP_CONCURRENCY`] lookups in flight, and once `deadline` has
/// elapsed the queued lookups short-circuit to [`Lookup::Skipped`] instead
/// of piling onto the resolver.
async fn resolve_page<G: GeoLookup>(
    geo: &G,
    rows: &[(i64, String)],
    deadline: std::time::Instant,
) -> Vec<Lookup> {
    use futures_util::StreamExt;
    // `buffered` (not `buffer_unordered`) keeps the id order the
    // cursor pagination walks, holding at most `GEO_LOOKUP_CONCURRENCY`
    // lookups in flight
    futures_util::stream::iter(
        rows.iter()
            .map(|(_, host)| async move {
                if std::time::Instant::now() >= deadline {
                    return Lookup::Skipped;
                }
                match geo.resolve_host(host).await {
                    None => Lookup::NoFacts,
                    Some(info) => {
                        let stamp = GeoStamp::from_info(&info);
                        if stamp.is_empty() {
                            Lookup::NoFacts
                        } else {
                            Lookup::Facts(stamp)
                        }
                    }
                }
            })
            .collect::<Vec<_>>(),
    )
    .buffered(GEO_LOOKUP_CONCURRENCY)
    .collect::<Vec<_>>()
    .await
}

/// Open the transaction a page commits through: the fact updates of a
/// batch land together or not at all, so a concurrent reader never sees
/// half of a batch's rows filled. `None` when it cannot be opened (already
/// logged); the walk stops and the next pass retries what is left.
async fn open_batch_tx(pool: &DbPool) -> Option<sqlx::Transaction<'static, sqlx::Sqlite>> {
    match pool.begin().await {
        Ok(tx) => Some(tx),
        Err(err) => {
            tracing::warn!(error = %err, "geo backfill: cannot open the batch transaction");
            None
        }
    }
}

/// Apply the resolved stamps of a page and commit the transaction.
/// Returns how many rows it filled and advances `cursor` past the last id
/// the page held.
async fn commit_batch(
    mut tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    rows: &[(i64, String)],
    stamps: &[Lookup],
    cursor: &mut i64,
) -> usize {
    let mut updated = 0usize;
    for ((id, _), stamp) in rows.iter().zip(stamps) {
        *cursor = (*id).max(*cursor);
        if apply_lookup(&mut tx, *id, stamp).await {
            updated += 1;
        }
    }
    if let Err(err) = tx.commit().await {
        tracing::warn!(error = %err, "geo backfill: cannot commit the batch");
    }
    updated
}

/// Write one row's outcome through the batch transaction: `true` when the
/// row left the missing set.
async fn apply_lookup(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    id: i64,
    stamp: &Lookup,
) -> bool {
    match stamp {
        // Past the budget: the row was not looked up, so it is not
        // marked; it stays missing and the next pass tries it
        Lookup::Skipped => false,
        // The resolver answered, but it knows nothing about this
        // address: remember the attempt so the next pass leaves the
        // row alone for a while
        Lookup::NoFacts => {
            if let Err(err) = proxies::mark_geo_attempt_tx(tx, id, now()).await {
                tracing::warn!(proxy = id, error = %err, "geo backfill: cannot record the attempt");
            }
            false
        }
        Lookup::Facts(stamp) => {
            if let Err(err) = proxies::update_geo_tx(tx, id, stamp).await {
                tracing::warn!(proxy = id, error = %err, "geo backfill: update failed");
                false
            } else {
                true
            }
        }
    }
}

/// What one lookup of a batch produced.
enum Lookup {
    /// The budget elapsed before the lookup ran.
    Skipped,
    /// The resolver knows nothing about this address.
    NoFacts,
    /// The resolver produced these facts.
    Facts(GeoStamp),
}

/// The current time in unix seconds, the unit of the stored timestamps.
fn now() -> i64 {
    fumox_core::models::now_ts()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fumox_core::config::{DatabaseConfig, GeoConfig};
    use fumox_core::models::{ProxyEntry, Scheme, Source};
    use fumox_core::repo::proxies::ProxyRow;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn temp_pool() -> DbPool {
        let dir = std::env::temp_dir().join(format!(
            "fumox-geo-backfill-{}",
            fumox_core::models::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = DatabaseConfig {
            path: dir.join("test.db"),
            ..Default::default()
        };
        let pool = fumox_core::db::connect_pool(&cfg).await.unwrap();
        fumox_core::db::migrate(&pool).await.unwrap();
        pool
    }

    fn source(id: &str) -> Source {
        Source::fixture(id, fumox_core::models::now_ts())
    }

    fn entry(host: &str) -> ProxyEntry {
        ProxyEntry {
            scheme: Scheme::Trojan,
            name: format!("n-{host}"),
            host: host.into(),
            port: 443,
            credential: "pw".into(),
            params: Vec::new(),
            raw_path: String::new(),
            raw_line: String::new(),
            canonical: None,
        }
    }

    async fn fetch_row(pool: &DbPool, host: &str) -> ProxyRow {
        sqlx::query_as::<_, ProxyRow>("SELECT * FROM proxies WHERE host = ?")
            .bind(host)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Seed `count` proxy rows with no geo facts, each under its own
    /// source (hosts carry the tag, so pools stay collision-free).
    async fn seed_missing_rows(pool: &DbPool, count: usize, tag: u8) {
        let src = source(&format!("srcBackfillSeed{tag}"));
        fumox_core::repo::sources::create(pool, &src).await.unwrap();
        let entries: Vec<ProxyEntry> = (0..count)
            .map(|i| entry(&format!("198.51.{tag}.{i}")))
            .collect();
        proxies::reconcile_source(
            pool,
            &src.id,
            &entries,
            &[],
            fumox_core::models::now_ts(),
            fumox_core::ingest::IngestPolicy::refresh(true, true),
        )
        .await
        .unwrap();
    }

    /// Shared in-flight stats for the fake resolver.
    #[derive(Default)]
    struct LookupStats {
        in_flight: AtomicUsize,
        peak: AtomicUsize,
    }

    /// Fake resolver standing in for [`GeoResolver`]: records how many
    /// lookups overlapped and takes a fixed real delay per host, so the
    /// lookup *shape* is observable without a MaxMind database, like
    /// ingest's `GeoLookup` seam. It answers every fact the [`BOTH_FACTS`]
    /// mask asks for, so a filled row really leaves the missing set.
    struct FakeGeo {
        delay: Duration,
        stats: Arc<LookupStats>,
    }

    /// Both facts filled: what a complete City + ASN installation sees.
    const BOTH_FACTS: GeoFactMask = GeoFactMask {
        country: true,
        asn: true,
    };

    impl GeoLookup for FakeGeo {
        fn resolve_host(
            &self,
            _host: &str,
        ) -> impl std::future::Future<Output = Option<Arc<GeoInfo>>> + Send {
            let delay = self.delay;
            let stats = Arc::clone(&self.stats);
            async move {
                let now = stats.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                stats.peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                stats.in_flight.fetch_sub(1, Ordering::SeqCst);
                Some(Arc::new(GeoInfo {
                    country_code: Some("US".into()),
                    asn: Some(15169),
                    ..Default::default()
                }))
            }
        }
    }

    /// A resolver that knows the ASN but not the country: the City
    /// database is silent for whole address blocks. The partial stamp must
    /// fill the gap without erasing the country the row already stores.
    struct AsnOnlyFactsGeo;

    impl GeoLookup for AsnOnlyFactsGeo {
        async fn resolve_host(&self, _host: &str) -> Option<Arc<GeoInfo>> {
            Some(Arc::new(GeoInfo {
                asn: Some(15169),
                ..Default::default()
            }))
        }
    }

    /// A resolver that knows nothing: every host stays unknown. It counts
    /// its calls, so a test can see that a marked row is not asked again.
    struct NoFactsGeo {
        calls: AtomicUsize,
    }

    impl GeoLookup for NoFactsGeo {
        fn resolve_host(
            &self,
            _host: &str,
        ) -> impl std::future::Future<Output = Option<Arc<GeoInfo>>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            async { None }
        }
    }

    /// Rows ingested without geo (empty stamp slice, as an inactive resolver
    /// produces) start with NULL columns; the backfill fills them. The fake
    /// resolver stands in for the MaxMind databases, so the test runs on
    /// every machine, not only where a City database is installed.
    #[tokio::test]
    async fn backfill_fills_rows_ingested_without_geo() {
        let pool = temp_pool().await;
        let src = source("srcBackfill01");
        fumox_core::repo::sources::create(&pool, &src)
            .await
            .unwrap();
        let entries = vec![entry("8.8.8.8"), entry("8.8.4.4")];
        proxies::reconcile_source(
            &pool,
            &src.id,
            &entries,
            &[],
            fumox_core::models::now_ts(),
            fumox_core::ingest::IngestPolicy::refresh(true, true),
        )
        .await
        .unwrap();
        assert_eq!(fetch_row(&pool, "8.8.8.8").await.geo_country, None);

        let geo = FakeGeo {
            delay: Duration::ZERO,
            stats: Arc::new(LookupStats::default()),
        };
        backfill_pass(&geo, &pool, BOTH_FACTS, Duration::from_secs(60)).await;

        let first = fetch_row(&pool, "8.8.8.8").await;
        let second = fetch_row(&pool, "8.8.4.4").await;
        assert_eq!(first.geo_country.as_deref(), Some("US"));
        assert!(second.geo_country.is_some());

        // A second run is a no-op: the rows no longer count as missing, and
        // the facts the first pass stored are not touched
        backfill_pass(&geo, &pool, BOTH_FACTS, Duration::from_secs(60)).await;

        assert_eq!(
            fetch_row(&pool, "8.8.8.8").await.geo_country.as_deref(),
            Some("US"),
            "the second pass must not disturb the stored facts"
        );
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            0
        );
    }

    /// A row that carries a country but no ASN counted as filled under the
    /// old all-NULL criterion and was never walked again, so its ASN
    /// stayed NULL for good. It must get a second chance.
    ///
    /// The resolver answers with the ASN only: the stamp is partial, and it
    /// must fill the gap without erasing the country the row already
    /// stores.
    #[tokio::test]
    async fn backfill_fills_the_asn_of_a_row_that_already_has_a_country() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 1, 3).await;
        let row = fetch_row(&pool, "198.51.3.0").await;
        proxies::update_geo(
            &pool,
            row.id,
            &GeoStamp {
                country: Some("US".into()),
                city: None,
                asn: None,
            },
        )
        .await
        .unwrap();
        assert!(fetch_row(&pool, "198.51.3.0").await.geo_asn.is_none());

        let updated =
            run_backfill(&AsnOnlyFactsGeo, &pool, Duration::from_secs(60), BOTH_FACTS).await;

        assert_eq!(updated, 1);
        let filled = fetch_row(&pool, "198.51.3.0").await;
        assert_eq!(filled.geo_asn.as_deref(), Some("AS15169"));
        assert_eq!(
            filled.geo_country.as_deref(),
            Some("US"),
            "a partial stamp must not erase the stored country"
        );
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            0
        );
    }

    /// A fact no loaded database could answer is not chased: an ASN-only
    /// install must not re-walk the table over a column nothing will fill.
    #[tokio::test]
    async fn a_fact_no_database_can_answer_is_not_walked() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 1, 4).await;
        let asn_only = GeoFactMask {
            country: false,
            asn: true,
        };

        let updated =
            run_backfill(&AsnOnlyFactsGeo, &pool, Duration::from_secs(60), asn_only).await;

        assert_eq!(updated, 1);
        let row = fetch_row(&pool, "198.51.4.0").await;
        assert_eq!(row.geo_asn.as_deref(), Some("AS15169"));
        assert_eq!(row.geo_country, None);
        assert_eq!(
            proxies::count_missing_geo(&pool, asn_only).await.unwrap(),
            0,
            "the installation is complete as far as it can be"
        );
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            1,
            "an installation that could also resolve the country would still see it"
        );
    }

    /// Without a database the backfill is a no-op that must not touch rows.
    #[tokio::test]
    async fn backfill_without_resolver_is_noop() {
        let pool = temp_pool().await;
        let src = source("srcBackfill02");
        fumox_core::repo::sources::create(&pool, &src)
            .await
            .unwrap();
        let entries = vec![entry("8.8.8.8")];
        proxies::reconcile_source(
            &pool,
            &src.id,
            &entries,
            &[],
            fumox_core::models::now_ts(),
            fumox_core::ingest::IngestPolicy::refresh(true, true),
        )
        .await
        .unwrap();
        let inactive = Arc::new(GeoResolver::new(&GeoConfig {
            enabled: false,
            ..Default::default()
        }));
        backfill_missing_geo_within_budget(pool.clone(), inactive, Duration::from_secs(60)).await;
        assert_eq!(fetch_row(&pool, "8.8.8.8").await.geo_country, None);
    }

    /// The backfill resolves a batch's hosts concurrently, capped at
    /// `GEO_LOOKUP_CONCURRENCY` in flight (the same shape ingest uses),
    /// not one sequential await per row.
    #[tokio::test]
    async fn backfill_resolves_batch_with_capped_concurrency() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 100, 1).await;
        let stats = Arc::new(LookupStats::default());
        let geo = FakeGeo {
            delay: Duration::from_millis(5),
            stats: Arc::clone(&stats),
        };

        let updated = run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS).await;

        assert_eq!(updated, 100);
        let peak = stats.peak.load(Ordering::SeqCst);
        assert!(peak > 1, "lookups must overlap, peak was {peak}");
        assert!(
            peak <= GEO_LOOKUP_CONCURRENCY,
            "peak {peak} exceeded the cap"
        );
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            0
        );
    }

    /// The startup budget stops the pass: rows the budget did not reach
    /// stay NULL (retried next start) instead of stretching the pass into
    /// an unbounded lookup grind.
    #[tokio::test]
    async fn backfill_stops_issuing_lookups_once_budget_elapses() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 400, 2).await;
        let stats = Arc::new(LookupStats::default());
        let geo = FakeGeo {
            delay: Duration::from_millis(50),
            stats: Arc::clone(&stats),
        };

        let started = std::time::Instant::now();
        let updated = run_backfill(&geo, &pool, Duration::from_millis(300), BOTH_FACTS).await;
        let elapsed = started.elapsed();

        // Every fake lookup takes ≥50 ms and at most 32 run at once, so
        // the 300 ms budget can complete at most 32 × (300 / 50 + 1) = 224
        // of the 400 rows, no matter how loaded the machine is
        assert!(updated > 0, "the first lookup wave must land in the budget");
        assert!(
            updated < 400,
            "the budget must cut the pass short, updated {updated}"
        );
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            (400 - updated) as i64
        );
        assert!(elapsed < Duration::from_secs(10), "pass ran {elapsed:?}");
    }

    /// A table bigger than one batch is walked to the end: the pagination
    /// must not stop at the first page.
    #[tokio::test]
    async fn a_backfill_walks_a_table_bigger_than_one_batch() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 600, 7).await;
        let geo = FakeGeo {
            delay: Duration::ZERO,
            stats: Arc::new(LookupStats::default()),
        };

        let updated = run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS).await;

        assert_eq!(updated, 600);
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            0,
            "every row must be filled, not only the first batch"
        );
    }

    /// A table of rows nothing can answer must not make the pass spin: it
    /// ends, and the rows it could not fill are marked, so the next pass
    /// leaves them alone instead of taking the budget away from the rows
    /// that were never tried.
    #[tokio::test]
    async fn a_backfill_of_hopeless_rows_terminates_and_marks_them() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 500, 8).await;
        let geo = NoFactsGeo {
            calls: AtomicUsize::new(0),
        };

        let updated = tokio::time::timeout(
            Duration::from_secs(10),
            run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS),
        )
        .await
        .expect("the backfill must not hang");
        assert_eq!(updated, 0);
        assert_eq!(geo.calls.load(Ordering::SeqCst), 500);

        // The second pass leaves the marked rows alone: they do not take
        // the budget away from the fresh rows
        let updated = run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS).await;
        assert_eq!(updated, 0);
        assert_eq!(
            geo.calls.load(Ordering::SeqCst),
            500,
            "a marked row must not be looked up again"
        );

        // The rows are still missing, the count does not hide the backlog
        assert_eq!(
            proxies::count_missing_geo(&pool, BOTH_FACTS).await.unwrap(),
            500
        );
    }

    /// A hopeless row must not take the budget away from a fresh one: the
    /// fresh row is filled even though the hopeless one sits in front of
    /// it.
    #[tokio::test]
    async fn a_hopeless_row_does_not_block_the_rows_behind_it() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 3, 9).await;
        let hopeless = fetch_row(&pool, "198.51.9.0").await;
        proxies::mark_geo_attempt(&pool, hopeless.id, now())
            .await
            .unwrap();

        let geo = FakeGeo {
            delay: Duration::ZERO,
            stats: Arc::new(LookupStats::default()),
        };
        let updated = run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS).await;

        assert_eq!(updated, 2, "the rows behind the marked one must be filled");
        assert!(fetch_row(&pool, "198.51.9.0").await.geo_country.is_none());
        assert_eq!(
            fetch_row(&pool, "198.51.9.1").await.geo_country.as_deref(),
            Some("US")
        );
        assert_eq!(
            fetch_row(&pool, "198.51.9.2").await.geo_country.as_deref(),
            Some("US")
        );
    }

    /// Capture log lines at `max` level and above, the same helper the
    /// server's other log-asserting test modules use.
    fn capture_logs(
        max: tracing::Level,
    ) -> (
        Arc<std::sync::Mutex<Vec<u8>>>,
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

    fn captured_text(captured: &Arc<std::sync::Mutex<Vec<u8>>>) -> String {
        String::from_utf8(captured.lock().unwrap().clone()).unwrap()
    }

    /// The pass summary's "still missing" figure comes from
    /// `count_remaining`: a constant or wrong count would misreport the
    /// backlog (or hide a database that cannot be read).
    #[tokio::test]
    async fn count_remaining_counts_the_rows_the_pass_could_not_fill() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 2, 11).await;

        assert_eq!(count_remaining(&pool, BOTH_FACTS).await, Some(2));

        let geo = FakeGeo {
            delay: Duration::ZERO,
            stats: Arc::new(LookupStats::default()),
        };
        backfill_pass(&geo, &pool, BOTH_FACTS, Duration::from_secs(60)).await;

        assert_eq!(count_remaining(&pool, BOTH_FACTS).await, Some(0));
    }

    /// The retry marker is a real unix timestamp: a constant clock would
    /// make every pass either ignore or honor the retry window forever.
    #[tokio::test]
    async fn a_missed_lookup_is_marked_with_the_current_unix_time() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 1, 12).await;
        let geo = NoFactsGeo {
            calls: AtomicUsize::new(0),
        };

        let before = fumox_core::models::now_ts();
        let updated = run_backfill(&geo, &pool, Duration::from_secs(60), BOTH_FACTS).await;
        let after = fumox_core::models::now_ts();

        assert_eq!(updated, 0);
        let row = fetch_row(&pool, "198.51.12.0").await;
        let marked = row
            .last_geo_attempt_at
            .expect("a missed lookup must be marked");
        assert!(
            marked >= before && marked <= after,
            "the attempt must be stamped with the current time: \
             before={before} marked={marked} after={after}"
        );
    }

    /// Exactly [`BATCH`] rows is the whole table: the one-row-over probe
    /// found nothing past the batch, so the walk ends instead of chasing
    /// another empty page.
    #[tokio::test]
    async fn a_page_holding_exactly_one_batch_is_the_end_of_the_walk() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, BATCH as usize, 13).await;

        let page = fetch_page(&pool, 0, BOTH_FACTS)
            .await
            .expect("the batch is not empty");

        assert_eq!(page.rows.len(), BATCH as usize);
        assert!(
            !page.has_more,
            "a page of exactly BATCH rows had no row past it, so the walk is over"
        );
    }

    /// The pass summary names the unfinished rows: a silent summary hides
    /// a backlog or an unusable database from the operator.
    #[test]
    fn log_pass_summary_reports_the_pass_and_the_nothing_to_fill_case() {
        let started = std::time::Instant::now();
        let (captured, guard) = capture_logs(tracing::Level::DEBUG);
        log_pass_summary(started, 3, Some(5));
        drop(guard);
        let logs = captured_text(&captured);
        assert!(
            logs.contains("geo backfill pass finished"),
            "the summary line must be logged: {logs}"
        );
        assert!(logs.contains("updated=3"), "{logs}");
        assert!(logs.contains("remaining=Some(5)"), "{logs}");

        let (captured, guard) = capture_logs(tracing::Level::DEBUG);
        log_pass_summary(started, 0, Some(0));
        drop(guard);
        let logs = captured_text(&captured);
        assert!(
            logs.contains("geo backfill: nothing to fill"),
            "an idle pass logs at debug: {logs}"
        );
        assert!(!logs.contains("geo backfill pass finished"), "{logs}");
    }

    /// The inactive resolver path says why it skipped: a silent skip hides
    /// a misconfigured geo database, and the resolver check is the guard
    /// the public entry point runs before the walk.
    #[tokio::test]
    async fn backfill_without_resolver_logs_the_skip() {
        let pool = temp_pool().await;
        let inactive = Arc::new(GeoResolver::new(&GeoConfig {
            enabled: false,
            ..Default::default()
        }));
        let (captured, _guard) = capture_logs(tracing::Level::DEBUG);

        backfill_missing_geo_within_budget(pool.clone(), inactive, Duration::from_secs(60)).await;

        let logs = captured_text(&captured);
        assert!(
            logs.contains("geo resolver inactive, skipping geo backfill"),
            "the inactive guard must log the skip: {logs}"
        );
    }

    /// A budget that cuts the pass short warns: a silently truncated pass
    /// looks like a complete walk with a leftover backlog.
    #[tokio::test]
    async fn a_pass_with_no_budget_warns_that_the_budget_elapsed() {
        let pool = temp_pool().await;
        seed_missing_rows(&pool, 1, 14).await;
        let geo = NoFactsGeo {
            calls: AtomicUsize::new(0),
        };
        let (captured, _guard) = capture_logs(tracing::Level::WARN);

        let updated = run_backfill(&geo, &pool, Duration::ZERO, BOTH_FACTS).await;

        assert_eq!(updated, 0);
        assert_eq!(geo.calls.load(Ordering::SeqCst), 0);
        let logs = captured_text(&captured);
        assert!(
            logs.contains("budget elapsed before every row missing a fact"),
            "the budget cut must warn: {logs}"
        );
    }
}
