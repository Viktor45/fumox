//! The probe's database access is restricted: it may change the health
//! status of a proxy, not the subscription content.

use fumox_core::config::DatabaseConfig;
use fumox_core::db;
use fumox_core::tempdir_lite::TempDir;

/// Asserts that the statement is refused by the authorizer (`SQLITE_AUTH`
/// (23), error string "not authorized").
async fn assert_denied(pool: &db::DbPool, sql: &'static str, label: &str) {
    let error = sqlx::query(sql)
        .execute(pool)
        .await
        .expect_err(&format!("{label} must be refused"));
    let message = error.to_string();
    assert!(
        message.contains("not authorized"),
        "{label} must be refused as unauthorized, got: {message}"
    );
}

#[tokio::test]
async fn the_probe_may_change_the_health_status_but_not_the_content() {
    let dir = TempDir::new("content");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };

    // The server's pool owns the content
    let server = db::connect_pool(&cfg).await.unwrap();
    db::migrate(&server).await.unwrap();
    sqlx::query(
        "INSERT INTO sources (id, name, url, created_at, updated_at)
         VALUES ('src1', 'source', 'https://example.com/list', 0, 0)",
    )
    .execute(&server)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO proxies
             (fingerprint, scheme, name, host, port, credential, created_at, updated_at)
         VALUES ('fp1', 'vless', 'node', 'origin.example', 443, 'secret', 0, 0)",
    )
    .execute(&server)
    .await
    .unwrap();

    // The probe's pool shares the file but not the write access
    let probe = db::connect_probe_pool(&cfg).await.unwrap();

    let (host,): (String,) = sqlx::query_as("SELECT host FROM proxies WHERE fingerprint = 'fp1'")
        .fetch_one(&probe)
        .await
        .unwrap();
    assert_eq!(host, "origin.example");

    // The health status is the probe's own
    sqlx::query(
        "UPDATE proxies SET status = 'alive', fail_count = 1, last_checked_at = 5, updated_at = 5
         WHERE fingerprint = 'fp1'",
    )
    .execute(&probe)
    .await
    .expect("the probe owns the health status of a proxy");

    // The subscription content does not belong to the probe
    assert_denied(
        &probe,
        "UPDATE proxies SET host = 'evil.example' WHERE fingerprint = 'fp1'",
        "rewriting the host",
    )
    .await;
    assert_denied(
        &probe,
        "UPDATE proxies SET credential = 'stolen' WHERE fingerprint = 'fp1'",
        "rewriting the credential",
    )
    .await;
    assert_denied(
        &probe,
        "UPDATE proxies SET geo_country = 'XX' WHERE fingerprint = 'fp1'",
        "rewriting the geo enrichment",
    )
    .await;
    assert_denied(
        &probe,
        "UPDATE proxies SET params = '{}' WHERE fingerprint = 'fp1'",
        "rewriting the protocol parameters",
    )
    .await;

    // The probe may not add or remove subscription entries either
    assert_denied(
        &probe,
        "INSERT INTO proxies (fingerprint, scheme, host, port, created_at, updated_at)
         VALUES ('fp2', 'vless', 'injected.example', 443, 0, 0)",
        "adding a proxy",
    )
    .await;
    assert_denied(&probe, "DELETE FROM proxies", "removing a proxy").await;
    assert_denied(
        &probe,
        "UPDATE sources SET url = 'https://evil.example/list' WHERE id = 'src1'",
        "rewriting a source",
    )
    .await;
    assert_denied(
        &probe,
        "DELETE FROM sources WHERE id = 'src1'",
        "removing a source",
    )
    .await;

    // The server's own writes are untouched: the restriction lives on
    // the probe's connections, not on the file
    sqlx::query("UPDATE proxies SET host = 'renamed.example' WHERE fingerprint = 'fp1'")
        .execute(&server)
        .await
        .expect("the server owns the content");
    let (host,): (String,) = sqlx::query_as("SELECT host FROM proxies WHERE fingerprint = 'fp1'")
        .fetch_one(&server)
        .await
        .unwrap();
    assert_eq!(host, "renamed.example");

    drop(probe);
    drop(server);
}

#[tokio::test]
async fn the_probe_may_write_its_own_bookkeeping() {
    let dir = TempDir::new("bookkeeping");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };

    let server = db::connect_pool(&cfg).await.unwrap();
    db::migrate(&server).await.unwrap();
    sqlx::query(
        "INSERT INTO proxies (fingerprint, scheme, host, port, created_at, updated_at)
         VALUES ('fp1', 'vless', 'origin.example', 443, 0, 0)",
    )
    .execute(&server)
    .await
    .unwrap();

    let probe = db::connect_probe_pool(&cfg).await.unwrap();

    sqlx::query(
        "INSERT INTO probe_results (proxy_id, checked_at, ok, probe_kind)
         SELECT id, 10, 1, 'tcp' FROM proxies WHERE fingerprint = 'fp1'",
    )
    .execute(&probe)
    .await
    .expect("the probe writes its own check history");
    sqlx::query("DELETE FROM probe_results WHERE checked_at < 5")
        .execute(&probe)
        .await
        .expect("the probe rotates its own check history");
    sqlx::query(
        "INSERT INTO meta (key, value) VALUES ('probe.heartbeat', '{}')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .execute(&probe)
    .await
    .expect("the probe writes the service key-value table");
    sqlx::query("DELETE FROM probe_requests")
        .execute(&probe)
        .await
        .expect("the probe drains the request queue");

    // The T2 recency stamp is the probe's own bookkeeping on the proxy
    // row, kept up to date by the journal write path
    sqlx::query("UPDATE proxies SET last_t2_checked_at = 10 WHERE fingerprint = 'fp1'")
        .execute(&probe)
        .await
        .expect("the probe stamps the T2 recency of a proxy");
    let (stamp,): (Option<i64>,) =
        sqlx::query_as("SELECT last_t2_checked_at FROM proxies WHERE fingerprint = 'fp1'")
            .fetch_one(&probe)
            .await
            .unwrap();
    assert_eq!(stamp, Some(10));

    // The production write path: journalling a T2 attempt refreshes the
    // stamp on the proxy row
    let (id,): (i64,) = sqlx::query_as("SELECT id FROM proxies WHERE fingerprint = 'fp1'")
        .fetch_one(&probe)
        .await
        .unwrap();
    fumox_core::repo::probe::insert(
        &probe,
        &fumox_core::repo::probe::ProbeResultEntry {
            proxy_id: id,
            checked_at: 20,
            ok: true,
            latency_ms: Some(30),
            error: None,
            probe_kind: fumox_core::repo::probe::T2_KIND,
        },
    )
    .await
    .expect("the probe journals its own tunnel checks");
    let (stamp,): (Option<i64>,) =
        sqlx::query_as("SELECT last_t2_checked_at FROM proxies WHERE fingerprint = 'fp1'")
            .fetch_one(&probe)
            .await
            .unwrap();
    assert_eq!(stamp, Some(20));

    drop(probe);
    drop(server);
}

#[tokio::test]
async fn the_probe_may_retire_quarantined_and_pending_proxies() {
    use fumox_core::repo::proxies::{
        quarantine_oldest_to_removed, quarantine_to_removed, retire_pending_checked,
    };

    let dir = TempDir::new("retire");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };
    let server = db::connect_pool(&cfg).await.unwrap();
    db::migrate(&server).await.unwrap();

    // The overflow guard's hard drain and the deferred-retirement sweep
    // share `RETIRE_SET`, which clears `retire_pending` together with the
    // quarantine bookkeeping. The probe's authorizer has to allow every
    // column that fragment writes, not only the health columns.
    for (fingerprint, quarantined_at) in [("fp-q1", 100_i64), ("fp-q2", 200_i64)] {
        sqlx::query(
            "INSERT INTO proxies
                 (fingerprint, scheme, host, port, credential, status,
                  quarantined_at, ladder_at, ladder_step, created_at, updated_at)
             VALUES (?, 'vless', 'origin.example', 443, 'secret', 'quarantine', ?, ?, 1, 0, 0)",
        )
        .bind(fingerprint)
        .bind(quarantined_at)
        .bind(quarantined_at)
        .execute(&server)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO proxies
             (fingerprint, scheme, host, port, credential, status, retire_pending,
              created_at, updated_at)
         VALUES ('fp-p1', 'vless', 'origin.example', 443, 'secret', 'unknown', 1, 0, 0)",
    )
    .execute(&server)
    .await
    .unwrap();
    let (pending_id,): (i64,) =
        sqlx::query_as("SELECT id FROM proxies WHERE fingerprint = 'fp-p1'")
            .fetch_one(&server)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO probe_results (proxy_id, checked_at, ok, probe_kind)
         VALUES (?, 10, 0, 'tcp')",
    )
    .bind(pending_id)
    .execute(&server)
    .await
    .unwrap();

    let probe = db::connect_probe_pool(&cfg).await.unwrap();

    assert_eq!(
        quarantine_to_removed(&probe)
            .await
            .expect("the probe drains the quarantine on hard overflow"),
        2
    );
    assert_eq!(
        retire_pending_checked(&probe)
            .await
            .expect("the probe retires pending rows after their first check"),
        1
    );

    // Grow the quarantine again to exercise the soft-trim statement, the
    // other user of the same retirement fragment
    for (fingerprint, quarantined_at) in [("fp-q3", 50_i64), ("fp-q4", 150_i64), ("fp-q5", 300_i64)]
    {
        sqlx::query(
            "INSERT INTO proxies
                 (fingerprint, scheme, host, port, credential, status,
                  quarantined_at, ladder_at, ladder_step, created_at, updated_at)
             VALUES (?, 'vless', 'origin.example', 443, 'secret', 'quarantine', ?, ?, 1, 0, 0)",
        )
        .bind(fingerprint)
        .bind(quarantined_at)
        .bind(quarantined_at)
        .execute(&server)
        .await
        .unwrap();
    }
    assert_eq!(
        quarantine_oldest_to_removed(&probe, 1)
            .await
            .expect("the probe trims the oldest quarantined rows on soft overflow"),
        1
    );

    let (status, retire_pending): (String, i64) =
        sqlx::query_as("SELECT status, retire_pending FROM proxies WHERE fingerprint = 'fp-p1'")
            .fetch_one(&probe)
            .await
            .unwrap();
    assert_eq!((status.as_str(), retire_pending), ("removed", 0));
    let (status,): (String,) =
        sqlx::query_as("SELECT status FROM proxies WHERE fingerprint = 'fp-q1'")
            .fetch_one(&probe)
            .await
            .unwrap();
    assert_eq!(status, "removed");
    let (trimmed, remaining): (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT COUNT(*) FROM proxies WHERE fingerprint IN ('fp-q3','fp-q4','fp-q5') AND status = 'removed'),
             (SELECT COUNT(*) FROM proxies WHERE fingerprint IN ('fp-q3','fp-q4','fp-q5') AND status = 'quarantine')",
    )
    .fetch_one(&probe)
    .await
    .unwrap();
    assert_eq!((trimmed, remaining), (1, 2));

    drop(probe);
    drop(server);
}

#[tokio::test]
async fn the_probe_applies_the_schema_before_its_connections_are_restricted() {
    let dir = TempDir::new("migrate");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };

    // The probe migrates on startup, before the server may have done
    // it, so the restricted pool applies the schema itself
    let probe = db::connect_probe_pool(&cfg).await.unwrap();
    let (tables,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'proxies'",
    )
    .fetch_one(&probe)
    .await
    .unwrap();
    assert_eq!(tables, 1, "the schema must be in place");

    // The schema is not the probe's to change afterwards
    assert_denied(
        &probe,
        "CREATE TABLE probe_scratch (id INTEGER PRIMARY KEY)",
        "creating a table",
    )
    .await;

    drop(probe);
}

#[tokio::test]
async fn the_probe_cannot_reconfigure_the_shared_file_with_a_pragma() {
    let dir = TempDir::new("pragma");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };
    let server = db::connect_pool(&cfg).await.unwrap();
    db::migrate(&server).await.unwrap();
    let probe = db::connect_probe_pool(&cfg).await.unwrap();

    // A pragma read is a read, like any other read
    let (foreign_keys,): (i64,) = sqlx::query_as("PRAGMA foreign_keys")
        .fetch_one(&probe)
        .await
        .unwrap();
    assert_eq!(
        foreign_keys, 1,
        "the connection's own configuration must be untouched"
    );
    // The introspection pragmas take an argument too, but theirs is the
    // subject of the question, not a value to set
    let indexes = sqlx::query("PRAGMA index_list(proxies)")
        .fetch_all(&probe)
        .await
        .unwrap();
    assert!(
        !indexes.is_empty(),
        "the introspection pragmas must keep working"
    );

    // A pragma with a value reconfigures what it names, and the ones
    // that name a file property write the shared file's header itself —
    // outside every table the rules govern
    assert_denied(&probe, "PRAGMA user_version = 7", "stamping user_version").await;
    assert_denied(
        &probe,
        "PRAGMA main.user_version = 7",
        "stamping user_version of the main database",
    )
    .await;
    let (version,): (i64,) = sqlx::query_as("PRAGMA user_version")
        .fetch_one(&probe)
        .await
        .unwrap();
    assert_eq!(version, 0, "the pragma write must not have landed");

    // The schema is not the probe's to reshape either: the rename is
    // refused before its `sqlite_master` writes are even compiled
    assert_denied(
        &probe,
        "ALTER TABLE proxies RENAME TO proxies_renamed",
        "renaming a table",
    )
    .await;

    drop(probe);
    drop(server);
}

#[tokio::test]
async fn the_probe_cannot_attach_another_database() {
    let dir = TempDir::new("attach");
    let cfg = DatabaseConfig {
        path: dir.path().join("fumox.db"),
        ..Default::default()
    };
    let server = db::connect_pool(&cfg).await.unwrap();
    db::migrate(&server).await.unwrap();
    let probe = db::connect_probe_pool(&cfg).await.unwrap();

    let error = sqlx::query("ATTACH DATABASE ':memory:' AS side")
        .execute(&probe)
        .await
        .expect_err("attaching another database must be refused");
    assert!(
        error.to_string().contains("not authorized"),
        "attaching must be refused as unauthorized, got: {error}"
    );

    drop(probe);
    drop(server);
}
