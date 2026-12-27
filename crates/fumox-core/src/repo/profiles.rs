use crate::db::DbPool;
use crate::models::Profile;
use sqlx::{FromRow, Sqlite};
use std::collections::HashMap;

#[derive(FromRow)]
struct ProfileRow {
    id: String,
    slug: Option<String>,
    access_token: Option<String>,
    name: String,
    output_format: String,
    pipeline: Option<String>,
    countries: Option<String>,
    include_unknown_country: i64,
    enabled: i64,
    created_at: i64,
    updated_at: i64,
}

impl TryFrom<ProfileRow> for Profile {
    type Error = crate::Error;

    fn try_from(row: ProfileRow) -> Result<Self, Self::Error> {
        Ok(Profile {
            // Cloned so the id can still name the row in the corrupt-JSON
            // errors the field mappings below may raise
            id: row.id.clone(),
            slug: row.slug,
            access_token: row.access_token,
            name: row.name,
            output_format: row.output_format.parse()?,
            pipeline: row
                .pipeline
                .map(|text| super::text_to_json(&text, "profiles.pipeline", &row.id))
                .transpose()?,
            countries: row
                .countries
                .map(|text| {
                    super::text_to_json(&text, "profiles.countries", &row.id)
                        .and_then(|value| {
                            serde_json::from_value::<Vec<String>>(value).map_err(|e| {
                                crate::Error::Parse(format!("corrupt profiles.countries JSON: {e}"))
                            })
                        })
                        .map(normalize_countries)
                })
                .transpose()?
                .unwrap_or_default(),
            include_unknown_country: row.include_unknown_country != 0,
            enabled: row.enabled != 0,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Trim, uppercase, drop blanks and duplicates (order-preserving).
fn normalize_countries(list: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.into_iter()
        .map(|code| code.trim().to_ascii_uppercase())
        .filter(|code| !code.is_empty())
        .filter(|code| seen.insert(code.clone()))
        .collect()
}

/// `Vec<String>` → stored TEXT: `None` when empty, else a JSON array.
/// Normalized on the way in, so the stored JSON is canonical; the read
/// path normalizes too, as a guard for rows written before this.
fn countries_to_text(list: &[String]) -> crate::Result<Option<String>> {
    let norm = normalize_countries(list.to_vec());
    if norm.is_empty() {
        return Ok(None);
    }
    let value = serde_json::to_value(&norm)
        .map_err(|e| crate::Error::Parse(format!("cannot serialize profiles.countries: {e}")))?;
    Ok(Some(super::json_to_text(&value)?))
}

const COLUMNS: &str = "id, slug, access_token, name, output_format, pipeline, countries, include_unknown_country, enabled, created_at, updated_at";

/// Insert a new profile. The caller assigns `id` (see [`crate::models::new_id`]).
/// The access token is stored as a hash: the repository is the only place
/// that writes the column, so the secret never reaches the database in
/// plain text. The row is written on the caller's executor (see
/// [`crate::repo::sources::create`]).
pub async fn create<'c, E>(executor: E, profile: &Profile) -> crate::Result<()>
where
    E: sqlx::Executor<'c, Database = Sqlite>,
{
    // sqlx 0.9 SqlSafeStr: {COLUMNS} is a compile-time constant; all data
    // flows through .bind()
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO profiles ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )))
    .bind(profile.id.clone())
    .bind(profile.slug.clone())
    .bind(crate::token::stored(profile.access_token.clone()))
    .bind(profile.name.clone())
    .bind(profile.output_format.as_str())
    .bind(
        profile
            .pipeline
            .as_ref()
            .map(super::json_to_text)
            .transpose()?,
    )
    .bind(countries_to_text(&profile.countries)?)
    .bind(profile.include_unknown_country)
    .bind(profile.enabled)
    .bind(profile.created_at)
    .bind(profile.updated_at)
    .execute(executor)
    .await?;
    Ok(())
}

/// Update mutable profile fields. `id` and `created_at` are immutable.
///
/// The access token is stored as a hash, like [`create`]. The write runs
/// on the caller's executor, so it can join a transaction.
pub async fn update<'c, E>(executor: E, profile: &Profile) -> crate::Result<()>
where
    E: sqlx::Executor<'c, Database = Sqlite>,
{
    let affected = sqlx::query(
        "UPDATE profiles SET
            slug = ?, access_token = ?, name = ?, output_format = ?, pipeline = ?,
            countries = ?, include_unknown_country = ?, enabled = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(&profile.slug)
    .bind(crate::token::stored(profile.access_token.clone()))
    .bind(&profile.name)
    .bind(profile.output_format.as_str())
    .bind(
        profile
            .pipeline
            .as_ref()
            .map(super::json_to_text)
            .transpose()?,
    )
    .bind(countries_to_text(&profile.countries)?)
    .bind(profile.include_unknown_country)
    .bind(profile.enabled)
    .bind(profile.updated_at)
    .bind(&profile.id)
    .execute(executor)
    .await?
    .rows_affected();
    if affected == 0 {
        // The row is gone, not the database: the caller can answer "not
        // found" instead of "the write failed"
        return Err(crate::Error::NotFound(format!("profile {}", profile.id)));
    }
    Ok(())
}

/// Write a profile and its source composition in one transaction: the
/// profile row and the composition rows are one object, so the row and
/// its composition are either both there or both absent.
/// `is_new` selects the insert ([`create`]) over the update ([`update`]);
/// the composition is `source_id, position` in merge order.
pub async fn upsert_with_sources(
    pool: &DbPool,
    profile: &Profile,
    sources: &[(String, i64)],
    is_new: bool,
) -> crate::Result<()> {
    // BEGIN IMMEDIATE: grabs the WAL write lock up front instead of a
    // deferred read→write upgrade (see [`replace_sources`])
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if is_new {
        create(&mut *tx, profile).await?;
    } else {
        update(&mut *tx, profile).await?;
    }
    set_sources(&mut tx, &profile.id, sources).await?;
    tx.commit().await?;
    Ok(())
}

/// Flip the enabled flag of a profile and return the new state with the
/// stamp of the change. A targeted `UPDATE` instead of rewriting the
/// whole row: the toggle must not depend on the row the caller read a
/// moment earlier, and it must not write back fields it never looked at.
pub async fn toggle_enabled(pool: &DbPool, id: &str) -> crate::Result<(bool, i64)> {
    let now = crate::models::now_ts();
    let row: Option<(bool, i64)> = sqlx::query_as(
        "UPDATE profiles SET enabled = NOT enabled, updated_at = ?
         WHERE id = ?
         RETURNING enabled, updated_at",
    )
    .bind(now)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| crate::Error::NotFound(format!("profile {id}")))
}

pub async fn get(pool: &DbPool, id: &str) -> crate::Result<Option<Profile>> {
    let row: Option<ProfileRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM profiles WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    row.map(Profile::try_from).transpose()
}

pub async fn get_by_slug(pool: &DbPool, slug: &str) -> crate::Result<Option<Profile>> {
    let row: Option<ProfileRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM profiles WHERE slug = ?"
    )))
    .bind(slug)
    .fetch_optional(pool)
    .await?;
    row.map(Profile::try_from).transpose()
}

/// Resolve a `/sub/{token}` path segment: slug first, then raw id. The
/// order is by the *match*, not by the NULL-ness of the slug: a profile
/// whose slug collides with another profile's id must lose against the
/// profile that owns the slug (`ORDER BY (slug = ?) DESC`).
pub async fn resolve_token(pool: &DbPool, token: &str) -> crate::Result<Option<Profile>> {
    let row: Option<ProfileRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM profiles WHERE slug = ? OR id = ? ORDER BY (slug = ?) DESC LIMIT 1"
    )))
    .bind(token)
    .bind(token)
    .bind(token)
    .fetch_optional(pool)
    .await?;
    row.map(Profile::try_from).transpose()
}

pub async fn list(pool: &DbPool, enabled_only: bool) -> crate::Result<Vec<Profile>> {
    let query = if enabled_only {
        format!("SELECT {COLUMNS} FROM profiles WHERE enabled = 1 ORDER BY created_at")
    } else {
        format!("SELECT {COLUMNS} FROM profiles ORDER BY created_at")
    };
    let rows: Vec<ProfileRow> = sqlx::query_as(sqlx::AssertSqlSafe(query.as_str()))
        .fetch_all(pool)
        .await?;
    rows.into_iter().map(Profile::try_from).collect()
}

/// Every slug of the table (`None` for a row without one), one column.
/// The import's collision check reads only these: mapping whole rows
/// would fetch every stored pipeline just to throw it away.
pub async fn list_slugs(pool: &DbPool) -> crate::Result<Vec<Option<String>>> {
    let rows: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT slug FROM profiles ORDER BY created_at")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(slug,)| slug).collect())
}

pub async fn delete(pool: &DbPool, id: &str) -> crate::Result<bool> {
    let affected = sqlx::query("DELETE FROM profiles WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(affected > 0)
}

/// Rewrite the access tokens of the rows written before hashing into
/// their stored form. A deployment whose rows still hold the token in
/// plain text keeps serving its subscribers either way (see
/// [`crate::token::verify`]), but the secret sits on disk until this
/// runs. Returns the number of rows it rewrote.
pub async fn hash_legacy_tokens(pool: &DbPool) -> crate::Result<usize> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id, access_token FROM profiles WHERE access_token IS NOT NULL")
            .fetch_all(pool)
            .await?;
    let mut rewritten = 0;
    for (id, token) in rows {
        if crate::token::is_hashed(&token) {
            continue;
        }
        sqlx::query("UPDATE profiles SET access_token = ? WHERE id = ?")
            .bind(crate::token::hash(&token))
            .bind(&id)
            .execute(pool)
            .await?;
        rewritten += 1;
    }
    Ok(rewritten)
}

/// Replace the full source composition of a profile.
/// `sources` is `(source_id, position)` in merge order. The rows are
/// written on the caller's connection, so they can join a transaction.
pub async fn set_sources(
    conn: &mut sqlx::SqliteConnection,
    profile_id: &str,
    sources: &[(String, i64)],
) -> crate::Result<()> {
    sqlx::query("DELETE FROM profile_sources WHERE profile_id = ?")
        .bind(profile_id)
        .execute(&mut *conn)
        .await?;
    for (source_id, position) in sources {
        sqlx::query(
            "INSERT INTO profile_sources (profile_id, source_id, position) VALUES (?, ?, ?)",
        )
        .bind(profile_id)
        .bind(source_id)
        .bind(position)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Replace the composition of a profile in a transaction of its own.
/// BEGIN IMMEDIATE: grabs the WAL write lock up front instead of a
/// deferred read→write upgrade, which busy_timeout cannot cover (see
/// proxies::reconcile_source).
pub async fn replace_sources(
    pool: &DbPool,
    profile_id: &str,
    sources: &[(String, i64)],
) -> crate::Result<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    set_sources(&mut tx, profile_id, sources).await?;
    tx.commit().await?;
    Ok(())
}

/// Source ids of a profile in merge order.
pub async fn get_sources(pool: &DbPool, profile_id: &str) -> crate::Result<Vec<(String, i64)>> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT source_id, position FROM profile_sources
         WHERE profile_id = ? ORDER BY position, source_id",
    )
    .bind(profile_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Every profile's composition in one read, keyed by profile id, each
/// list in position order (the same `ORDER BY` [`get_sources`] applies).
/// The configuration export builds all compositions from this one query
/// instead of one indexed read per profile.
pub async fn sources_by_profile(
    pool: &DbPool,
) -> crate::Result<HashMap<String, Vec<(String, i64)>>> {
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT profile_id, source_id, position FROM profile_sources
         ORDER BY profile_id, position, source_id",
    )
    .fetch_all(pool)
    .await?;
    let mut by_profile: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    for (profile_id, source_id, position) in rows {
        by_profile
            .entry(profile_id)
            .or_default()
            .push((source_id, position));
    }
    Ok(by_profile)
}

// Admin profile screens: fixed-shape reads of the profiles list and card,
// typed so the admin handlers go through the repository like every other
// caller.

/// One row of the admin profiles list: the display columns plus the
/// composition size and the ready-proxy count ([`list_with_counts`]).
#[derive(Debug, FromRow)]
pub struct ProfileListRow {
    pub id: String,
    pub name: String,
    pub slug: Option<String>,
    pub output_format: String,
    pub enabled: bool,
    /// Whether the profile carries an access token.
    pub protected: bool,
    /// Number of sources in the composition.
    pub sources_count: i64,
    /// Ready proxies reachable through the profile's sources: `status =
    /// 'ready'`, i.e. the set the `/sub/{slug}` endpoint would actually
    /// emit right now. A proxy reachable through more than one source in
    /// the same profile is counted once.
    pub proxies_count: i64,
}

/// The admin profiles list, newest profile first — the same order the
/// sources screen uses. Both counts come from one grouped pass each: the
/// aggregates are computed once over the whole composition table and
/// joined back, instead of one subquery per row.
pub async fn list_with_counts(pool: &DbPool) -> crate::Result<Vec<ProfileListRow>> {
    let rows: Vec<ProfileListRow> = sqlx::query_as(
        "SELECT p.id, p.name, p.slug, p.output_format, p.enabled,
                p.access_token IS NOT NULL AS protected,
                COALESCE(src.sources_count, 0) AS sources_count,
                COALESCE(ready.proxies_count, 0) AS proxies_count
         FROM profiles p
         LEFT JOIN (SELECT profile_id, COUNT(*) AS sources_count
                    FROM profile_sources GROUP BY profile_id) src
                ON src.profile_id = p.id
         LEFT JOIN (SELECT ps.profile_id, COUNT(DISTINCT px.id) AS proxies_count
                    FROM profile_sources ps
                    JOIN proxy_source_links l ON l.source_id = ps.source_id
                    JOIN proxies px ON px.id = l.proxy_id
                    WHERE px.status = 'ready'
                    GROUP BY ps.profile_id) ready
                ON ready.profile_id = p.id
         ORDER BY p.created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// One row of the profile composition table: the linked source with its
/// merge position. `name`/`enabled` come from the LEFT JOIN and are
/// `None` when the source row is gone.
#[derive(Debug, FromRow)]
pub struct CompositionRow {
    pub source_id: String,
    pub position: i64,
    pub name: Option<String>,
    pub enabled: Option<bool>,
}

/// The composition of one profile in merge order (profile card).
pub async fn composition(pool: &DbPool, profile_id: &str) -> crate::Result<Vec<CompositionRow>> {
    let rows: Vec<CompositionRow> = sqlx::query_as(
        "SELECT ps.source_id, ps.position, s.name, s.enabled
         FROM profile_sources ps LEFT JOIN sources s ON s.id = ps.source_id
         WHERE ps.profile_id = ?
         ORDER BY ps.position, ps.source_id",
    )
    .bind(profile_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Dedup statistics across a profile's composition (profile card).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupStats {
    /// Total link rows reachable through the composition.
    pub total: i64,
    /// Distinct fingerprints among them.
    pub unique: i64,
}

/// The dedup statistics of one profile's composition: total link rows vs
/// distinct fingerprints.
pub async fn dedup_stats(pool: &DbPool, profile_id: &str) -> crate::Result<DedupStats> {
    let (total, unique): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT p.fingerprint)
         FROM profile_sources ps
         JOIN proxy_source_links l ON l.source_id = ps.source_id
         JOIN proxies p ON p.id = l.proxy_id
         WHERE ps.profile_id = ?",
    )
    .bind(profile_id)
    .fetch_one(pool)
    .await?;
    Ok(DedupStats { total, unique })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{OutputFormat, Source};
    use crate::repo::sources as sources_repo;
    use crate::repo::tests::temp_pool;

    fn sample_profile(id: &str) -> Profile {
        let now = crate::models::now_ts();
        Profile {
            id: id.to_string(),
            slug: Some(format!("slug-{id}")),
            access_token: Some("secret-token".into()),
            name: "Main profile".into(),
            output_format: OutputFormat::Base64,
            pipeline: Some(serde_json::json!({"version": 1, "steps": []})),
            countries: Vec::new(),
            include_unknown_country: false,
            enabled: true,
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_source(id: &str) -> Source {
        Source::fixture(id, crate::models::now_ts())
    }

    #[tokio::test]
    async fn profile_crud_round_trip() {
        let (_dir, pool) = temp_pool().await;
        let mut profile = sample_profile("prf1aaaaaaa");
        create(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf1aaaaaaa").await.unwrap().unwrap();
        // The token comes back hashed: the column never holds the secret
        assert_eq!(
            loaded.access_token.as_deref(),
            Some(crate::token::hash("secret-token").as_str())
        );
        assert!(loaded.access_token.as_deref().unwrap() != "secret-token");
        profile.access_token = loaded.access_token.clone();
        assert_eq!(loaded, profile);
        assert_eq!(
            resolve_token(&pool, "slug-prf1aaaaaaa")
                .await
                .unwrap()
                .unwrap()
                .id,
            "prf1aaaaaaa"
        );
        assert_eq!(
            resolve_token(&pool, "prf1aaaaaaa")
                .await
                .unwrap()
                .unwrap()
                .id,
            "prf1aaaaaaa"
        );
        assert!(resolve_token(&pool, "nope").await.unwrap().is_none());

        profile.name = "Renamed".into();
        profile.output_format = OutputFormat::UriList;
        profile.access_token = None;
        // Mixed case, blanks and duplicates normalize on the way out;
        // clearing the list stores NULL (= no filter)
        profile.countries = vec!["us".into(), " DE ".into(), "US".into(), "de".into()];
        update(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf1aaaaaaa").await.unwrap().unwrap();
        assert_eq!(loaded.name, "Renamed");
        assert_eq!(loaded.output_format, OutputFormat::UriList);
        assert_eq!(loaded.access_token, None);
        assert_eq!(loaded.countries, vec!["US".to_string(), "DE".to_string()]);

        profile.countries = Vec::new();
        update(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf1aaaaaaa").await.unwrap().unwrap();
        assert!(loaded.countries.is_empty());

        assert!(delete(&pool, "prf1aaaaaaa").await.unwrap());
        assert!(get(&pool, "prf1aaaaaaa").await.unwrap().is_none());
        // A missing row reports `false`: callers branch on "deleted" vs
        // "was already gone", so a blanket `true` cannot stand in
        assert!(!delete(&pool, "prf1aaaaaaa").await.unwrap());
        assert!(!delete(&pool, "prfZzzzzzzz").await.unwrap());
    }

    /// `get_by_slug` resolves the exact slug and reports an unknown slug as
    /// `None` (not an error): the admin uniqueness check and the import path
    /// both rely on that distinction.
    #[tokio::test]
    async fn get_by_slug_finds_the_row_and_misses_cleanly() {
        let (_dir, pool) = temp_pool().await;
        let profile = sample_profile("prf7ccccccc");
        create(&pool, &profile).await.unwrap();
        let found = get_by_slug(&pool, "slug-prf7ccccccc")
            .await
            .unwrap()
            .expect("the created slug must resolve");
        assert_eq!(found.id, "prf7ccccccc");
        assert!(get_by_slug(&pool, "no-such-slug").await.unwrap().is_none());
    }

    /// `toggle_enabled` flips the stored flag and returns the new state with
    /// a fresh stamp; an unknown id is `NotFound` instead of a fabricated
    /// result, and the flip is persisted for the next read.
    #[tokio::test]
    async fn toggle_enabled_flips_and_stamps_the_row() {
        let (_dir, pool) = temp_pool().await;
        let mut profile = sample_profile("prf8ddddddd");
        profile.enabled = true;
        profile.created_at = 1;
        profile.updated_at = 1;
        create(&pool, &profile).await.unwrap();

        let (enabled, updated_at) = toggle_enabled(&pool, &profile.id).await.unwrap();
        assert!(!enabled, "enabled=true must flip to false");
        assert!(
            updated_at > 1,
            "the toggle must stamp updated_at: {updated_at}"
        );
        let stored = get(&pool, &profile.id).await.unwrap().unwrap();
        assert!(!stored.enabled);
        assert_eq!(stored.updated_at, updated_at);

        let (enabled, _) = toggle_enabled(&pool, &profile.id).await.unwrap();
        assert!(enabled, "a second toggle must flip back to true");
        assert!(get(&pool, &profile.id).await.unwrap().unwrap().enabled);

        assert!(matches!(
            toggle_enabled(&pool, "prfZzzzzzzz").await,
            Err(crate::Error::NotFound(_))
        ));
    }

    /// `list` filters by `enabled_only` and restores creation order; an
    /// empty table produces an empty list rather than an error.
    #[tokio::test]
    async fn list_filters_enabled_only_and_orders_by_created_at() {
        let (_dir, pool) = temp_pool().await;
        assert!(list(&pool, false).await.unwrap().is_empty());
        assert!(list(&pool, true).await.unwrap().is_empty());
        for (id, enabled, created_at) in [
            ("prf9eeeeeee", false, 20),
            ("prfAaaaaaab", true, 30),
            ("prfBaaaaaac", true, 10),
        ] {
            let mut profile = sample_profile(id);
            profile.enabled = enabled;
            profile.created_at = created_at;
            profile.updated_at = created_at;
            create(&pool, &profile).await.unwrap();
        }
        let ids = |profiles: Vec<Profile>| -> Vec<String> {
            profiles.into_iter().map(|p| p.id).collect()
        };
        assert_eq!(
            ids(list(&pool, false).await.unwrap()),
            vec!["prfBaaaaaac", "prf9eeeeeee", "prfAaaaaaab"]
        );
        assert_eq!(
            ids(list(&pool, true).await.unwrap()),
            vec!["prfBaaaaaac", "prfAaaaaaab"]
        );
    }

    /// A token that matches one profile's slug and another profile's id
    /// must resolve to the slug owner, whatever the row order: the
    /// id-owner would win without the ORDER BY in [`resolve_token`].
    #[tokio::test]
    async fn a_slug_matching_another_profiles_id_resolves_to_the_slug_owner() {
        // prfAaaaaaaa owns the string "prfBaaaaaaa" as its slug,
        // prfBaaaaaaa owns it as its id: the token hits both rows
        for insert_order in [
            ["prfBaaaaaaa", "prfAaaaaaaa"], // id-owner first
            ["prfAaaaaaaa", "prfBaaaaaaa"], // slug-owner first
        ] {
            let (_dir, pool) = temp_pool().await;
            for id in insert_order {
                let mut profile = sample_profile(id);
                profile.slug = Some(if id == "prfAaaaaaaa" {
                    "prfBaaaaaaa".into() // collides with the id-owner's id
                } else {
                    format!("slug-{id}")
                });
                create(&pool, &profile).await.unwrap();
            }
            assert_eq!(
                resolve_token(&pool, "prfBaaaaaaa")
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
                "prfAaaaaaaa",
                "the slug owner must win, whatever the row order ({insert_order:?})"
            );
        }
    }

    /// The geo-unknown flag survives the database round trip: a profile
    /// written with it set reads it back, an update that does not touch
    /// the flag keeps it, and an update that flips it writes through.
    #[tokio::test]
    async fn include_unknown_country_round_trips_through_the_database() {
        let (_dir, pool) = temp_pool().await;
        let mut profile = sample_profile("prf6fffffff");
        profile.include_unknown_country = true;
        create(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf6fffffff").await.unwrap().unwrap();
        assert!(
            loaded.include_unknown_country,
            "the flag must survive create → get, not die at the row mapping"
        );

        profile.name = "Renamed".into();
        update(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf6fffffff").await.unwrap().unwrap();
        assert!(
            loaded.include_unknown_country,
            "an update must not silently reset the stored flag"
        );

        profile.include_unknown_country = false;
        update(&pool, &profile).await.unwrap();
        let loaded = get(&pool, "prf6fffffff").await.unwrap().unwrap();
        assert!(!loaded.include_unknown_country);
    }

    /// A row written by an older release holds the token in plain text.
    /// The backfill rewrites it in place, and the token keeps verifying
    /// against its new form.
    #[tokio::test]
    async fn legacy_plaintext_tokens_are_hashed_in_place() {
        let (_dir, pool) = temp_pool().await;
        let profile = sample_profile("prf4ddddddd");
        create(&pool, &profile).await.unwrap();
        sqlx::query("UPDATE profiles SET access_token = 'legacy-secret' WHERE id = ?")
            .bind(&profile.id)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(hash_legacy_tokens(&pool).await.unwrap(), 1);
        let stored = get(&pool, &profile.id).await.unwrap().unwrap();
        let token = stored.access_token.expect("the token must still be there");
        assert!(crate::token::is_hashed(&token));
        assert!(crate::token::verify("legacy-secret", &token));

        assert_eq!(hash_legacy_tokens(&pool).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn profile_sources_composition() {
        let (_dir, pool) = temp_pool().await;
        let profile = sample_profile("prf2bbbbbbb");
        create(&pool, &profile).await.unwrap();
        for id in ["srcA0000000", "srcB0000000"] {
            sources_repo::create(&pool, &sample_source(id))
                .await
                .unwrap();
        }

        replace_sources(
            &pool,
            "prf2bbbbbbb",
            &[("srcB0000000".into(), 0), ("srcA0000000".into(), 1)],
        )
        .await
        .unwrap();
        assert_eq!(
            get_sources(&pool, "prf2bbbbbbb").await.unwrap(),
            vec![("srcB0000000".into(), 0), ("srcA0000000".into(), 1)]
        );

        // Replacement is full, not incremental
        replace_sources(&pool, "prf2bbbbbbb", &[("srcA0000000".into(), 0)])
            .await
            .unwrap();
        assert_eq!(
            get_sources(&pool, "prf2bbbbbbb").await.unwrap(),
            vec![("srcA0000000".into(), 0)]
        );

        // Deleting the profile cascades to the composition
        delete(&pool, "prf2bbbbbbb").await.unwrap();
        assert!(get_sources(&pool, "prf2bbbbbbb").await.unwrap().is_empty());
    }

    /// A composition naming a source that does not exist is refused, and
    /// the failure leaves the stored composition untouched: one bad
    /// source id must not wipe the members before it.
    #[tokio::test]
    async fn a_failing_composition_write_keeps_the_previous_members() {
        let (_dir, pool) = temp_pool().await;
        let profile = sample_profile("prf5eeeeeee");
        create(&pool, &profile).await.unwrap();
        for id in ["srcA0000000", "srcB0000000"] {
            sources_repo::create(&pool, &sample_source(id))
                .await
                .unwrap();
        }
        replace_sources(
            &pool,
            "prf5eeeeeee",
            &[("srcA0000000".into(), 0), ("srcB0000000".into(), 1)],
        )
        .await
        .unwrap();
        let stored = || async { get_sources(&pool, "prf5eeeeeee").await.unwrap() };
        let before = stored().await;

        assert!(
            replace_sources(&pool, "prf5eeeeeee", &[("srcXzzzzzzzz".into(), 0)])
                .await
                .is_err()
        );
        assert_eq!(stored().await, before, "the refused write changes nothing");

        // A partially valid list fails on the bad id and keeps the old
        // members whole
        assert!(
            replace_sources(
                &pool,
                "prf5eeeeeee",
                &[
                    ("srcA0000000".into(), 0),
                    ("srcXzzzzzzzz".into(), 1),
                    ("srcB0000000".into(), 2),
                ],
            )
            .await
            .is_err()
        );
        assert_eq!(
            stored().await,
            before,
            "the failed partial replacement keeps the old composition"
        );

        // The same refusal through `upsert_with_sources`, the writer the
        // admin form uses: the profile row and the composition roll back
        // together
        assert!(
            upsert_with_sources(&pool, &profile, &[("srcXzzzzzzzz".into(), 0)], false,)
                .await
                .is_err()
        );
        assert_eq!(stored().await, before);
    }

    /// Minimal proxies row for the admin list/card fixtures.
    async fn insert_proxy(pool: &DbPool, fingerprint: &str, status: &str) -> i64 {
        let now = crate::models::now_ts();
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO proxies (fingerprint, scheme, name, host, port, credential, status, created_at, updated_at)
             VALUES (?, 'vless', ?, ?, 443, 'u', ?, ?, ?) RETURNING id",
        )
        .bind(fingerprint)
        .bind(fingerprint)
        .bind(format!("{fingerprint}.example.com"))
        .bind(status)
        .bind(now)
        .bind(now)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    async fn link(pool: &DbPool, proxy_id: i64, source_id: &str) {
        sqlx::query(
            "INSERT INTO proxy_source_links (proxy_id, source_id, seen_at) VALUES (?, ?, 1)",
        )
        .bind(proxy_id)
        .bind(source_id)
        .execute(pool)
        .await
        .unwrap();
    }

    /// The admin profiles list counts the composition size and the
    /// ready-proxy set (deduplicated across sources), and the card reads
    /// resolve the composition and the dedup statistics.
    #[tokio::test]
    async fn admin_list_counts_and_card_stats() {
        let (_dir, pool) = temp_pool().await;
        let profile = sample_profile("prf3ccccccc");
        create(&pool, &profile).await.unwrap();
        for id in ["srcA0000000", "srcB0000000"] {
            sources_repo::create(&pool, &sample_source(id))
                .await
                .unwrap();
        }
        replace_sources(
            &pool,
            "prf3ccccccc",
            &[("srcA0000000".into(), 0), ("srcB0000000".into(), 1)],
        )
        .await
        .unwrap();

        // X is ready and linked from both sources (counted once); Y is
        // alive and linked from srcA only (outside the ready count)
        let x = insert_proxy(&pool, "fp-x", "ready").await;
        let y = insert_proxy(&pool, "fp-y", "alive").await;
        link(&pool, x, "srcA0000000").await;
        link(&pool, x, "srcB0000000").await;
        link(&pool, y, "srcA0000000").await;

        let rows = list_with_counts(&pool).await.unwrap();
        let row = rows.iter().find(|r| r.id == "prf3ccccccc").unwrap();
        assert!(row.protected, "sample_profile carries an access token");
        assert!(row.enabled);
        assert_eq!(row.sources_count, 2);
        assert_eq!(row.proxies_count, 1, "only the ready proxy counts");
        assert_eq!(row.output_format, "base64");

        let composition = composition(&pool, "prf3ccccccc").await.unwrap();
        assert_eq!(
            composition
                .iter()
                .map(|r| (r.source_id.as_str(), r.position))
                .collect::<Vec<_>>(),
            vec![("srcA0000000", 0), ("srcB0000000", 1)]
        );
        assert_eq!(composition[0].name.as_deref(), Some("s"));
        assert_eq!(composition[0].enabled, Some(true));

        let stats = dedup_stats(&pool, "prf3ccccccc").await.unwrap();
        assert_eq!(
            stats,
            DedupStats {
                total: 3,
                unique: 2
            }
        );
    }

    /// The export's batched reads: one query groups the whole
    /// `profile_sources` table by profile (each list in position order,
    /// profiles without sources absent).
    #[tokio::test]
    async fn sources_by_profile_and_list_slugs_cover_the_whole_table() {
        let (_dir, pool) = temp_pool().await;
        create(&pool, &sample_profile("prfAaaaaaaa")).await.unwrap();
        create(&pool, &sample_profile("prfBaaaaaaa")).await.unwrap();
        sources_repo::create(&pool, &sample_source("srcA0000000"))
            .await
            .unwrap();
        sources_repo::create(&pool, &sample_source("srcB0000000"))
            .await
            .unwrap();
        // Written out of order on purpose: the read must restore the
        // position order
        replace_sources(
            &pool,
            "prfAaaaaaaa",
            &[("srcB0000000".into(), 1), ("srcA0000000".into(), 0)],
        )
        .await
        .unwrap();
        replace_sources(&pool, "prfBaaaaaaa", &[("srcA0000000".into(), 0)])
            .await
            .unwrap();

        let map = sources_by_profile(&pool).await.unwrap();
        assert_eq!(
            map.get("prfAaaaaaaa").unwrap(),
            &[
                ("srcA0000000".to_string(), 0),
                ("srcB0000000".to_string(), 1)
            ]
        );
        assert_eq!(
            map.get("prfBaaaaaaa").unwrap(),
            &[("srcA0000000".to_string(), 0)]
        );

        let mut slugs = list_slugs(&pool).await.unwrap();
        slugs.sort();
        assert_eq!(
            slugs,
            vec![
                Some("slug-prfAaaaaaaa".into()),
                Some("slug-prfBaaaaaaa".into())
            ]
        );

        // A row without a slug reads back as `None`
        let mut bare = sample_profile("prfCaaaaaaa");
        bare.slug = None;
        create(&pool, &bare).await.unwrap();
        let slugs = list_slugs(&pool).await.unwrap();
        assert!(slugs.contains(&None), "the bare row is a None: {slugs:?}");
        assert_eq!(
            sources_by_profile(&pool).await.unwrap().get("prfCaaaaaaa"),
            None,
            "a profile without sources is absent from the map"
        );
    }
}
