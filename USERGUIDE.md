# Fumox User Guide

*Русская версия: [USERGUIDE.ru.md](./USERGUIDE.ru.md)*

Fumox aggregates proxy-subscription sources into clean, filtered subscriptions.
This guide covers what it is, how to install and configure it, and how to use
it day to day. Short on time? Read sections [1](#1-what-is-fumox),
[2](#2-how-it-works) and [4](#4-quick-start).

---

## Table of contents

- [Fumox User Guide](#fumox-user-guide)
  - [Table of contents](#table-of-contents)
  - [1. What is Fumox](#1-what-is-fumox)
  - [2. How it works](#2-how-it-works)
  - [3. Key concepts](#3-key-concepts)
  - [4. Quick start](#4-quick-start)
    - [Option A – Docker Compose (recommended)](#option-a--docker-compose-recommended)
    - [Option B – Pre-built container image](#option-b--pre-built-container-image)
    - [Option C – Build from source](#option-c--build-from-source)
  - [5. Your first subscription – step by step](#5-your-first-subscription--step-by-step)
  - [6. Subscription endpoints](#6-subscription-endpoints)
    - [The two export links](#the-two-export-links)
    - [Access tokens](#access-tokens)
    - [Output formats](#output-formats)
    - [Country filter](#country-filter)
    - [Response behavior (what your client sees)](#response-behavior-what-your-client-sees)
  - [7. The admin panel](#7-the-admin-panel)
    - [Signing in](#signing-in)
    - [What's inside](#whats-inside)
    - [Times and timezones](#times-and-timezones)
    - [Keyboard and screen reader](#keyboard-and-screen-reader)
    - [Deleting a source](#deleting-a-source)
    - [Import and export](#import-and-export)
    - [Languages and themes](#languages-and-themes)
  - [8. Configuration reference](#8-configuration-reference)
    - [How configuration is resolved](#how-configuration-is-resolved)
    - [Where relative paths point](#where-relative-paths-point)
    - [`[server]` – public listener](#server--public-listener)
    - [`[database]` – SQLite](#database--sqlite)
    - [`[fetch]` – source fetching](#fetch--source-fetching)
    - [`[ingest]` – source ingestion](#ingest--source-ingestion)
    - [`[geo]` – geo enrichment](#geo--geo-enrichment)
    - [`[network]` – name resolution and outbound measurements](#network--name-resolution-and-outbound-measurements)
    - [`[admin]` – admin panel](#admin--admin-panel)
    - [`[probe]` – health-check daemon](#probe--health-check-daemon)
    - [`[meow]` – meow-rs integration (T2)](#meow--meow-rs-integration-t2)
    - [`[retention]` – history rotation](#retention--history-rotation)
    - [`[log]` – console log levels](#log--console-log-levels)
  - [9. The processing pipeline](#9-the-processing-pipeline)
  - [10. Health checks and proxy lifecycle](#10-health-checks-and-proxy-lifecycle)
    - [Measurements: the Cloudflare trace and the download speed](#measurements-the-cloudflare-trace-and-the-download-speed)
    - [The status state machine](#the-status-state-machine)
    - [Editing `config/app.toml` from the panel](#editing-configapptoml-from-the-panel)
    - [Tuning probe throughput](#tuning-probe-throughput)
  - [11. Geo enrichment](#11-geo-enrichment)
  - [12. Data, backups, retention](#12-data-backups-retention)
    - [Backups under Docker Compose](#backups-under-docker-compose)
    - [Repair and restore scripts](#repair-and-restore-scripts)
  - [13. Running in production – checklist](#13-running-in-production--checklist)
  - [14. Troubleshooting](#14-troubleshooting)
  - [15. Where to read more](#15-where-to-read-more)

---

## 1. What is Fumox

**Fumox** is a lightweight proxy-subscription aggregation service written in
Rust. You point it at any number of *subscription sources* (URLs returning
lists of proxy links), and Fumox turns them into clean, filtered subscriptions
for v2rayN, Nekobox, Clash/Mihomo, sing-box and similar clients.

- **Fetches** sources on a schedule (or on demand), decoding base64 and
  auto-detecting the input format (URI lists, Clash YAML, sing-box JSON).
- **Parses** proxy lines into a normalized model. Supported protocols:
  `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `tuic`, `mieru`, `socks5`,
  `naive`, `snell`, `anytls`. Unknown parameters are preserved. `naive` is one
  protocol regardless of transport (`naive+https://`, `naive+quic://`), so
  filters spell it `naive`.
- **Processes** proxies through a configurable pipeline: protocol filters,
  regex renaming, geo-tagging, health filtering, deduplication, sorting.
- **Health-checks** proxies in the background: dead nodes are quarantined and
  disappear from subscriptions; recovered nodes return.
- **Serves** the result over HTTP as a URI list, base64, Clash/Mihomo YAML or
  sing-box JSON.

| Without Fumox | With Fumox |
| --- | --- |
| Many subscription URLs, each failing or changing silently | One stable URL per use case |
| Dead proxies stay in your client until you notice | Dead proxies are quarantined automatically |
| The same node appears several times under different names | Duplicates are merged across sources |
| Names like `relay-01-xyz` | Names like `🇩🇪 Germany · relay-01-xyz` |
| One format per source | One format per profile |

## 2. How it works

Fumox is a Cargo workspace with three crates and one external helper:

| Component | Type | What it does |
| --- | --- | --- |
| `fumox-core` | library | Shared models, SQLite storage and migrations, protocol parsers/serializers, geo resolution, fingerprinting, configuration loading |
| `fumox-server` | binary | Fetches sources, runs the pipeline, serves subscriptions (`/sub`, `/src`) and the admin panel |
| `fumox-probe` | binary | Health-check daemon: probes proxies and manages their lifecycle (alive / quarantine / removed) |
| **meow-rs** | external process | mihomo/Clash-compatible proxy kernel with a REST API. The probe drives it for real tunnel checks (T2). Fumox never installs or manages it |

Everything shares one SQLite database in WAL mode — the single source of
truth. In-memory caches only speed up requests.

```mermaid
flowchart LR
    SRC["Subscription sources<br/>(URLs returning proxy lists)"] -->|periodic fetch| SRV
    SRV["<b>fumox-server</b><br/>parse → pipeline → encode"] <--> DB[("SQLite (WAL)<br/>sources · proxies<br/>profiles · logs")]
    DB <--> PROBE["<b>fumox-probe</b><br/>health-check daemon"]
    PROBE <-->|"T2 tunnel checks<br/>(REST API)"| MEOW["<b>meow-rs</b><br/>proxy kernel"]
    SRV -->|"GET /sub/{id} · GET /src/{id}"| CLIENT["Your proxy client<br/>(Clash, v2rayN, sing-box…)"]
    ADMIN["Admin panel<br/>http://127.0.0.1:8081"] --> SRV
```

**On a request**, `GET /sub/{id}` assembles the profile's sources, applies the
pipeline (filter → rename → geo → health filter → dedup → sort), encodes the
result and answers. The rendered result is cached and refreshed in the
background (stale-while-revalidate).

**In the background**, `fumox-server` periodically re-fetches every enabled
source, reconciles parsed proxies with the database (new → insert, gone →
unlink; an `alive` proxy stays linked while the probe confirms it, see
alive-linger in [section 10](#10-health-checks-and-proxy-lifecycle)) and
journals each fetch. `fumox-probe` samples proxies and updates their health
status, which the health filter then uses. A failing source is backed off
exponentially (2 minutes, doubling, capped at 1 hour) so a dead URL is not
retried on every tick.

Two listeners, deliberately separated:

| Listener | Default address | Serves | Exposed? |
| --- | --- | --- | --- |
| Public | `0.0.0.0:8080` | `GET /sub/{id}`, `GET /src/{id}`, `GET /healthz` | Yes — clients poll this |
| Admin | `127.0.0.1:8081` | Admin panel (`/admin/*`) | Loopback only; reach it via SSH tunnel or TLS reverse proxy |

## 3. Key concepts

| Concept | Meaning |
| --- | --- |
| **Source** | A subscription URL plus fetch settings (TTL, encoding, headers, pipeline). |
| **Proxy** | One normalized proxy record. Its identity is a *fingerprint*, not its name. |
| **Fingerprint** | `sha256(scheme \| normalized host \| port \| credential \| security parameters)`. The display name is excluded, so renaming never creates a duplicate. |
| **Profile** | A named set of sources + processing rules + output format, served at `/sub/{id or slug}`. |
| **Slug** | Optional human-readable identifier for a source or profile (`/sub/my-list`). |
| **Pipeline** | JSON rules for filtering, renaming, geo-tagging, deduplicating and sorting. A source has its own; a profile can override it. |
| **Status** | `unknown`, `alive`, `ready`, `quarantine`, `removed` (see [section 10](#10-health-checks-and-proxy-lifecycle)). |
| **Quarantine & second chance** | A failing proxy is excluded from output, then re-checked after a configurable delay (1 hour by default). |
| **T1 / T2** | Health-check levels: T1 = direct TCP/TLS reachability; T2 = a real tunnel request through meow-rs. |

IDs and endpoint tokens are `nanoid(12)` strings over `A-Za-z0-9_-`.
`unknown` means no verdict yet (never checked, or an unprobeable scheme);
`alive` means the TCP/TLS check passed; `ready` means a T2 tunnel check passed
(credentials work and traffic flows). A failed tunnel check returns a `ready`
proxy to `alive`. `quarantine` and `removed` keep a proxy out of the output.

## 4. Quick start

Three ways to run Fumox; **Docker Compose is recommended**. On Podman the same
files work with `podman-compose`, or deploy as a systemd-managed podman pod
via quadlet units (see [`docker/README.md`](./docker/README.md)).

### Option A – Docker Compose (recommended)

Requirements: Docker with the Compose plugin.

```bash
git clone https://github.com/Viktor45/fumox.git
cd fumox

cp .env.example .env
# edit .env: set a real FUMOX_ADMIN__TOKEN
# for plain-HTTP panel access (http://127.0.0.1:8081) also set
# FUMOX_ADMIN__SECURE_COOKIES=false — compose defaults it to true and the
# browser silently drops the session cookie

docker compose up -d          # prebuilt images from GHCR
docker compose up -d --build  # ...or build server + meow wrapper from source
```

With `podman-compose`, use the same files:

```bash
podman-compose up -d
podman-compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

Images are pinned by digest in `docker-compose.yml` (`FUMOX_IMAGE` /
`FUMOX_MEOW_IMAGE` in `.env` override the pins). To upgrade, write the new
image refs into `.env` and run `docker compose pull && docker compose up -d`;
`--build` compiles local images instead. `latest` is updated by builds from
`main` and the newest stable release tag.

What you get:

- Subscriptions: `http://<host>:8080/sub/{id}`
- Admin panel: <http://127.0.0.1:8081/admin> (log in with the token from `.env`)
- Three containers: `server` (fumox-server), `probe` (fumox-probe), `meow`
  (meow-rs kernel for T2 checks)

Useful `.env` variables (all except the token are optional):

| Variable | Default | Purpose |
| --- | --- | --- |
| `FUMOX_ADMIN__TOKEN` | – (**required**) | Admin login token. Compose refuses to start without it. Without a real token the panel answers 404 — see [section 8](#8-configuration-reference). |
| `FUMOX_PUBLIC_PORT` | `8080` | Host port for the public listeners. |
| `FUMOX_ADMIN_PORT` | `8081` | Host port for the admin panel (loopback only, or `FUMOX_ADMIN_BIND`). |
| `FUMOX_MEOW__TEST_URL` | `https://www.gstatic.com/generate_204` | URL(s) for T2 delay tests; override if blocked in your region. One URL or a comma-separated list (see [section 8](#8-configuration-reference)). |
| `FUMOX_ADMIN__ALLOW_PRIVATE_URLS` | `false` | Allow source URLs pointing at private/loopback addresses (disables SSRF guard). Local testing only. |
| `FUMOX_ADMIN__SECURE_COOKIES` | `true` (compose) / `false` (file) | Add `; Secure` to the admin session cookie; set `false` in `.env` for plain HTTP. |
| `FUMOX_CONFIG_ACCESS` | `rw` | Mount mode for `./config` in the **server** container. `rw` lets the admin settings editor save `app.toml`; `ro` makes it read-only. The probe is always `:ro`. |
| `MEOW_VERSION` | `v0.33.3` | meow-rs release for **local builds** of the wrapper (`--build`). Must be an explicit tag (`latest` is refused); the two `MEOW_SHA256_*` variables carry the archive checksums. |

Notes:

- The admin port is published to `127.0.0.1` only. For remote access use an
  SSH tunnel (`ssh -L 8081:127.0.0.1:8081 host`) or a TLS reverse proxy;
  `docker/nginx/` holds a ready example.
- **Behind a reverse proxy**, set `trust_proxy_ips`,
  `trust_proxy_header` and `allowed_hosts` for both listeners — see the
  checklist in [section 13](#13-running-in-production--checklist).
- The SQLite database lives in the `fumox-data` volume. Under Compose, GeoLite2
  databases live in `fumox-geo` (`/shared/geo`), not `./config` — see
  [section 11](#11-geo-enrichment).
- meow-rs publishes no official Docker image; `docker/meow/Dockerfile` wraps
  the release binary and is pulled from GHCR or built with `--build`. Its REST
  API (port 9090) is reachable only from the probe on the internal network.
- **Upgrading the engine:** update `MEOW_VERSION` and both `MEOW_SHA256_*`
  values in `.env` (local builds) and in `docker/meow/Dockerfile` plus the
  workflow inputs (published image). `latest` is refused on both paths.
  `docker compose exec meow meow -v` prints the running version.
- **Smoke stand:** `scripts/smoke-up.sh` brings up an isolated copy on ports
  18080/18081 (`SMOKE_PUBLIC_PORT`, `SMOKE_BIND`, `SMOKE_ADMIN_PORT`),
  generates a token and runs basic checks; `scripts/smoke-down.sh` tears it
  down (add `--purge-volumes` to delete volumes).

### Option B – Pre-built container image

CI publishes a multi-arch image (`linux/amd64` + `linux/arm64`, with build
provenance) to GHCR on `v*` tags and manual dispatch:
`ghcr.io/viktor45/fumox`. A tag push adds `X.Y.Z` and `sha-<short>`, updating
`X.Y` for the newest release in that series and `latest` for the newest stable
release. A manual dispatch from `main` adds `main`, `sha-<short>` and `latest`;
other branches add `branch-<name>` and `sha-<short>`. There is no automatic
rebuild on push to `main`. The image ships **both** binaries; the server is the
default command, the probe is a command override.

```bash
# Server
docker run -d --name fumox \
  -e FUMOX_ADMIN__TOKEN=<secret> \
  -v fumox-config:/app/config -v fumox-data:/app/data \
  -p 8080:8080 -p 127.0.0.1:8081:8081 \
  ghcr.io/viktor45/fumox

# Probe (same image, shares the same volumes)
docker run -d --name fumox-probe \
  -v fumox-config:/app/config -v fumox-data:/app/data \
  ghcr.io/viktor45/fumox fumox-probe
```

Inside the image: config is `/app/config/app.toml`, the database is
`/app/data/fumox.db`, and the admin listener defaults to `0.0.0.0:8081` (the
compose file publishes it loopback-only). There is no curl/wget in the image;
point health probes at `GET /healthz` on port 8080. Use a random token:
`printf 'FUMOX_ADMIN__TOKEN=%s\n' "$(openssl rand -hex 32)"`.

**meow-rs is not part of this image.** It is a separate container
(`ghcr.io/viktor45/fumox-meow`, published manually). Give the probe a writable
`[meow].config_path` (the shared `fumox-meow` volume in Docker), point
`[meow].api_addr` at the kernel, and set the same controller secret
(`FUMOX_MEOW__API_TOKEN`) on both: a mismatch aborts every T2 batch. The probe
reloads the kernel by sending the YAML as a base64 `payload` of
`PUT /configs`, so meow-rs does not need to read `config_path`. Without
meow-rs only T1 checks run and no proxy reaches `ready`.

The wrapper image (`ghcr.io/viktor45/fumox-meow`) is published manually via
the `docker-meow.yml` workflow (dispatch from the Actions tab with
`meow_version` and both `meow_sha256_*` inputs). Each dispatch publishes the
`meow_version` value and `sha-<short>`; from `main` it also updates `main` and
`latest`. The Option A stack already references this image.

### Option C – Build from source

Requirements: Rust **≥ 1.98** (edition 2024); no SQLite dev package (sqlx
bundles SQLite), no OpenSSL (rustls), no frontend build step.

```bash
cargo build --release
# binaries: target/release/fumox-server and target/release/fumox-probe

./target/release/fumox-server            # subscriptions + admin panel
./target/release/fumox-probe             # health-check daemon (separate process)
```

CLI options:

```
fumox-server [OPTIONS]
  -c, --config <CONFIG>  Path to the TOML config file (outranks FUMOX_CONFIG)
      --health-check     Probe the running server's /healthz and exit 0 on
                         200, 1 otherwise (used by the container healthcheck)
  -h, --help             Print help
  -V, --version          Print version

fumox-probe [OPTIONS]
  -c, --config <CONFIG>  Path to the TOML config file (outranks FUMOX_CONFIG)
  -h, --help             Print help
  -V, --version          Print version
```

That is the entire CLI; everything else is configuration (see
[section 8](#how-configuration-is-resolved)). The server creates the database
and runs migrations on startup, then serves until SIGINT/SIGTERM, finishing
open requests for at most 10 seconds before dropping them. The probe opens no
listening sockets. For development:

```bash
cargo run -p fumox-server
cargo run -p fumox-probe
```

## 5. Your first subscription – step by step

Assuming the stack is running ([Quick start](#4-quick-start)).

1. **Log in.** Open <http://127.0.0.1:8081/admin> and enter your
   `[admin].token` (`FUMOX_ADMIN__TOKEN`). Pick your language on the login
   screen if you like; the choice is remembered.

2. **Add a source.** *Sources → New*. Paste the subscription URL, give it a
   name. Defaults are sensible: encoding `auto`, input format auto-detect,
   cache TTL 1 hour. Set **IP family** only if the host is reachable over one
   family. Save; the source is fetched immediately and shows how many proxies
   were found.

3. **Create a profile.** *Profiles → New*. Name it, tick its sources, pick the
   output format:
   - `uri_list`: plain text, one proxy link per line;
   - `base64`: the same list base64-encoded;
   - `clash`: Clash/Mihomo YAML config;
   - `sing_box`: sing-box JSON config.

   Optionally set a **slug** (`/sub/your-slug`), an **access token**, and
   **countries** (`DE, US`) to serve only proxies resolved to those countries.

4. **Copy the URL.** The profile card shows the subscription URL, e.g.
   `http://<host>:8080/sub/nNqRYHbOSqM5`. If the profile has an access token,
   append `?token=…` (or send `Authorization: Bearer …`) in your client.

5. **Watch it live.** The dashboard shows source/proxy counts, errors, top
   failure reasons over 24 h, and per-source aggregates; the *Proxies* browser
   lists every node with status, country and latency; the *Probe* page shows
   the daemon heartbeat and quarantine queue. Updates arrive over server-sent
   events.

From here Fumox keeps fetching sources (hourly by default) and the probe keeps
checking proxies; dead nodes drop out automatically.

### Source settings

| Field | Value format | Meaning |
| --- | --- | --- |
| Name | string, up to 200 characters | how the source is labelled in the panel |
| Slug | 2–64 chars: letters, digits, `-`, `_`, starting with a letter or digit | `/src/{slug}` path segment; empty = use the id |
| URL | `http(s)` subscription URL | where the feed is fetched from; private addresses are refused while `[admin].allow_private_urls = false` |
| Enabled | checkbox | disabled sources are not polled and stay out of the output |
| Response encoding | `auto`, `plain`, `base64` | `auto` detects the encoding from the response |
| Input format | empty (auto), `uri_list`, `clash_yaml`, `sing_box_json` | empty = detect automatically |
| IP family | empty (default), `any`, `ipv4`, `ipv6` | empty = `[fetch].ip_family`; a set family is strict |
| Protocols | list of scheme names (same set as above) | empty = take everything; otherwise only these schemes survive ingestion |
| Cache TTL | seconds, 60…86400, default 3600 | refresh period and cache freshness |
| Tags | comma-separated, e.g. `paid, eu` | labels for grouping sources |
| Headers | one per line, `Key: value` | extra HTTP headers; override `[fetch].user_agent` |

Cache TTL is the scheduler's period: a source is re-fetched once at least the
TTL has passed since its last successful fetch. Header values are masked in
the form; an unchanged masked value is kept, so type the value again to
replace it or reuse it under another header name.

## 6. Subscription endpoints

All public endpoints live on the public listener (default port **8080**).

| Endpoint | Description |
| --- | --- |
| `GET /sub/{id}` | Merged subscription for a **profile**. `{id}` is the profile id or slug. |
| `GET /src/{id}` | Parsed proxies of a **single source**. Only live tiers (`alive`, `ready`) are served — `unknown`, quarantined and removed proxies are left out even if the pipeline's health filter would pass them. `{id}` is the source id or slug. A source can carry its own access token; a profile's token does not extend to `/src`. |
| `GET /export/alive/{token}` | Every proxy in the `alive` tier as a plain `uri_list` (not the `ready` tier — that is `/export/ready`). |
| `GET /export/ready/{token}` | The `ready` tier only (latest T2 tunnel check succeeded, hysteria2 included). Same token, same shape. |
| `GET /healthz` | Liveness probe, returns `ok`. |

### The two export links

`/export/alive/{token}` and `/export/ready/{token}` are the public download
links shown on the admin *Import / Export* screen. They are not tied to a
profile: both share one **capability token**, a random 12-character id created
on first startup and stored in the database, so the links survive restarts.
*Regenerate link* replaces the token (both links die together). A wrong token
answers `404 link not found`, the same response as a `Host` outside
`[server].allowed_hosts`.

The format is fixed: plain `uri_list` (`text/plain`) with the metadata comment
block — never base64, Clash or sing-box. `?format=` is refused with `400`;
`?download` turns the answer into a file (`fumox-alive-YYYY-MM-DD.txt` /
`fumox-ready-YYYY-MM-DD.txt`). Both links are capped by
`[server].export_max_rows` and cached for 30 seconds (see
[section 7](#7-the-admin-panel)). They count against the public per-IP
`[server].rate_limit`; the strict `auth_fail_rate_limit` window belongs to
profile access tokens (which answer `403`), not to the export token (`404`).

### Access tokens

By default a profile endpoint is public to anyone who knows the URL: the
12-character random id is unguessable. A profile can have an **access token**;
then every request must present it as

```
GET /sub/{id}?token=<access_token>
```

or as a header:

```
Authorization: Bearer <access_token>
```

Missing or wrong token → `403 Forbidden`. Failed checks are rate limited per
IP (`auth_fail_rate_limit`); all public requests also hit the per-IP ceiling
(`rate_limit`).

The token is stored **as a SHA-256 hash**, never in plain text — the database,
backups and exports contain the hash, not the secret. In the edit form an
unchanged placeholder keeps the token and an empty field clears it; the
subscription link on the profile card carries no token, so append it yourself.

A **source** can have its own access token, which then guards `GET /src/{id}`
(`?token=…` or `Authorization: Bearer`). The two tokens are independent: a
profile token guards `/sub` only, and a source without its own token serves
its data publicly.

### Output formats

The format is a property of the profile: one profile, one format. The
`?format=` query parameter is **not supported** (`400`); create a second
profile if you need the same proxies in another format.

| Format | Content-Type | Notes |
| --- | --- | --- |
| `uri_list` | `text/plain` | Metadata comments, then one proxy URI per line |
| `base64` | `text/plain` | The URI list, base64-encoded |
| `clash` | `text/yaml` | Clash/Mihomo config, root key `proxies:` |
| `sing_box` | `application/json` | sing-box config, root key `outbounds:` |

Every plain `uri_list` output (`/sub` with `uri_list`, `/src`, alive export)
starts with a comment block:

```
# profile-title: My profile
# profile-update-interval: 6
# nodes count: 42
# generated by: fumox 0.3.0 at 2026-09-03T18:05:07Z
```

`profile-update-interval` is the recommended update cadence in whole hours
(from the member sources' cache TTL; the alive export always says `1`),
`nodes count` is the number of proxy lines served, and `generated by` carries
the server version and render time (UTC). Proxy clients skip `#` lines. Base64
profiles do not carry the block.

Clash supports vless, vmess, trojan, ss, hysteria2, socks5, snell and anytls;
sing-box has no outbound type for snell or anytls, and neither format supports
tuic, mieru or naive. Proxies of an unsupported scheme are skipped with a log
entry, not an error. Duplicate display names get suffixes: `Name`,
`Name (2)`, `Name (3)`…

When entries are skipped, the response carries
`X-Fumox-Warning: incompatible-entries-skipped` and the count in
`X-Fumox-Skipped`; Clash also adds `# skipped: N (unsupported scheme)`. The
warning header may carry several comma-separated values
(`parse-error, incompatible-entries-skipped`).

### Country filter

A profile can restrict its output to specific countries: list ISO 3166-1
alpha-2 codes in the profile form's **Countries** field (e.g. `DE, US`; order
and case don't matter). While non-empty, `/sub` serves only proxies whose
country was resolved from GeoIP; facts are stored at ingestion and backfilled
at startup.

Proxies whose country could **not** be determined are excluded while the
filter is active. An empty list turns the filter off; changes take effect on
the next client refresh.

### Response behavior (what your client sees)

| Situation | Response |
| --- | --- |
| Everything is fine | `200` + fresh data |
| Source temporarily down (`network`, `http_server`, `storage`) | `200` + stored snapshot, `X-Fumox-Stale: true`. On `/sub` any member source's class speaks for the whole profile; on `/src` only that source's own. |
| Source returned HTTP 200 but content doesn't parse (`parse_error`) | `200` + last good snapshot (or an empty valid config), `X-Fumox-Warning: parse-error` |
| Source permanently broken (`http_client`: 400/403/404/410) | The upstream status is passed through (`502` if no status recorded), not cached; on `/sub` the whole profile is short-circuited |
| All proxies quarantined/removed | `200` + valid **empty** config, `X-Fumox-Warning: all-proxies-quarantined` |
| Output format cannot express some entries | `200` + expressible entries, `X-Fumox-Warning: incompatible-entries-skipped`, `X-Fumox-Skipped: N` |
| Profile doesn't exist / disabled | `404` |
| Too many requests from one IP | `429 Too Many Requests` |
| Fumox itself is broken (DB down, bad config) | `500` |

Proxies in `quarantine` or `removed` never appear in output. Proxies with
status `unknown` (not checked yet, or unprobeable tuic/mieru) **are** included
in `/sub`; `/src` and the export links serve live tiers only (`alive` and
`ready`).

## 7. The admin panel

The admin panel is a server-rendered web UI (askama + HTMX; every page works
with JavaScript disabled). It listens on its **own** socket, by default
`127.0.0.1:8081`, separated from the public endpoints.

### Signing in

Enter the `[admin].token` value on the login screen. A successful login sets a
signed (HMAC) HttpOnly session cookie, valid for 7 days by default
(`session_ttl_hours`). Changing the token invalidates all sessions. An **empty
token** (or `enabled = false`) disables the panel: every `/admin/*` route
answers 404.

Built-in protections: CSRF tokens on every form, per-IP rate limiting
(`120/min` general, `5/min` on login), security headers
(`X-Frame-Options: DENY`, `Content-Security-Policy`, `nosniff`,
`Referrer-Policy: same-origin`), and secrets masked on every screen.

Secrets are masked wherever shown: proxy credentials as `user:sec…••••`,
credential-bearing parameters as `[redacted]`, and passwords or secret query
values inside a source URL. The stored URL keeps the real value; saving the
form without touching the field preserves it. A profile's access token is
stored hashed, so the panel never shows it; the token field never renders the
stored value and rejects tokens shorter than 16 characters.

### What's inside

| Screen | What you do there |
| --- | --- |
| **Dashboard** | Totals: sources (enabled/errored), profiles, proxies by status, 24 h fetch success rate, probe heartbeat, recent source errors; per-source table with counts in status order; top failure reasons of the last 24 h. Updates arrive over server-sent events. |
| **Sources** | Create/edit/enable/delete sources; *Refresh now*; per-source fetch log with error classes; the `/src/…` link; URL secrets masked. |
| **Profiles** | Create/edit profiles: source composition and order, output format, pipeline overrides, access token, slug; output preview (first 50 lines). |
| **Proxies** | Filterable browser (status, protocol, country, egress country, speed, source, search); paginated list; detail card with parameters, geo facts, Cloudflare egress facts, speed, lifecycle timestamps and probe history; *Reset status*; *Purge removed*. |
| **Fetch log** | Journal of every source fetch: time, status, bytes, proxies found, error class. |
| **Probe** | Daemon status: heartbeat, meow-rs status and live RSS, quarantine queue with scheduled second chances, history rotation panel, and measurement summary (speed/trace coverage and failures over 24 h). |
| **Diagnostics** | Invariant and pressure checks from the database analysis: removed proxies without a probe, post-removal journal writes, settled queue entries, quarantine limits, the `t2_unverified` refusal flood, removed-row links and database freelist. The same report is available as JSON at `/admin/diagnostics.json` (read-only, also accepts `Authorization: Bearer <admin token>` for monitoring). |
| **Import / Export** | Backup and migration of the whole configuration, plus the two public export links (see below). |
| **Settings** | Overview of the effective config grouped by owning process. Two keys are editable but not in the overview: `[server].export_max_rows` and `[geo].startup_download_budget_secs`; `[geo].download_urls` and `[geo].sha256` are file-only. Links to `/admin/settings/edit`, which edits `config/app.toml` in place (comments preserved), with a *Create from defaults* button when the file is missing. ENV overrides keep winning at runtime. |

### Times and timezones

Every timestamp in the panel is rendered in **your browser's timezone**,
formatted according to the interface language. Hover shows the original UTC
instant; with JavaScript disabled the UTC text (`YYYY-MM-DD HH:MM:SS`) is
shown. Stored data, exports and server logs remain UTC.

### Keyboard and screen reader

The panel works without a mouse and without JavaScript (the optional script
only adds live updates). Form errors are announced on the field they belong
to; the settings editor opens the tab holding the first error and marks every
tab with an error; confirmation dialogs focus the **cancel** button; toggles
and live badges announce state changes; destructive buttons say what they do.

### Deleting a source

Deleting a source disconnects its proxies without touching proxies another
source still feeds. What happens to the disconnected proxies depends on
`[ingest].drop_gate`: with `false` (conservative) nothing is retired — the
probe remains the authority on verified proxies and the priority queue on
unchecked ones; with `true` (strict) every orphan of that source is marked
`removed`. If the sweep fails, the source is still deleted and the warning
names the affected proxies in the log.

### Import and export

*Export* downloads all sources and profiles (composition, headers, access
tokens) as a versioned JSON file. Profile tokens are exported **as hashes**,
so the file never contains a working secret; import stores the same hash and
the endpoint keeps working for existing clients. *Import* uses
**create-new-only** semantics:

- imported objects get fresh ids; existing rows are never overwritten;
- profile composition is remapped onto the new source ids;
- slug collision → created without a slug (warning);
- missing source reference → dropped from composition (warning);
- one reference used by two source rows → rejected; repeated inside one
  profile's source list → kept once (first position);
- unresolvable URL → imported with a warning; private URL → rejected unless
  private URLs are allowed;
- validation is all-or-nothing (`422` with a list of problems, nothing
  written); the write is one transaction.

The import accepts at most **500 rows per table** and **256 KiB**; the limits
are shown next to the upload control. Exceeding them is refused with `422`
before parsing, as is a body without the `version` field. A successful import
redirects back with a toast of totals; warnings are logged one per line. An
export that exceeds the import limits stays complete but carries an
`import_limit` field naming the exceeded limit, and the server logs a warning.

The same screen shows the two **public download links** with live tier counts:

- `GET /export/alive/{token}` — every currently-alive proxy as plain
  `uri_list` (title `export/alive`, update interval `1` hour);
- `GET /export/ready/{token}` — the `ready` tier only (title `export/ready`).

Both links are snapshots, capped at **50 000 rows** (`[server].export_max_rows`)
and cached for **30 seconds**. A capped body adds
`# truncated: showing 50000 of 81234 — raise [server].export_max_rows`, logs
one warning per tier per 30 s, and sets `X-Fumox-Export-Total` and
`X-Fumox-Export-Truncated: true`. The live counts are not capped. Caching is
single-flighted, so a burst of downloads costs one render; a status change can
take up to 30 seconds to appear. *Download url_list* saves the body as a file;
*Regenerate link* rotates the shared token after confirmation (both links
change at once). If the token or counters cannot be read, the links block is
hidden and the reason logged. The import form accepts pasted JSON or a file
loaded into the same textarea; pasting works without JavaScript.

### Languages and themes

Russian (default) and English ship in the binary; the language is chosen on
the login screen and remembered in the `fumox_lang` cookie. To add a language,
copy a file from `locales/`, translate the values, save as `locales/<code>.toml`
(flat `"domain.key" = "text"` pairs) and restart — no rebuild needed. Files on
disk override embedded catalogs. Day/night themes are switched on the login
screen or top bar (`fumox_theme` cookie) and work without JavaScript.

## 8. Configuration reference

### How configuration is resolved

Three layers, later wins:

1. **Built-in defaults**: every key has one; Fumox runs with no config file.
2. **TOML file**: `--config / -c` → `FUMOX_CONFIG` env var →
   `config/app.toml` relative to the working directory. The file may be
   partial. A file named by the flag or variable must exist (a typo is a loud
   startup error); only the default location may be absent.
3. **Environment variables**: `FUMOX_SECTION__KEY`, double underscore between
   section and key:

   ```bash
   FUMOX_CONFIG=/etc/fumox/app.toml  # path to the TOML file
   FUMOX_ADMIN__TOKEN=secret          # [admin] token
   FUMOX_DATABASE__PATH=/data/f.db    # [database] path
   FUMOX_MEOW__API_ADDR=meow:9090     # [meow] api_addr
   ```

   Env overrides outrank the file at every leaf: strings, bools, integers and
   `SocketAddr` take the value as-is. `Vec<String>` overrides need a JSON
   array (e.g. `FUMOX_SERVER__TRUST_PROXY_IPS='["10.0.0.0/8"]'`), except where
   a custom deserializer accepts both (e.g. `[meow].test_url`).

The annotated reference file is [`config/app.toml`](./config/app.toml). The
tables below list built-in defaults from `crates/fumox-core/src/config.rs`;
the shipped `config/app.toml` has tuned values for some keys.

### Where relative paths point

Relative paths resolve against the **process working directory**, never the
config file's directory:

| Path | Default | Resolved against |
| --- | --- | --- |
| the config file itself (`--config`, `FUMOX_CONFIG`, default) | `config/app.toml` | working directory |
| `[database].path` | `fumox.db` | working directory |
| `[geo].db_dir` | `config` | working directory |
| `[admin].locales_dir` | `locales` | working directory |
| `[meow].config_path` | `config/meow.yaml` | working directory |

A service unit without `WorkingDirectory` starts in `/`, so relative paths
point at `/`. Prefer **absolute paths in the config**, or pin
`WorkingDirectory=/opt/fumox` in the unit.

### `[server]` – public listener

| Key | Default | Meaning |
| --- | --- | --- |
| `bind` | `"0.0.0.0:8080"` | Address of the public listener (`/sub`, `/src`, `/healthz`) |
| `rate_limit` | `"300/min"` | Per-IP ceiling for all public requests |
| `auth_fail_rate_limit` | `"30/min"` | Per-IP limit on failed access-token checks (403); exhausted → `429` |
| `trust_proxy_ips` | `[]` | CIDRs whose forwarding headers are honored for per-IP rate limiting and URL scheme. Empty = never trust forwarded headers |
| `trust_proxy_header` | `"none"` | Which forwarding header the trusted proxy writes: `"none"`, `"xff"` (`X-Forwarded-For` / `-Proto` / `-Host`), `"forwarded"` (RFC 7239), `"both"`. Only the declared family is read |
| `allowed_hosts` | `[]` | Hostnames/IPs allowed to reach the public listener, including export links. Empty = accept any `Host`. Entries are DNS names, IPv4 literals or bracketed IPv6 literals (`[::1]`); a spelled port is ignored (with a startup warning); matching is after lowercasing and port stripping |
| `export_max_rows` | `50000` | Row cap for one `/export/alive/{token}` or `/export/ready/{token}` body; clamped up to at least 1 (`0` serves one node). The body is cached 30 s; truncation is reported in the body and in `X-Fumox-Export-Truncated` / `X-Fumox-Export-Total` (see [section 7](#7-the-admin-panel)) |

### `[database]` – SQLite

| Key | Default | Meaning |
| --- | --- | --- |
| `path` | `"fumox.db"` | Database file path |
| `busy_timeout_ms` | `30000` | Wait for locks instead of failing. Keep it set: server and probe write to the same file |
| `max_connections` | `8` | Pool size |
| `allow_checksum_repair` | `false` | Re-stamp the checksum of an applied migration whose file changed. Off by default; with it off the server stops and names the version — re-stamp with `cargo run -p fumox-core --bin repair_migration_checksums -- <database path>`, or turn the flag on for one run |

### `[fetch]` – source fetching

| Key | Default | Meaning |
| --- | --- | --- |
| `connect_timeout_secs` | `10` | TCP connect timeout |
| `read_timeout_secs` | `30` | Response read timeout |
| `max_response_bytes` | `10485760` (10 MiB) | Response size cap (decompression-bomb guard) |
| `max_concurrency` | `4` | How many sources are fetched in parallel |
| `max_retries` | `2` | Retries for recoverable errors (`network`, `http_server`), capped at 16; the whole fetch has a three-minute budget |
| `retry_base_backoff_ms` | `500` | Exponential backoff base between retries |
| `user_agent` | `"fumox/<version>"` | User-Agent header; per-source `headers` override it |
| `ip_family` | `any` | Default IP family: `any` (dual-stack: IPv4 first, IPv6 fallback), `ipv4` or `ipv6`. A source inherits this unless it sets its own; a set family is strict |

### `[ingest]` – source ingestion

| Key | Default | Meaning |
| --- | --- | --- |
| `refresh_check_limit` | `50` | Newly inserted unknown proxies per source refresh queued for priority checking (`0` disables) |
| `drop_gate` | `true` | Drop-rules gate on alive-linger. `true`: a source with `drop` rules detaches proxies those rules would discard on the next refresh; `false`: every source lingers, the probe alone retires proxies |
| `removed_as_unknown` | `false` | Revive a `removed` proxy the feed still carries: resets it to pristine `unknown` and queues it again. `false`: `removed` is terminal (only *Reset status* or *Purge removed* + re-insert bring it back) |

### `[geo]` – geo enrichment

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch |
| `db_dir` | `"config"` | Directory containing `GeoLite2-{City,ASN}.mmdb`. The Compose stack overrides this to `/shared/geo` (`fumox-geo` volume) via `FUMOX_GEO__DB_DIR`, so `./config` is not scanned there; env outranks the file |
| `cache_max_entries` | `16384` | Host→geo cache size; entries also expire after 6 hours |
| `dns_timeout_secs` | `5` | DNS resolution timeout |
| `startup_download_budget_secs` | `60` | How long startup waits for the GeoLite2 download and startup geo backfill before listening; a slower download continues in the background and takes effect on the next start. `0` = do not wait; capped at 300 s (clamped with a startup warning) |
| `auto_download` | `true` | Whether GeoLite2 databases are downloaded at all. `false` = operator provides `.mmdb` files; Fumox never writes into `db_dir` and never waits at startup. Editable in the admin panel |
| `download_urls` | the public P3TERX releases | Download mirrors: file name → URL (`GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb`); see [section 11](#11-geo-enrichment). File-only |
| `sha256` | empty | Expected checksums: file name → SHA-256; verification described in [section 11](#11-geo-enrichment). File-only |

### `[network]` – name resolution and outbound measurements

| Key | Default | Meaning |
| --- | --- | --- |
| `dns_timeout_secs` | `0` | How long a source hostname may take to resolve (DNS lookup plus SSRF vetting). `0` = follow `[geo].dns_timeout_secs` |
| `speed_enabled` | `true` | Download-speed measurement through the proxy ([section 10](#10-health-checks-and-proxy-lifecycle)); a failure never changes a status |
| `speed_url` | `https://speed.cloudflare.com/__down?measId={rand}&bytes={bytes}` | Primary payload URL: `{bytes}` is required (payload size), `{rand}` expands to a fresh random number; unknown `{…}` placeholders are rejected at load |
| `speed_backup_url` | `https://speed.edgecompute.app/down?bytes={bytes}` | Backup payload URL, tried after a primary HTTP error (including 429) or connect/TLS/read failure; same placeholders; empty disables the backup |
| `speed_bytes` | `26214400` (25 MiB) | Payload size of one measurement |
| `speed_time_ceiling_secs` | `15` | Time ceiling of one download; an interrupted download yields a number over the bytes actually read |
| `speed_concurrency` | `4` | Parallel measurements per T2 batch (at most 16); listeners are declared in the kernel's startup config and discovered via `GET /listeners` |
| `speed_interval_secs` | `86400` | Minimum re-measure interval per proxy (24 h) |
| `trace_url` | `https://www.cloudflare.com/cdn-cgi/trace` | Trace request URL through the proxy; ip/colo/loc/warp are parsed from the `key=value` answer |
| `trace_fields` | `["ip", "colo", "loc", "warp", "http", "tls", "fl", "gateway"]` | Which trace fields to keep: the first four in dedicated columns, the rest in `trace_json`; an empty list turns the trace request off (and speed measurement with it) |

### `[admin]` – admin panel

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Master switch |
| `token` | `""` | Login secret. **Set it.** Empty or the `change-me` placeholder disables the panel (404) |
| `bind` | `"127.0.0.1:8081"` | Admin listener address. Keep it on loopback |
| `session_ttl_hours` | `168` | Session cookie lifetime (7 days) |
| `allow_private_urls` | `false` | SSRF guard: when false, source URLs may not resolve to loopback, RFC1918, link-local or cloud-metadata addresses (checked at save and every fetch; every redirect hop is re-vetted) |
| `rate_limit` | `"120/min"` | Per-IP limit for admin routes |
| `login_rate_limit` | `"5/min"` | Per-IP limit for the login form |
| `secure_cookies` | `false` | Add `; Secure` to the session cookie; enable behind an HTTPS reverse proxy. Plain-HTTP deployments must keep it `false` (browsers drop `Secure` cookies on `http://`). `config/app.toml` ships `false`, but `docker-compose.yml` defaults `FUMOX_ADMIN__SECURE_COOKIES` to `true`, so a plain-HTTP Compose install must set it to `false` in `.env` |
| `trust_proxy_ips` | `[]` | CIDRs whose forwarding headers are honored for admin rate limiting and rendered URL scheme |
| `trust_proxy_header` | `"none"` | Forwarding header family the trusted proxy writes: `"none"`, `"xff"`, `"forwarded"`, `"both"` |
| `allowed_hosts` | `[]` | Hostnames/IPs allowed to reach the admin listener; a foreign `Host` is refused with `400` on every panel route. Empty = accept any. Same entry forms as `[server].allowed_hosts` |
| `locales_dir` | `"locales"` | Directory with UI translation catalogs (`<code>.toml`) |

### `[probe]` – health-check daemon

| Key | Default | Meaning |
| --- | --- | --- |
| `cycle_interval_secs` | `60` | Scheduling cycle period |
| `sample_size` | `50` | T1/T2 sample size and per-cycle ceiling on quarantine checks |
| `fail_limit` | `3` | Consecutive failures before quarantine (T1 and T2 share one counter) |
| `connect_timeout_secs` | `10` | T1 TCP-connect timeout |
| `tls_timeout_secs` | `10` | T1 TLS-handshake timeout |
| `concurrency` | `8` | Parallel checks |
| `heartbeat_interval_secs` | `30` | How often the daemon writes its heartbeat |
| `second_chance_min_hours` | `1` | Second-chance window start, hours after quarantine |
| `second_chance_spread_hours` | `0` | Window width: check happens at `+1h + U(0..0h)`, i.e. exactly 1 h after quarantine with the defaults |
| `recheck_delays_secs` | `[900, 1800, 3600]` | Quarantine recheck ladder: 15 min → 30 min → 1 h |
| `queue_stale_days` | `7` | Lifetime of priority-queue entries |
| `allow_private_targets` | `false` | Probe SSRF guard: refuses loopback / link-local / RFC1918 / ULA targets from feeds. Blocked attempts are journaled; set `true` only on isolated test infrastructure |
| `backlog_target_drain_minutes` | `60` | Target drain time for the backlog banner (range 5…1440); past it the banner suggests values for `sample_size`, `concurrency`, `cycle_interval_secs` — see [Tuning probe throughput](#tuning-probe-throughput) |
| `retention_interval_secs` | `86400` | How often old history is purged |

### `[meow]` – meow-rs integration (T2)

| Key | Default | Meaning |
| --- | --- | --- |
| `api_addr` | `"127.0.0.1:9090"` | meow-rs REST API address (its external-controller) |
| `config_path` | `"config/meow.yaml"` | Where the probe writes the generated Clash config (in Docker: the shared volume). The reload sends the YAML as a base64 `payload`, so meow-rs does not need to read this path. The config repeats the controller secret (`api_token`) so reloads do not change the YAML secret; a kernel started with meow-rs's own `--secret` gets a document without the key on fallback. The file holds the secret next to proxy credentials (mode 0640 in the shared volume) |
| `test_url` | `["https://www.gstatic.com/generate_204"]` | URL(s) for delay tests: one URL, a TOML array or a comma-separated string; each must be an absolute `http(s)` URL. The probe draws one URL per cycle and uses it for every check of that cycle. If a whole batch fails (no success and more than one failure), the endpoint is treated as suspect: proxies with no prior T2 failure are marked unverified (`t2_unverified`), while proxies that already failed a T2 check are charged. Apple/iOS check URLs answer 200, not 204 |
| `timeout_secs` | `10` | Per-check timeout |
| `backoff_initial_secs` | `60` | Initial T2 backoff while meow-rs is unavailable (doubles per consecutive failure) |
| `backoff_max_secs` | `900` | T2 backoff ceiling (15 min); a dead meow-rs is never mistaken for dead proxies |
| `ipv6` | `false` | Rendered as `ipv6` in the generated meow config; under `false` meow-rs skips AAAA lookups and direct outbound answers IPv4-only. Only the *test URL* host goes through the resolver; proxy servers are pinned to vetted IP literals. Change only on IPv6-only egress or an AAAA-only test URL |

### `[retention]` – history rotation

| Key | Default | Meaning |
| --- | --- | --- |
| `probe_results_days` | `5` | Keep probe history for N days |
| `fetch_log_days` | `30` | Keep the fetch journal for N days |
| `removed_proxies_days` | `0` | Wipe proxies removed more than N days ago; `0` = off |

### `[log]` – console log levels

Both processes read the same file, so each has its own key. Levels: `error`,
`warn`, `info`, `debug`, `trace`. `RUST_LOG` with full `EnvFilter` directives
(e.g. `RUST_LOG=fumox_core=debug,info`) takes precedence when set;
`FUMOX_LOG__SERVER` / `FUMOX_LOG__PROBE` work as usual.

| Key | Default | Meaning |
| --- | --- | --- |
| `server` | `info` | Console level of `fumox-server` |
| `probe` | `info` | Console level of `fumox-probe`; `warn` silences the per-cycle «probe cycle done» line |

## 9. The processing pipeline

The pipeline is a versioned JSON document stored on a source and/or a profile
(the profile's pipeline overrides matching sections of the source's). All
sections are optional: `{}` (or no pipeline) means "pass through and
deduplicate by fingerprint". `"version": 1` is required.

```json
{
  "version": 1,
  "speed": { "min_mbps": 10, "max_age_secs": 86400 },
  "filter": {
    "protocols": ["vless", "trojan"],
    "exclude_protocols": ["naive"],
    "asns": ["24940", "AS13335"],
    "exclude_asns": ["9009"],
    "forbid_insecure": true
  },
  "drop": [
    { "match": "free|trial", "flags": "i" },
    { "match": "\\.cn$", "target": "host" },
    { "match": "^80$", "target": "port" },
    { "match": "^chrome$", "target": "param:fp" }
  ],
  "rename": [
    { "match": "^(.*?)\\s*\\|", "replace": "$1", "flags": "i" },
    { "match": "^chrome$", "replace": "firefox", "target": "param:fp" },
    { "match": "server1\\.tr$", "replace": "invalid.tr", "target": "host" },
    { "match": "^123$", "replace": "456", "target": "port" }
  ],
  "geo": { "enabled": true, "template": "{flag} {egress_flag} {loc} · {speed} · {asn} {egress_asn} · {colo}" },
  "health": { "exclude_statuses": ["quarantine", "removed"] },
  "dedup": { "by": "fingerprint" },
  "sort": { "by": "speed", "desc": false },
  "limit": { "count": 100 }
}
```

| Section | What it does | Fields and defaults |
| --- | --- | --- |
| `speed` | Download-speed threshold (stored measurements only) | `min_mbps`: 0…100000 or null; a proxy without a measurement is dropped. `max_age_secs`: 1…2592000 or null; older counts as missing, null = any age |
| `filter` | Keep/drop protocols, trace facts and AS numbers; drop proxies allowing insecure TLS | `protocols` / `exclude_protocols`: lists or null (= all); `colo` / `exclude_colo`: Cloudflare datacenter codes (case-insensitive); `loc` / `exclude_loc`: datacenter countries; `warp`: list of `on` / `off` / `plus` (other or missing fact is dropped); `egress_countries` / `egress_asns`: allowlists over server-derived egress geo (missing fact is dropped); `asns` / `exclude_asns`: AS lists or null matched against `geo_asn` (a row without one is resolved at serving time only when an ASN rule is in play; `"24940"` and `"AS24940"` both work); `forbid_insecure`: default `true`, drops truthy `insecure` / `allowInsecure` / `skip-cert-verify` / `allow_insecure` |
| `drop` | Discard matching proxies whole (never stored) | `match` (regex), `flags`, `target` (optional: `name` default, `host`, `port`, `param:KEY`, `asn`); an `asn` rule takes no `match`/`flags` and requires a non-empty `asns` list; rules are OR-ed; default `[]` |
| `rename` | Regex-based rewriting, applied in order | `match`, `replace`, `flags` (e.g. `"i"`), `target` (optional: `name` default, `host`, `port`, `param:KEY`); default `[]` |
| `geo` | Rewrite display names with geo data | `enabled` (default `true`), `template` (default `"{flag} {egress_flag} {loc} · {speed} · {asn} {egress_asn} · {colo}"`; placeholders in [section 11](#11-geo-enrichment)) |
| `health` | Drop proxies by status | `exclude_statuses`, default `["quarantine", "removed"]`; accepted values: `unknown`, `alive`, `ready`, `quarantine`, `removed` |
| `dedup` | Deduplication | `by`: only `"fingerprint"` in v1 |
| `sort` | Output ordering | `by`: `source` \| `name` \| `country` \| `latency` \| `speed` (null latencies, unknown countries and unmeasured rows go last; `speed` is fastest first by default, `desc` reverses); `desc`: default `false` |
| `limit` | Cap output size | `count`: integer ≥ 1. On a source: at most this many of its own proxies before merge. On a profile: at most this many in the final sorted list. A source cap does not limit a multi-source profile; `null`/omitted = no cap |

Validation is strict: unknown keys, a non-compiling regex or an invalid enum
value are rejected with a field error in the admin form; nothing is saved.
The admin form edits each section as "keep default", "explicit value" or
"drop section", and passes rule text verbatim (spaces included). A pipeline
the form cannot represent is edited as raw JSON, and an unrecognised value is
kept in the document and reported against its field rather than silently
reset.

A rule's optional `target` selects what its regex rewrites: `name` (default),
`host`, `port`, or `param:KEY` (first matching parameter, case-insensitive;
values matched in raw percent-encoded form). Host/port results are guarded on
serving: an empty host, a host with URI delimiters, or a port outside 0–65535
is skipped and the original kept. Rewriting `host`/`port`/`param` changes the
fingerprint at serving time; nodes rewritten to the same address merge at
dedup (first occurrence wins).

The `drop` section discards matching proxies entirely; they are never written
to the database. Rules use the same selectors as `rename` (`match`, `flags`,
`target`; no `replace`) and are OR-ed. The `asn` target takes no
`match`/`flags` and matches nothing when the ASN is unresolved. `drop` runs
twice, always before `rename`: at ingestion by the source's own pipeline (a
matching proxy is not stored, geo-resolved or queued; a corrupted config
fails closed as a parse error, and if every proxy matches the fetch is
recorded as a parse error) and on serving by the effective pipeline (so a
profile's `drop` works and a new rule hides stored rows immediately). Stored
proxies leave through the normal lifecycle: the next refresh unstamps them,
they unlink and, without another source, are marked `removed`; no hard
deletes. A proxy dropped by one source but published by another stays. The
admin dry run shows how many proxies the filters discarded.

The pipeline runs in a fixed order:
**parse → filter → drop → rename → geo → health-filter → merge + dedup → sort → encode.**

The insecure check (`filter.forbid_insecure`) runs twice: with the other
filters and again after `rename`, since renaming can introduce an insecure
switch.

## 10. Health checks and proxy lifecycle

`fumox-probe` runs an endless cycle (default every 60 s), each cycle in four
passes:

1. **Quarantine dues**: second chances and recheck-ladder steps whose moment
   has arrived, always re-checked through the T2 tunnel;
2. **Priority queue**: freshly inserted proxies queued by the server at source
   refresh time (up to `[ingest].refresh_check_limit` per refresh), drained
   newest first;
3. **T1**: a random sample of direct TCP-connect (plus TLS handshake where
   implied) checks over `unknown`/`alive` proxies;
4. **T2**: real tunnel checks through meow-rs — the probe writes a Clash
   config with the batch, hot-reloads meow-rs via `PUT /configs`, then
   measures delay via `GET /proxies/{name}/delay` against one URL drawn from
   `[meow].test_url`. The sample covers `alive` and `ready` proxies plus
   never-checked `unknown` hysteria2, ordered by recency (never-checked first,
   then oldest check first).

The priority queue gives new proxies a first check within one cycle.
Unprobeable schemes are never queued, and a proxy that leaves `unknown`
through the random path drops out of the queue.

| Level | What it proves | Applies to |
| --- | --- | --- |
| **T1** (TCP/TLS) | The server is reachable at `host:port` | vless, vmess, trojan, ss, socks5, naive |
| **T2** (tunnel) | The proxy actually works: credentials valid, traffic flows | vless, vmess, trojan, ss, hysteria2, socks5, snell, anytls |

QUIC protocols (hysteria2, tuic) skip T1: a TCP connect to a UDP port proves
nothing. A fresh `unknown` hysteria2 goes straight into the T2 sample.
Quarantine has no T1 at all: every recheck is a T2 tunnel check, regardless of
scheme; success returns the row to `ready` with a clean slate, failure
advances the recheck ladder. A quarantined row the tunnel engine cannot
express (tuic, mieru, unparseable scheme) is journaled as unverifiable and
walks the ladder to `removed`. **tuic and mieru are unprobeable altogether**:
they keep status `unknown` forever, pass health filters, and are badged
"unprobeable" in the admin panel.

### Measurements: the Cloudflare trace and the download speed

After a successful delay verdict, every row of a T2 batch passes diagnostic
measurements (`[network].speed_enabled`, on by default) through a pinned
listener, so no measurement request bypasses the tunnel. A failed measurement
never touches the status, failure counter or quarantine.

1. **Trace** (`[network].trace_url`, default
   `https://www.cloudflare.com/cdn-cgi/trace`): `ip`/`colo`/`loc`/`warp` are
   stored in the proxy's columns and the other configured fields
   (`[network].trace_fields`) into `trace_json`. A failed trace skips the
   speed measurement for that cycle.
2. **Speed** (`[network].speed_url`, backup `[network].speed_backup_url`): a
   streamed download without writing to disk, payload `[network].speed_bytes`
   (25 MiB), time ceiling `[network].speed_time_ceiling_secs` (15 s). The
   result is Mbps in `speed_mbps` with a `speed_at` stamp; on a primary HTTP
   error (including 429) or connect/TLS/read failure the probe retries once
   against the backup URL.

Re-measuring happens at most every `[network].speed_interval_secs` (24 h).
The server derives egress geo (`egress_country`/`egress_asn`) from the egress
IP in the background — the probe has no access to GeoLite2.

These facts feed the pipeline: `speed.min_mbps` and `max_age_secs`,
`colo`/`loc`/`warp`/`egress_countries`/`egress_asns` filters,
`sort.by = "speed"`, and the `{speed}`, `{colo}`, `{loc}`, `{warp}`,
`{egress_flag}`, `{egress_country}`, `{egress_asn}` name placeholders.

### The status state machine

```mermaid
stateDiagram-v2
    [*] --> unknown : new proxy appears in a source
    unknown --> alive : a T1 check succeeds
    unknown --> ready : a T2 check succeeds
    alive --> ready : a T2 check succeeds
    ready --> alive : a T2 check fails
    unknown --> quarantine : fail_limit consecutive failures
    alive --> quarantine : fail_limit consecutive failures
    ready --> quarantine : fail_limit consecutive failures
    quarantine --> ready : a tunnel recheck succeeds
    quarantine --> removed : second chance and every ladder step fail
    note right of unknown
        hysteria2 skips T1
        and goes straight to T2
    end note
    note right of quarantine
        no T1 in quarantine:
        every recheck is a T2 tunnel check
    end note
```

- **Success returns the proxy to service; T2 verdicts have priority.** A T1
  success leaves the proxy `alive` (a `ready` row stays `ready`); a T2 success
  promotes it to `ready`. A T2 success and a second-chance revival clear the
  failure counter; a T1 success clears it only when the last failure was T1. A
  dead tunnel keeps accumulating failures until `fail_limit`, even while T1
  passes.
- **Quarantine.** `fail_limit` (default 3) consecutive failures move an
  `unknown`, `alive` or `ready` proxy to `quarantine`; it disappears from
  subscriptions immediately.
- **Second chance.** At a random moment in **[1 h, 1 h]** after quarantine
  (`quarantined_at + second_chance_min_hours + U(0..second_chance_spread_hours)`;
  with the shipped defaults 1 h and 0 h spread this is exactly 1 h after
  quarantine, drawn once and stored), the proxy is re-checked via T2. Success → `ready`
  with a clean slate; an inexpressible row is charged like a failed recheck.
- **Recheck ladder.** After a failed second chance the proxy walks
  `[probe].recheck_delays_secs` (default 15 min → 30 min → 1 h); failing the
  last step → `removed`. Any success → `ready`. When a whole revival batch
  fails at once, only rows that already failed a T2 check before are charged.
  The ladder length is arbitrary (up to 16 steps of at most 30 days); an empty
  list removes the proxy right after the failed second chance. With defaults
  the path takes ~1 h 45 min after quarantine (1 h second chance + 15 min +
  30 min + 1 h ladder).
- **Removed is not deleted.** Removed proxies stay in the database until
  purged. While `[ingest].removed_as_unknown` is `false` (default), a
  re-appearing proxy is not reset; ways back are *Reset status* on the card,
  or *Purge removed* plus the next fetch.
- **Reset status only resets what the probe can pick up.** It returns the row
  to pristine `unknown` and queues it, but only does anything for a proxy the
  probe will check (not a row with no source link or an unprobeable scheme).
  Re-insert through a source rather than pressing the button again.
- **Disappearing from a source does not retire a live proxy (alive-linger).**
  A refresh that no longer sees a proxy keeps its link while the proxy is
  `alive`, `ready`, `unknown` or `quarantine`; the probe alone decides when it
  leaves. Exception: a source with `drop` rules when `[ingest].drop_gate` is
  `true` (default) retires already-stored matches on the next refresh.
  Deleting a source never lingers.

All state-machine keys live in `config/app.toml` or `FUMOX_*` variables and
apply after restarting the owning process; effective values are shown on the
*Settings* page. Keys: `[probe].fail_limit`, `second_chance_min_hours`,
`second_chance_spread_hours`, `recheck_delays_secs`, `cycle_interval_secs`,
`sample_size`, `connect_timeout_secs`, `tls_timeout_secs`, `concurrency`,
`queue_stale_days`, `allow_private_targets`, `[ingest].refresh_check_limit`,
`drop_gate`, `removed_as_unknown`, `[meow].timeout_secs`,
`backoff_initial_secs`, `backoff_max_secs`.

### Editing `config/app.toml` from the panel

`/admin/settings/edit` is a form-based editor backed by
[`toml_edit`](https://crates.io/crates/toml_edit) that writes the file in
place, preserving comments. Editing is **restart-required**: server and probe
re-read the file at startup. `FUMOX_SECTION__KEY` environment variables still
win over file values.

The form shows the **file's** values, not the running ones. A setting
overridden by the environment renders read-only, is listed above the form and
is left out of the write; unset the variable to edit it again. Rotating
`[admin].token` or flipping `secure_cookies` invalidates every active session
on the next request; plan such changes for a quiet window.

Safety rules:

- Missing `config/app.toml`: **Edit** is hidden and **Create from defaults**
  writes a copy of the reference config (never overwrites an existing file).
- Unwritable file: the editor renders disabled with a red banner explaining
  why (same banner on the overview).
- Validation is one-shot per save: invalid `bind`, out-of-range durations,
  unknown enums, empty required lists surface as field errors (`422`); nothing
  is written until valid.
- A checkbox the browser did not post leaves its setting alone; an unchecked
  box is an explicit "off".
- The would-be config is validated against the loader before writing; a file
  the binaries would refuse is rejected with the reason and the file on disk
  stays unchanged.
- An empty admin-token field keeps the current token. A token change
  invalidates every session.
- If the file cannot be read at all, the editor shows a banner and renders the
  running values instead of the file's.
- The write is atomic via a temp file and rename; if the filesystem forces a
  fallback, both paths log a warning — back the file up before the next save.

If meow-rs is down, T2 backs off exponentially and proxy statuses are left
untouched; T1 and the server are unaffected. All lifecycle state lives in
SQLite, so the daemon is restart-safe.

### Tuning probe throughput

When the quarantine pool grows faster than cycles drain it, `/admin/probe`
shows a banner with the heuristic and suggested parameter changes. Three knobs
drive throughput:

| Knob | Effect | When to touch |
| --- | --- | --- |
| `[probe].sample_size` | Rows a cycle takes from the queue before concurrency | First lever, main throughput control — but a longer cycle and more load on meow-rs |
| `[probe].concurrency` | Parallel checks within a cycle | Only when one cycle no longer fits `cycle_interval_secs` |
| `[probe].cycle_interval_secs` | How often a new cycle starts | Tighten only after `sample_size` is already large |

The banner models:

```
retire_per_cycle = min(sample_size, due_count)
lane             = ceil(retire_per_cycle / concurrency)
                   × (connect_timeout_secs + tls_timeout_secs)
period           = max(cycle_interval_secs, lane)
drain_minutes    = ceil(quarantine_count / retire_per_cycle) × period / 60
```

`due_count` is how many quarantined rows have `ladder_at` in the past — a big
queue is not by itself a backlog, because recently quarantined rows are not
due for 1 h with the shipped defaults. If `retire_per_cycle` is 0, the banner reports what the cycle
took and how much is due. The model assumes every due row passes; failed
rechecks stay in the queue, so a sick queue drains slower. When `drain_minutes`
exceeds `[probe].backlog_target_drain_minutes` (default 60), the banner offers
consistent values for `sample_size` (capped at 500 and `due_count`),
`concurrency` (up to 64) and `cycle_interval_secs` (never below 5 s).

`fail_limit`, `recheck_delays_secs`, `second_chance_*`, `queue_stale_days` and
`[meow]` backoff are inflow controls, not throughput controls. Heartbeats are
considered dead after `max(period, 5) × 3`; `queue_stale_days = 0` behaves as
1 in the banner.

## 11. Geo enrichment

Fumox can prepend geographic information to proxy display names using the free
MaxMind GeoLite2 databases (`GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`).
`GeoLite2-Country.mmdb` is not read. If no database can be opened, geo
enrichment disables itself (a warning is logged) and everything else keeps
working.

**Automatic download.** At startup the server checks `[geo].db_dir` and
downloads any database that is missing, broken or older than a month from the
built-in P3TERX release mirror — no MaxMind account or license key needed. It
waits at most `[geo].startup_download_budget_secs` before serving; a slower
download continues in the background and takes effect on the next start. Set
`[geo].auto_download = false` to provide files yourself.

**Manual setup** (optional; e.g. with your own MaxMind license): register at
<https://www.maxmind.com/en/geolite2/signup>, download from
[Account → Manage License Keys / Download Databases](https://dev.maxmind.com/geoip/docs/databases/),
and place `GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb` in `[geo].db_dir`.
Under Compose the shipped stack overrides `[geo].db_dir` to `/shared/geo`
(the `fumox-geo` volume) via `FUMOX_GEO__DB_DIR`, so `./config` is not read
there: copy files into the volume or remove the override.

**Mirrors and verification.** `[geo].download_urls` maps file names to URLs;
point it at MaxMind's servers if you have a license key (put the key in the
URL or basic auth). If a mirror fails, the log names the file and reason and
the run continues without geo enrichment. A file whose SHA-256 is listed in
`[geo].sha256` is installed only on a match (mismatch leaves the previous
database); a file without a checksum is validated by MaxMind metadata, so a
valid database from another provider is kept and only corrupt files or HTML
error pages are refused.

**Health.** `/healthz` answers with two lines: the first says whether the
process and database answer, the second names the geo state
(`geo: off | no databases | degraded | ready`). `degraded` means only the ASN
database is open (no country). A profile with a country allowlist is the one
hard dependency on geo: with geo enabled, such a profile and no City database
aborts startup with a message naming the state and directory.

**Name templates.** `geo.template` (default
`"{flag} {egress_flag} {loc} · {speed} · {asn} {egress_asn} · {colo}"`)
supports these placeholders; all can be combined:

| Placeholder | Meaning | Data source |
| --- | --- | --- |
| `{flag}` | Country flag emoji | City database |
| `{country}` | Country name (falls back to ISO code) | City database |
| `{city}` | City name | City database |
| `{asn}` | AS number as `AS12345` | ASN database |
| `{asn_org}` | AS organization name | ASN database |
| `{name}` | Original display name | – |
| `{speed}` | Speed measurement in Mbps, one decimal (`42.3`) | Probe measurement |
| `{colo}` | Cloudflare datacenter from trace (`FRA`) | Probe trace facts |
| `{loc}` | Datacenter country from trace (`DE`) | Probe trace facts |
| `{warp}` | WARP state from trace (`on`/`off`/`plus`) | Probe trace facts |
| `{egress_flag}` | Flag emoji of the egress IP's country | Server egress geo |
| `{egress_country}` | ISO code of the egress IP's country | Server egress geo |
| `{egress_asn}` | AS number of the egress IP as `AS12345` | Server egress geo |

A placeholder with no data collapses to nothing; extra whitespace and dangling
separators are cleaned up. DNS and geo lookups are cached (unresolved names
for ten minutes; unknown hosts for six hours). Unknown placeholders and empty
templates are rejected at save/load. `{name}` inserts the original display
name exactly where it appears; it is never appended automatically.

**Stored geo facts.** Country, city and ASN are persisted at ingestion and
backfilled at startup for rows ingested before a database existed. This feeds
the admin panel (country filter, *Geography* block), so facts appear after the
next refresh or restart even if no subscription was requested. A fresh lookup
that returns nothing never erases stored facts; a failed host is left alone
for six hours before the backfill retries it.

**Egress geo.** A proxy has two addresses: the connection host and the egress
IP seen by Cloudflare in the probe's trace request. The server derives
`egress_country`, `egress_asn` and `egress_asn_org` in a background pass over
the same GeoLite2 databases, with the same six-hour retry and never-erase
rules. Egress filters and `{egress_*}` placeholders stay empty until the first
trace request writes an `egress_ip`.

## 12. Data, backups, retention

- **Storage.** One SQLite file in WAL mode, containing proxy credentials in
  plaintext. It is created with `0600` permissions; restrict directory access.
- **Backups.** Use the WAL-safe online backup, not a raw copy:

  ```bash
  sqlite3 fumox.db ".backup /backups/fumox-$(date +%F).db"
  ```

- **Growth control.** The probe purges history automatically: `probe_results`
  older than 5 days and `fetch_log` older than 30 days by default
  (`[retention]`). The server also sweeps shared journals on the
  `[probe].retention_interval_secs` cadence. Removed proxies accumulate until
  you press *Purge removed*.
- **Configuration backup.** Use the admin panel's *Export*.
- **Timestamps** are Unix epoch seconds, UTC; the admin panel renders them in
  your browser's timezone.

### Backups under Docker Compose

Under Compose the database lives in the `fumox-data` volume at
`/app/data/fumox.db` (the image sets `FUMOX_DATABASE__PATH`). The image has no
`sqlite3` CLI, so run a one-shot container of the server service and install
it for the run:

```bash
STAMP="$(date +%F)"
mkdir -p backups
docker compose run --rm --no-deps --user root \
  -v "$PWD/backups:/backups" \
  --entrypoint sh server \
  -c "apk add --no-cache sqlite >/dev/null && sqlite3 /app/data/fumox.db '.backup /backups/fumox-${STAMP}.db'"
```

**Copying `fumox.db` is not a backup.** In WAL mode the newest rows may sit
in `fumox.db-wal`, and a live copy can be torn. Either use `.backup`, or stop
server and probe and copy `fumox.db`, `fumox.db-wal` and `fumox.db-shm`
together.

### Repair and restore scripts

Three operator tools; all take a backup first and refuse to write over
something they do not understand.

- **`scripts/revive-xhttp-proxies.sh --restore <backup> [db]`** restores a
  backup over the database. It refuses a missing path (`exit 66`), an empty,
  damaged, foreign-schema or symlinked backup (`exit 67`), and refuses to run
  while another process has the database open (`exit 75`) unless
  `FUMOX_REVIVE_CONFIRM_STOPPED=1` confirms the daemon is stopped. It stages
  and renames into place, verifies the size, and rolls back to its own
  snapshot on a short copy.
- **`scripts/repair-geo-stamps.sh [db]`** clears the `geo_*` columns so the
  startup backfill resolves them again from each row's host. **Stop the
  server and probe before running and restart the server afterwards** (the
  backfill runs at process start). The script refuses while a server or probe
  process is visible.
- **`cargo run -p fumox-core --bin repair_migration_checksums -- <db>`**
  re-stamps the checksum of an applied migration whose file changed. It
  refuses a dirty migration or a never-applied version, and fails when the WAL
  cannot be checkpointed. Alternative:
  `[database].allow_checksum_repair = true` for one run.

Migrations of server and probe are serialised by a lock file next to the
database (`fumox.db-migrate.lock`); it is advisory and safe to leave in place.

## 13. Running in production – checklist

- [ ] Strong `[admin].token` set (the default is empty and the panel answers
      404 until a real token is configured; Compose requires
      `FUMOX_ADMIN__TOKEN`); `secure_cookies = true` behind HTTPS.
- [ ] Admin listener stays on loopback; external access only through a TLS
      reverse proxy or SSH tunnel.
- [ ] **Behind a reverse proxy:** set `[server].trust_proxy_ips` and
      `[admin].trust_proxy_ips` to the proxy's CIDR; set
      `[server].trust_proxy_header` and `[admin].trust_proxy_header` to the
      header family the proxy writes (`"xff"`, `"forwarded"` or `"both"`);
      set `[server].allowed_hosts` and `[admin].allowed_hosts` to the served
      hostname. Without them, per-IP rate limiting collapses to the proxy's
      IP, rendered links stay `http`, and a spoofed `Host` can poison admin
      and export URLs. If the panel is reached on a different host (loopback
      in Compose), add that host to `[server].allowed_hosts` too, or the
      export links built from it answer 404.
- [ ] **Behind a reverse proxy:** forward the original `Host` unchanged
      (nginx: `proxy_set_header Host $host;`; the `docker/nginx/` example
      does). The admin panel rejects cross-site requests with `403`
      (`err.cross_site`) before auth, CSRF and rate limiting; non-browser
      integrations that send `Origin` must send the panel's origin or omit
      it.
- [ ] `allow_private_urls = false` (SSRF protection). The shipped
      `config/app.toml` sets it to `true`, so change it unless you have a
      trusted-internal-source reason. `[probe].allow_private_targets` ships
      `false`; `true` is an explicit opt-in for isolated test setups.
- [ ] One `fumox-server` + one `fumox-probe` against the same database;
      `busy_timeout_ms` stays set.
- [ ] meow-rs runs as its own long-lived service with its REST API at
      `[meow].api_addr`; `[meow].config_path` is writable by the probe; the
      kernel uses the same controller secret as `[meow].api_token`.
- [ ] `[meow].test_url` is reachable from your proxies' networks.
- [ ] Geo enrichment works: `[geo].db_dir` is writable (under Compose
      `/shared/geo`), or files are provided with `auto_download = false`.
- [ ] Regular DB backups via `sqlite3 ".backup"`.
- [ ] Process supervision with automatic restart (`systemd`, Docker
      `restart: unless-stopped`). Both binaries shut down gracefully on
      SIGTERM.

Minimal systemd unit:

```ini
# /etc/systemd/system/fumox-server.service
[Unit]
Description=Fumox subscription server
After=network-online.target

[Service]
ExecStart=/opt/fumox/fumox-server --config /etc/fumox/app.toml
WorkingDirectory=/opt/fumox
Restart=always
User=fumox

[Install]
WantedBy=multi-user.target
```

Give the probe an identical unit with `fumox-probe`; meow-rs gets its own.
`WorkingDirectory` matters because relative config paths resolve against it.

## 14. Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Admin panel returns 404 everywhere | `[admin].token` is empty or `enabled = false`: the panel is intentionally inert. Set a token and restart. |
| Can't reach the admin panel from another machine | It binds to `127.0.0.1` by design. Use `ssh -L 8081:127.0.0.1:8081 host` or a reverse proxy. |
| After a successful login you are redirected to `/admin/login` | `[admin].secure_cookies` is `true` over plain HTTP: the browser drops the `Secure` cookie. Set `FUMOX_ADMIN__SECURE_COOKIES=false` in `.env` or `[admin].secure_cookies = false`, and log in again. |
| Admin panel answers 403 (`err.cross_site`) | The request was classified as cross-site. Behind a proxy, forward `Host` unchanged; non-browser clients must send the panel's origin or omit `Origin`. |
| `/sub/…` returns 403 | The profile has an access token: add `?token=…` or the `Authorization: Bearer` header. |
| `/sub/…?format=clash` returns 400 | `?format=` is forbidden by design. Create a separate profile. |
| Subscription is empty with `X-Fumox-Warning: all-proxies-quarantined` | Every proxy failed its checks. Check the *Probe* page and `[meow].test_url` reachability. |
| `X-Fumox-Stale: true` header | Some sources are temporarily unreachable; last good data is being served. The fetch log shows which and why. |
| Source shows `parse_error` | The source returned HTTP 200 but unparseable content. The last good snapshot is served meanwhile. |
| Source shows `storage` | The database refused the write; a fault on this side, not the upstream. |
| Source won't save: "private URL" error | The URL resolves to a private address and `allow_private_urls` is false. |
| No country flags in names | `.mmdb` missing from `[geo].db_dir` or `[geo].enabled = false`. Under Compose the directory is `/shared/geo`, not `./config`; the second `/healthz` line names the geo state. |
| Export link 404s on *Import / Export*, *Sources* or *Profiles* | The link uses the panel's host, which the public listener doesn't serve. Add it to `[server].allowed_hosts`. |
| GeoLite2 file placed in `./config` is ignored | Compose sets `FUMOX_GEO__DB_DIR=/shared/geo`, and env outranks `config/app.toml`. Use the `fumox-geo` volume or remove the override. |
| GeoLite2 download fails | The mirror is unreachable, rate-limited or its asset was withdrawn. Put the `.mmdb` files into `[geo].db_dir`, point `[geo].download_urls` at another mirror, or set `[geo].auto_download = false`. |
| T2 checks never run, probe logs mention meow backoff | meow-rs is down or `[meow].api_addr` is wrong. In Docker it must be `meow:9090`; the probe's `config_path` must be writable (`/shared/meow/meow.yaml` under Compose). |
| T2 checks never run, log says "changing the controller secret requires a restart" | meow-rs and `[meow].api_token` disagree on the controller secret. Give the kernel the same secret (`FUMOX_MEOW__API_TOKEN`) and restart it. A kernel started with meow-rs's `--secret` needs no change. |
| `SQLITE_BUSY` errors in logs | `busy_timeout_ms` was removed or set too low. Restore the default (30000). |
| Server stops at boot: "applied migration N differs from the file" | A migration file changed after it was applied. Re-stamp with `cargo run -p fumox-core --bin repair_migration_checksums -- <db path>`, or start once with `[database].allow_checksum_repair = true`. |
| `scripts/revive-xhttp-proxies.sh --restore` exits 75 / 67 | Exit 75: the database is still open — stop the daemon or set `FUMOX_REVIVE_CONFIRM_STOPPED=1`. Exit 67: the backup is empty, damaged or not a Fumox database; nothing was touched. |
| Container dies at start: `exec /usr/local/bin/fumox-server: not found` | The binary was built against glibc while the runtime base is Alpine (musl). The shipped image carries a statically linked musl binary — rebuild the image instead of adding a foreign binary. |
| Compose refuses to start: "set FUMOX_ADMIN__TOKEN" | Create `.env` from `.env.example` and set the token. |

## 15. Where to read more

| Document | Contents |
| --- | --- |
| [`README.md`](./README.md) / [`README.ru.md`](./README.ru.md) | Project overview, minimal quick start |
| [`config/app.toml`](./config/app.toml) | Annotated reference configuration |
