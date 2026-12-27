# Fumox

*Русская версия: [README.ru.md](./README.ru.md)*

Fumox fetches proxy lists from many sources, filters and refines them in real time, and serves clean, structured subscriptions to clients.

## Quick Start

**Fastest start: prebuilt images from GHCR** (multi-arch `linux/amd64` + `linux/arm64`, build-provenance attested):

```bash
cp .env.example .env   # set a real FUMOX_ADMIN__TOKEN
docker compose up -d   # pulls the images and starts the whole stack
```

Subscriptions: `http://<host>:8080/sub/{id}` · admin panel: <http://127.0.0.1:8081/admin> (log in with the token).

**Build from source instead?** Add `--build` to compile the images locally, or run the binaries without containers:

```bash
docker compose up -d --build

cargo build                 # tests: cargo test
cargo run -p fumox-server   # subscription server + admin panel (http://127.0.0.1:8081/admin)
cargo run -p fumox-probe    # proxy health-check daemon
```

On Podman, use `podman-compose up -d` with the same Compose files, or run the stack as a systemd-managed podman pod (quadlet units or a kube-play manifest) — see [`docker/README.md`](./docker/README.md).
Configuration lives in [`config/app.toml`](./config/app.toml); every key has a default and can be overridden through the environment with `FUMOX_SECTION__KEY` (e.g. `FUMOX_ADMIN__TOKEN=secret`).

## Geo enrichment

Geo enrichment uses MaxMind GeoLite2 databases (`.mmdb`, not part of the repository) and **the server downloads them itself**: at startup it checks `[geo].db_dir` (default `config/`) and fetches any database that is missing, broken or older than a month, waiting at most `[geo].startup_download_budget_secs` (60 s) before serving; a slower download continues in the background and takes effect on the next start.

To ship your own files (e.g. with your own MaxMind license, sign up at <https://www.maxmind.com/en/geolite2/signup>), place `GeoLite2-City.mmdb` (country/city facts) and `GeoLite2-ASN.mmdb` (AS numbers/organizations) in `[geo].db_dir`; `GeoLite2-Country.mmdb` is not read. **The shipped Compose stack overrides the directory to `/shared/geo`** (`FUMOX_GEO__DB_DIR`), so copy files into the `fumox-geo` volume (`docker compose cp GeoLite2-City.mmdb server:/shared/geo/`), or remove the override and set `[geo].db_dir`.

Without a database file, geo enrichment disables itself automatically (a warning is logged) and the server keeps running. See [section 11 of the user guide](./USERGUIDE.md#11-geo-enrichment).

## Security

- `[admin].token` is the only critical secret on a fresh install: change it before exposing the admin panel beyond `127.0.0.1`.
- **Behind a reverse proxy**, set `[server].trust_proxy_ips` / `[admin].trust_proxy_ips` to the proxy's CIDR and `[server].allowed_hosts` / `[admin].allowed_hosts` to your public hostname. Without them, per-IP rate limiting collapses to the proxy's single IP, and a spoofed `Host` header can put attacker-controlled URLs into the panel and export links. Both default to `[]` for direct connections.
- `[admin].secure_cookies` (or `FUMOX_ADMIN__SECURE_COOKIES`): keep `false` for plain-HTTP access (`http://127.0.0.1:8081`), since browsers drop `Secure` cookies over `http://`. Set `true` only when TLS terminates at a proxy. The file default is `false`, but `docker-compose.yml` defaults the env override to `true`, so a plain-HTTP Compose install must set `FUMOX_ADMIN__SECURE_COOKIES=false` in `.env`.

See the [production checklist](./USERGUIDE.md#13-running-in-production--checklist) for the full setup.

## Documentation

Start with the **[User Guide](./USERGUIDE.md)**: deployment (Docker Compose, container image, source), configuration reference, subscriptions, admin panel, and troubleshooting. Russian version: [USERGUIDE.ru.md](./USERGUIDE.ru.md).

## License

This project is licensed under the MIT License — see the LICENSE file for details.

All trademarks are the property of their respective owners.

- [meow-rs](https://github.com/meow-rs/meow-rs) — a high-performance Rust implementation of the mihomo (Clash Meta) proxy kernel.

Database Copyright (c) [MaxMind](https://www.maxmind.com/), Inc.
- [GeoLite2 End User License Agreement](https://www.maxmind.com/en/geolite2/eula)
- [GeoIP2 End User License Agreement](https://www.maxmind.com/en/end-user-license-agreement)
- [Creative Commons Corporation Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/)
