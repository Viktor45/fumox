# Quadlet (podman/systemd): running Fumox without docker compose

Quadlet-unit equivalents of `docker-compose.yml`: systemd manages the same
three containers (fumox-server, fumox-probe, meow-rs), split over two pods so
the proxy kernel cannot reach the admin panel. Two variants:

| Folder | Variant | When it fits |
| --- | --- | --- |
| `quadlet/` | `fumox.pod` + `fumox-worker.pod` + three `.container` + three `.volume` | The native quadlet way: explicit units, per-container volume mounts, per-service status |
| `kube/` | `fumox.kube` + `fumox-pod.yaml` | A single k8s-shaped manifest; handy if YAML is what you know best |

Requires podman ≥ 4.4 (5.x preferred). Rootless podman is assumed; rootful
differences are at the end. The pods publish plain HTTP only: terminate HTTPS
with a reverse proxy in front of the server listener (`docker/nginx/` holds a
ready example; see "HTTPS for quadlet/kube").

## Preparation (both variants)

Quadlet does not build images: units reference the images named on their
`Image=` lines. Prepare them either way:

**Option 1: pull the published GHCR images:**

```sh
podman pull ghcr.io/viktor45/fumox:latest
podman tag ghcr.io/viktor45/fumox:latest localhost/fumox:local
podman pull ghcr.io/viktor45/fumox-meow:latest
podman tag ghcr.io/viktor45/fumox-meow:latest localhost/fumox-meow:local
```

`ghcr.io/viktor45/fumox` is published by `.github/workflows/docker.yml` on
`v*` tags and manual dispatch (no automatic rebuild on push to `main`);
`ghcr.io/viktor45/fumox-meow` is published manually by `docker-meow.yml`.

A tag is a mutable pointer, so units that name GHCR directly pin by digest
(`fumox-meow.container` carries a `@sha256:…` pin matching
`docker-compose.yml`). The `localhost/*:local` names are for building and
development only: before a real start, replace them with a digest —
`podman pull ghcr.io/viktor45/fumox@sha256:<digest>` (take the digest from
the release page or from
`podman inspect --format '{{.Digest}}' ghcr.io/viktor45/fumox-meow:latest`
after pulling).

**Option 2: build from source** (from the repository root):

```sh
podman build -t localhost/fumox:local .
podman build -t localhost/fumox-meow:local docker/meow
```

The configuration directory (only `app.toml`; GeoLite2 `.mmdb` files do not go
here, see below) must live at a stable absolute path, e.g. `~/fumox/config`:

```sh
mkdir -p ~/fumox/config
cp config/app.toml ~/fumox/config/
```

### Tokens and secrets

Two independent secrets, never stored together:

| Secret | Read by | Purpose |
| --- | --- | --- |
| `FUMOX_ADMIN__TOKEN` | the server only | admin panel login token |
| `FUMOX_MEOW__API_TOKEN` | the probe and the kernel | meow-rs external-controller secret |

The server also reads the shared env file, so it sees the controller secret
too; the admin token is never in it. Generate both randomly — `change-me` is
**not** a token (the server refuses to start with it on a non-loopback bind,
and an empty value disables the panel entirely):

```sh
printf 'FUMOX_ADMIN__TOKEN=%s\n' "$(openssl rand -hex 32)"
printf 'FUMOX_MEOW__API_TOKEN=%s\n' "$(openssl rand -hex 32)"
```

The controller secret may contain only `[A-Za-z0-9._-]`; the kernel entrypoint
refuses anything else. Variant A keeps them in two env files, variant B in two
`podman secret`s; files are created with mode 600.

### Geo enrichment and the shared volumes

Both variants set `FUMOX_GEO__DB_DIR=/shared/geo`, a volume belonging to the
server alone (`fumox-geo.volume` / `fumox-geo` PVC), so `.mmdb` files dropped
into the config directory are never scanned. The server downloads the GeoLite2
databases there at startup, so the manual step is optional; to ship your own
files, copy them into that volume (`podman volume mount fumox-geo` prints the
host path).

The kernel's configuration exchange is a separate volume (`fumox-meow`): the
probe renders the T2 batch to `/shared/meow/meow.yaml` and hot-reloads the
kernel through its REST API, sending the YAML as a base64 payload (so meow-rs
does not need to read that path).

### Cookie security on plain HTTP

The admin panel is published on `127.0.0.1:8081` over plain HTTP, so
`[admin].secure_cookies` must stay `false`; otherwise the browser drops the
`Secure` session cookie and every login redirects back to `/admin/login`.
Override only when TLS terminates at a reverse proxy:

- variant A: `FUMOX_ADMIN__SECURE_COOKIES=true` in `fumox-admin.env`
- variant B: `FUMOX_ADMIN__SECURE_COOKIES=true` in the `fumox-admin` secret

Env outranks the file. Rotating `[admin].token` or flipping `secure_cookies`
invalidates every active session on the next request.

## Variant A: `quadlet/` (recommended)

1. Environment variables — two files, one per audience:

   ```sh
   mkdir -p ~/.config/fumox
   install -m 600 docker/quadlet/fumox.env.example ~/.config/fumox/fumox.env
   install -m 600 docker/quadlet/fumox-admin.env.example ~/.config/fumox/fumox-admin.env
   $EDITOR ~/.config/fumox/fumox.env          # FUMOX_MEOW__API_TOKEN
   $EDITOR ~/.config/fumox/fumox-admin.env    # FUMOX_ADMIN__TOKEN
   ```

   `fumox.env` holds shared runtime variables (controller secret, optionally
   `FUMOX_CONFIG`, `FUMOX_MEOW__TEST_URL`,
   `FUMOX_PROBE__ALLOW_PRIVATE_TARGETS`); `fumox-admin.env` holds panel
   variables (login token, cookie flag, SSRF guard for source URLs) and is
   read by the server only. `FUMOX_CONFIG` is the TOML config path inside the
   container (default `/app/config/app.toml`). Unit-level `Environment=`
   values outrank these files.

2. Install the units:

   ```sh
   mkdir -p ~/.config/containers/systemd
   cp docker/quadlet/fumox.pod docker/quadlet/fumox-worker.pod \
      docker/quadlet/*.volume docker/quadlet/*.container \
      ~/.config/containers/systemd/
   systemctl --user daemon-reload
   systemctl --user start fumox-pod.service        # the server
   systemctl --user start fumox-worker-pod.service  # the probe + the kernel
   ```

3. Autostart without an active login session: `loginctl enable-linger $USER`.

Check: `curl -s http://127.0.0.1:8080/healthz` → `ok`; admin panel at
<http://127.0.0.1:8081/admin> (loopback only, same as compose). Logs:
`journalctl --user -u fumox-server -u fumox-probe -u fumox-meow -f`.

The pod units order after `network-online.target`, which in a user session
usually has nothing behind it. The daemons tolerate an early start (the probe
retries the database and kernel with backoff). If your host brings the network
up late and start must wait for it, order the units against your user-level
network service.

### The two pods, and what runs when

`fumox.pod` holds the server alone; `fumox-worker.pod` holds the probe and
the kernel. They exchange nothing over the network: server and probe talk
through the shared SQLite volume, probe and kernel through the shared config
volume. Both pods start at once; the server migrates the schema before binding
its listeners, and the probe reads proxies from the database without needing
the server up. Both apply the schema on startup, and SQLite serializes the
writers — the probe retries on lock contention instead of crashing.

### Editing `app.toml` from the admin panel

`fumox-server.container` mounts the config directory as `:rw,z`, so the admin
*Edit settings* page writes `/app/config/app.toml` in place. Both server and
probe must be restarted after a save. `fumox-probe.container` stays read-only.
To disable the editor, change the server mount to `:ro,z`; the page renders
disabled with a banner.

## Variant B: `kube/`

1. Images: as above.
2. The two env secrets (the `.env` equivalent):

   ```sh
   printf 'FUMOX_ADMIN__TOKEN=%s\n' "$(openssl rand -hex 32)" \
     | podman secret create fumox-admin -
   printf 'FUMOX_MEOW__API_TOKEN=%s\n' "$(openssl rand -hex 32)" \
     | podman secret create fumox-env -
   ```

   `fumox-env` carries what the probe and kernel share (controller secret,
   optionally `FUMOX_MEOW__TEST_URL` / `FUMOX_PROBE__ALLOW_PRIVATE_TARGETS`);
   `fumox-admin` carries the panel token and is attached to the server only.

3. In `fumox-pod.yaml` adjust the `config` directory `hostPath` (currently
   `/opt/fumox/config`).
4. Install and start:

   ```sh
   cp docker/kube/fumox.kube docker/kube/fumox-pod.yaml \
      ~/.config/containers/systemd/
   systemctl --user daemon-reload
   systemctl --user start fumox.service
   ```

On first start podman backs the `fumox-data`, `fumox-geo` and `fumox-meow`
PVCs with named volumes. The admin port is declared with
`hostIP: 127.0.0.1`; verify with `podman port fumox` (older podman releases
without `hostIP` support publish 8081 on every interface — close it with a
firewall or upgrade).

### Checks and logs

```sh
curl -s http://127.0.0.1:8080/healthz    # → ok
podman ps -a                             # pods and containers
podman port fumox                        # published ports (8081 loopback-only)
podman logs -f fumox                     # the server container
podman logs -f fumox-worker-probe        # the probe (kernel: fumox-worker-meow)
journalctl --user -u fumox.service -f    # the systemd unit the .kube generates
```

A broken manifest is diagnosed without touching the stack:
`podman kube play --dry-run docker/kube/fumox-pod.yaml` reports errors; after
`systemctl --user stop fumox.service`, reset with
`podman kube down docker/kube/fumox-pod.yaml` (PVC-backed volumes survive,
the hostPath config is yours).

### Start order and the cold start

`podman kube play` starts both pods at once. An init container cannot wait for
the server (init containers run before app containers, so waiting on
`/healthz` would deadlock), and the probe does not depend on the server.
The server migrates and binds; the probe waits for the database with backoff
and begins its cycles. Neither container exits, so the restart count stays 0.

## HTTPS for quadlet/kube

`docker/nginx/` holds a parameterized nginx image that terminates TLS in front
of both listeners:

| Variable | Compose | Podman pod (inside `fumox.pod`) |
| --- | --- | --- |
| `FUMOX_UPSTREAM_PUBLIC` | `server:8080` | `127.0.0.1:8080` |
| `FUMOX_UPSTREAM_ADMIN` | `server:8081` | `127.0.0.1:8081` |
| `FUMOX_SERVER_NAME` | your domain | your domain |

The flavour is chosen at build time:

```sh
# compose (the default flavour)
podman build -t localhost/fumox-nginx:local docker/nginx

# podman: nginx runs INSIDE the server pod, next to the server
podman build --build-arg NGINX_FLAVOUR=podman \
  -t localhost/fumox-nginx:local docker/nginx
```

With `proxy_pass` through a variable, nginx does not pool upstream keepalive
connections; each proxied request opens a fresh TCP connection. That is fine
for periodic subscription pulls and the admin panel; at higher scale raise
`worker_connections` and watch TIME_WAIT on the Fumox side.

To run nginx inside the server pod (quadlet), the pod publishes the TLS ports;
add to `fumox.pod` and reload:

```ini
PublishPort=80:80
PublishPort=443:443
```

```sh
systemctl --user daemon-reload
systemctl --user restart fumox-pod.service
```

Then start the front:

```sh
podman run -d --name fumox-nginx \
  --network pod:fumox \
  --read-only \
  --tmpfs /var/cache/nginx:rw,noexec,nosuid,nodev,mode=1777,size=32m \
  --tmpfs /var/run:rw,noexec,nosuid,nodev,mode=1777,size=8m \
  -v ~/fumox/certs:/certs:ro \
  -e FUMOX_UPSTREAM_PUBLIC=127.0.0.1:8080 \
  -e FUMOX_UPSTREAM_ADMIN=127.0.0.1:8081 \
  -e FUMOX_SERVER_NAME=fumox.example.com \
  localhost/fumox-nginx:local
```

The kube variant is the same idea in YAML: nginx becomes a third container of
the `fumox` pod (sharing its network namespace), and the pod publishes the
port:

```yaml
    - name: nginx
      image: localhost/fumox-nginx:local
      env:
        - name: FUMOX_UPSTREAM_PUBLIC
          value: "127.0.0.1:8080"
        - name: FUMOX_UPSTREAM_ADMIN
          value: "127.0.0.1:8081"
        - name: FUMOX_SERVER_NAME
          value: fumox.example.com
      ports:
        - containerPort: 443
          hostPort: 443
          protocol: TCP
      volumeMounts:
        - name: certs
          mountPath: /certs
          readOnly: true
```

(The `certs` volume is a `hostPath` to the directory with `fullchain.pem` and
`privkey.pem`.)

Fumox itself decides which host names are accepted via
`[server].allowed_hosts`; nginx normalizes `Host`, so a crafted header cannot
end up in generated links. The front writes `X-Forwarded-*`, so tell the
server which family to trust and which addresses may write it:

```toml
[server]
trust_proxy_ips   = ["172.20.0.0/16"]   # the subnet the front sits on
trust_proxy_header = "xff"              # the family nginx writes
allowed_hosts     = ["fumox.example.com"]

[admin]
trust_proxy_ips   = ["172.20.0.0/16"]
trust_proxy_header = "xff"
allowed_hosts     = ["fumox.example.com"]
```

The canonical name must be on both lists; a `trust_proxy_ips` without a
`trust_proxy_header` is reported in the startup log.

## Differences from docker compose

- `FUMOX_MEOW__API_ADDR: meow:9090` → `127.0.0.1:9090`: a pod shares one
  network namespace, so there are no per-service DNS names. 9090 is not
  published, same as compose.
- Compose has two networks (`default` + `meow`); the pod layout achieves the
  same separation by splitting the pods.
- Images are pulled from GHCR or built manually (`podman build`); compose does
  both for you (`up -d` pulls, `up --build` builds).
- Podman named volumes (`fumox-data`, `fumox-geo`, `fumox-meow`) are not the
  same storage as Docker's. Migrating the DB from compose:

  ```sh
  docker volume ls | grep fumox          # a name like <project>_fumox-data
  podman volume mount fumox-data         # path is printed
  cp "$(docker volume inspect <name> --format '{{ .Mountpoint }}')/fumox.db" \
     "$(podman volume mount fumox-data)/"
  podman volume unmount fumox-data
  ```

  (the Docker volume mountpoint may require root; on macOS/OrbStack the data
  lives inside the Docker VM.)
- `restart: unless-stopped` → `Restart=always` with `RestartSec=5` in
  `[Service]` (`on-failure` would leave a clean exit down, unlike compose).
- The `FUMOX_ADMIN__TOKEN` secret lives in `~/.config/fumox/fumox-admin.env`
  (variant A) or a `podman secret` (variant B), not in `.env`.

## Upgrading

**Back up the database first.** The server migrates the schema at startup; a
failed migration leaves a half-applied schema. Copy `fumox.db` (and its
`-wal` / `-shm` siblings) out of the volume before restarting, e.g. with
`podman volume mount fumox-data` and `cp`.

With GHCR images (option 1 of Preparation):

```sh
podman pull ghcr.io/viktor45/fumox:latest
podman tag ghcr.io/viktor45/fumox:latest localhost/fumox:local
systemctl --user restart fumox-pod.service        # variant B: fumox.service
systemctl --user restart fumox-worker-pod.service  # variant B: the same unit
```

With units that name GHCR directly (no retagging), pull and restart:

```sh
podman pull ghcr.io/viktor45/fumox:0.3.0
systemctl --user restart fumox-pod.service
```

With locally built images:

```sh
git pull
podman build -t localhost/fumox:local .
systemctl --user restart fumox-pod.service        # variant B: fumox.service
systemctl --user restart fumox-worker-pod.service  # variant B: the same unit
```

(The `fumox-meow` wrapper is refreshed the same way when you want a newer
meow-rs release.)

## Rootful (system podman)

The same files go into `/etc/containers/systemd/`; `%h` then expands to
`/root` (adjust `EnvironmentFile=` and volume paths to system-wide
locations), replace `default.target` with `multi-user.target` in `[Install]`,
and manage it with `systemctl daemon-reload && systemctl start fumox-pod`
(without `--user`).
