# Quadlet (podman/systemd): развертывание Fumox без docker compose

Эквиваленты `docker-compose.yml` в виде quadlet-юнитов: systemd управляет теми
же тремя контейнерами (fumox-server, fumox-probe, meow-rs), разнесенными по
двум подам, чтобы прокси-ядро не могло дотянуться до админки. Два варианта:

| Папка | Вариант | Когда удобен |
| --- | --- | --- |
| `quadlet/` | `fumox.pod` + `fumox-worker.pod` + три `.container` + три `.volume` | Нативный quadlet: явные юниты, точечные volume-монты, статус каждого сервиса |
| `kube/` | `fumox.kube` + `fumox-pod.yaml` | Один манифест, близкий к k8s; удобно, если YAML привычнее |

Нужен podman ≥ 4.4 (лучше 5.x). По умолчанию все описано для **rootless**;
отличия для root в конце. Поды публикуют только HTTP: HTTPS терминирует
обратный прокси перед слушателем сервера (готовый пример в `docker/nginx/`, см.
«HTTPS для quadlet/kube»).

## Подготовка (для обоих вариантов)

Quadlet не собирает образы: юниты ссылаются на образы из строк `Image=`.
Подготовьте их любым способом:

**Способ 1: готовые образы из GHCR:**

```sh
podman pull ghcr.io/viktor45/fumox:latest
podman tag ghcr.io/viktor45/fumox:latest localhost/fumox:local
podman pull ghcr.io/viktor45/fumox-meow:latest
podman tag ghcr.io/viktor45/fumox-meow:latest localhost/fumox-meow:local
```

`ghcr.io/viktor45/fumox` публикуется workflow `.github/workflows/docker.yml`
по тегам `v*` и вручную через `workflow_dispatch` (автосборки по push в
`main` нет); `ghcr.io/viktor45/fumox-meow` публикуется вручную workflow'ом
`docker-meow.yml`.

Тег — изменяемый указатель, поэтому юниты, называющие GHCR напрямую, пиннят
образ по digest (`fumox-meow.container` содержит `@sha256:…` — тот же пин,
что в `docker-compose.yml`). Имена `localhost/*:local` — только для сборки и
разработки: перед настоящим запуском замените тег на digest —
`podman pull ghcr.io/viktor45/fumox@sha256:<digest>` (digest берется со
страницы релиза или из
`podman inspect --format '{{.Digest}}' ghcr.io/viktor45/fumox-meow:latest`
после pull).

**Способ 2: сборка из исходников** (из корня репозитория):

```sh
podman build -t localhost/fumox:local .
podman build -t localhost/fumox-meow:local docker/meow
```

Каталог конфигурации (только `app.toml`; файлы GeoLite2 `.mmdb` сюда **не**
кладутся, см. ниже) должен лежать по стабильному абсолютному пути, например
`~/fumox/config`:

```sh
mkdir -p ~/fumox/config
cp config/app.toml ~/fumox/config/
```

### Токены и секреты

Два независимых секрета, никогда не лежащих рядом:

| Секрет | Кто читает | Назначение |
| --- | --- | --- |
| `FUMOX_ADMIN__TOKEN` | только сервер | токен входа в админку |
| `FUMOX_MEOW__API_TOKEN` | probe и ядро | секрет внешнего контроллера meow-rs |

Сервер тоже читает общий файл окружения, поэтому секрет контроллера видит и
он; токена админки в нем нет. Генерируйте оба случайно — `change-me` **не**
является токеном (сервер не стартует с ним на не-loopback адресе, а пустое
значение выключает админку):

```sh
printf 'FUMOX_ADMIN__TOKEN=%s\n' "$(openssl rand -hex 32)"
printf 'FUMOX_MEOW__API_TOKEN=%s\n' "$(openssl rand -hex 32)"
```

Секрет контроллера может содержать только `[A-Za-z0-9._-]`; entrypoint ядра
отвергает остальное. Вариант A хранит их в двух файлах окружения, вариант B —
в двух `podman secret`; файлы создаются с правами 600.

### Гео-обогащение и общие volume-ы

Оба варианта задают `FUMOX_GEO__DB_DIR=/shared/geo` — volume, принадлежащий
одному серверу (`fumox-geo.volume` / PVC `fumox-geo`), поэтому `.mmdb` в
каталоге конфигурации никогда не сканируются. Сервер сам скачивает базы
GeoLite2 туда при старте, так что ручной шаг опционален; чтобы положить свои
файлы, скопируйте их в этот volume (`podman volume mount fumox-geo` печатает
путь на хосте).

Обмен конфигурацией ядра — отдельный volume (`fumox-meow`): probe рендерит
T2-пакет в `/shared/meow/meow.yaml` и горячо перезагружает ядро через REST
API, передавая YAML как base64 payload (meow-rs не обязан читать этот путь).

### Безопасность cookie на plain HTTP

Админка публикуется на `127.0.0.1:8081` по plain HTTP, поэтому
`[admin].secure_cookies` должен оставаться `false`; иначе браузер отбрасывает
`Secure`-cookie сессии и каждый вход редиректит на `/admin/login`. Включайте
только при TLS-терминации на reverse-proxy:

- вариант A: `FUMOX_ADMIN__SECURE_COOKIES=true` в `fumox-admin.env`
- вариант B: `FUMOX_ADMIN__SECURE_COOKIES=true` в секрете `fumox-admin`

ENV приоритетнее файла. Смена `[admin].token` или `secure_cookies`
инвалидирует все активные сессии на следующем запросе.

## Вариант A: `quadlet/` (рекомендуется)

1. Переменные окружения — два файла, по одному на аудиторию:

   ```sh
   mkdir -p ~/.config/fumox
   install -m 600 docker/quadlet/fumox.env.example ~/.config/fumox/fumox.env
   install -m 600 docker/quadlet/fumox-admin.env.example ~/.config/fumox/fumox-admin.env
   $EDITOR ~/.config/fumox/fumox.env          # FUMOX_MEOW__API_TOKEN
   $EDITOR ~/.config/fumox/fumox-admin.env    # FUMOX_ADMIN__TOKEN
   ```

   `fumox.env` хранит общие переменные (секрет контроллера, опционально
   `FUMOX_CONFIG`, `FUMOX_MEOW__TEST_URL`,
   `FUMOX_PROBE__ALLOW_PRIVATE_TARGETS`); `fumox-admin.env` — переменные
   админки (токен, флаг cookie, SSRF-guard для URL источников), его читает
   только сервер. `FUMOX_CONFIG` — путь к TOML-файлу внутри контейнера (по
   умолчанию `/app/config/app.toml`). `Environment=` в юните сильнее файлов.

2. Установить юниты:

   ```sh
   mkdir -p ~/.config/containers/systemd
   cp docker/quadlet/fumox.pod docker/quadlet/fumox-worker.pod \
      docker/quadlet/*.volume docker/quadlet/*.container \
      ~/.config/containers/systemd/
   systemctl --user daemon-reload
   systemctl --user start fumox-pod.service        # сервер
   systemctl --user start fumox-worker-pod.service  # probe и ядро
   ```

3. Автостарт без активной сессии: `loginctl enable-linger $USER`.

Проверка: `curl -s http://127.0.0.1:8080/healthz` → `ok`; админка
<http://127.0.0.1:8081/admin> (только loopback, как и в compose). Логи:
`journalctl --user -u fumox-server -u fumox-probe -u fumox-meow -f`.

Pod-юниты упорядочиваются после `network-online.target`, за которым в
пользовательской сессии обычно ничего нет. Демоны переносят ранний старт
(probe повторяет обращения к базе и ядру с backoff). Если хост поднимает сеть
поздно и старт должен ее ждать, упорядочьте юниты против вашего
пользовательского сервиса сети.

### Два пода и кто что запускает

`fumox.pod` содержит только сервер; `fumox-worker.pod` — probe и ядро. По сети
они не общаются: сервер и probe работают через общий том SQLite, probe и ядро —
через общий том с конфигом. Оба пода стартуют одновременно; сервер мигрирует
схему до того, как открывает слушатели, а probe читает прокси из базы, не
нуждаясь в работающем сервере. Схему применяют обе стороны, SQLite
сериализует писателей — probe повторяет попытку при блокировке, а не падает.

### Правка `app.toml` из админки

`fumox-server.container` монтирует каталог конфига как `:rw,z`, поэтому
страница *Edit settings* пишет `/app/config/app.toml` на месте. После
сохранения нужно перезапустить server и probe. `fumox-probe.container` остается
read-only. Чтобы выключить редактор, поменяйте в server-юните `:rw,z` на
`:ro,z`; страница отрендерится с заблокированными контролами и баннером.

## Вариант B: `kube/`

1. Образы: как выше.
2. Два секрета с переменными (`.env`-аналог):

   ```sh
   printf 'FUMOX_ADMIN__TOKEN=%s\n' "$(openssl rand -hex 32)" \
     | podman secret create fumox-admin -
   printf 'FUMOX_MEOW__API_TOKEN=%s\n' "$(openssl rand -hex 32)" \
     | podman secret create fumox-env -
   ```

   `fumox-env` несет общее для probe и ядра (секрет контроллера, опционально
   `FUMOX_MEOW__TEST_URL` / `FUMOX_PROBE__ALLOW_PRIVATE_TARGETS`);
   `fumox-admin` — токен входа, подключен только к контейнеру сервера.

3. В `fumox-pod.yaml` поправьте `hostPath` каталога `config` (сейчас
   `/opt/fumox/config`).
4. Установить и запустить:

   ```sh
   cp docker/kube/fumox.kube docker/kube/fumox-pod.yaml \
      ~/.config/containers/systemd/
   systemctl --user daemon-reload
   systemctl --user start fumox.service
   ```

PVC `fumox-data`, `fumox-geo` и `fumox-meow` при первом старте podman
создает как именованные volume-ы. Админ-порт объявлен с `hostIP: 127.0.0.1`;
проверьте `podman port fumox` (старые podman без `hostIP` публикуют 8081 на
все интерфейсы — закройте фаерволом или обновитесь).

### Проверка и логи

```sh
curl -s http://127.0.0.1:8080/healthz    # → ok
podman ps -a                             # поды и контейнеры
podman port fumox                        # порты (8081 — только loopback)
podman logs -f fumox                     # контейнер сервера
podman logs -f fumox-worker-probe        # probe (ядро: fumox-worker-meow)
journalctl --user -u fumox.service -f    # systemd-юнит, который генерирует .kube
```

Сломанный манифест диагностируется без запуска:
`podman kube play --dry-run docker/kube/fumox-pod.yaml`; после
`systemctl --user stop fumox.service` сброс —
`podman kube down docker/kube/fumox-pod.yaml` (PVC-тома переживают, hostPath
остается ваш).

### Порядок старта и холодный старт

`podman kube play` поднимает контейнеры обоих подов одновременно. Init-контейнер
не может ждать сервер (они выполняются до прикладных, ожидание `/healthz`
замкнуло бы под в deadlock), а probe от сервера не зависит. Сервер мигрирует
схему и открывает слушатели, probe ждет читаемости базы с backoff и начинает
циклы. Контейнеры не выходят, поэтому restart count остается 0.

## HTTPS для quadlet/kube

`docker/nginx/` содержит параметризованный образ nginx, терминирующий TLS
перед обоими слушателями:

| Переменная | Compose | Podman-под (внутри `fumox.pod`) |
| --- | --- | --- |
| `FUMOX_UPSTREAM_PUBLIC` | `server:8080` | `127.0.0.1:8080` |
| `FUMOX_UPSTREAM_ADMIN` | `server:8081` | `127.0.0.1:8081` |
| `FUMOX_SERVER_NAME` | ваш домен | ваш домен |

Вариант выбирается при сборке:

```sh
# compose (вариант по умолчанию)
podman build -t localhost/fumox-nginx:local docker/nginx

# podman: nginx работает ВНУТРИ пода сервера, рядом с сервером
podman build --build-arg NGINX_FLAVOUR=podman \
  -t localhost/fumox-nginx:local docker/nginx
```

При `proxy_pass` через переменную nginx не держит пул keepalive-соединений к
upstream: каждый запрос открывает свежее TCP-соединение. Для периодических
обновлений подписок и админки это нормально; при росте нагрузки поднимите
`worker_connections` и следите за TIME_WAIT на стороне Fumox.

Чтобы запустить nginx внутри пода сервера (quadlet), под публикует TLS-порты:
добавьте в `fumox.pod` и перезагрузите:

```ini
PublishPort=80:80
PublishPort=443:443
```

```sh
systemctl --user daemon-reload
systemctl --user restart fumox-pod.service
```

Затем запустите фронт:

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

kube-вариант — та же идея в YAML: nginx становится третьим контейнером пода
`fumox` (делит его network namespace), порт публикует под:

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

(volume `certs` — это `hostPath` на каталог с `fullchain.pem` и
`privkey.pem`.)

Какие host names принимает фронт, решает сам Fumox через
`[server].allowed_hosts`; nginx нормализует `Host`, так что подделанный
заголовок не попадет в ссылки. Фронт пишет `X-Forwarded-*`, поэтому укажите,
какому семейству верить и какие адреса могут его писать:

```toml
[server]
trust_proxy_ips   = ["172.20.0.0/16"]   # подсеть фронта
trust_proxy_header = "xff"              # семейство, которое пишет nginx
allowed_hosts     = ["fumox.example.com"]

[admin]
trust_proxy_ips   = ["172.20.0.0/16"]
trust_proxy_header = "xff"
allowed_hosts     = ["fumox.example.com"]
```

Каноническое имя должно быть в обоих списках; `trust_proxy_ips` без
`trust_proxy_header` отмечается в журнале запуска.

## Отличия от docker compose

- `FUMOX_MEOW__API_ADDR: meow:9090` → `127.0.0.1:9090`: в поде общий network
  namespace, DNS-имен сервисов нет. 9090 наружу не публикуется, как и в compose.
- В compose два network-а (`default` + `meow`); в pod-раскладке ту же
  изоляцию дает разделение на поды.
- Образы тянутся из GHCR или собираются вручную (`podman build`); compose
  умеет и то и другое (`up -d` тянет, `up --build` собирает).
- Именованные volume-ы podman (`fumox-data`, `fumox-geo`, `fumox-meow`) — не
  те же хранилища, что у Docker. Перенос БД из compose:

  ```sh
  docker volume ls | grep fumox          # имя вида <проект>_fumox-data
  podman volume mount fumox-data         # путь в выводе
  cp "$(docker volume inspect <имя> --format '{{ .Mountpoint }}')/fumox.db" \
     "$(podman volume mount fumox-data)/"
  podman volume unmount fumox-data
  ```

  (Docker volume mountpoint может требовать root; на macOS/OrbStack данные
  лежат в VM Docker.)
- `restart: unless-stopped` → `Restart=always` с `RestartSec=5` в `[Service]`
  (`on-failure` оставил бы чисто завершившийся юнит остановленным, в отличие
  от compose).
- Секрет `FUMOX_ADMIN__TOKEN` хранится в `~/.config/fumox/fumox-admin.env`
  (вариант A) или в `podman secret` (вариант B), а не в `.env`.

## Обновление версии

**Сначала сделайте резервную копию БД.** Сервер мигрирует схему при старте;
неудачная миграция оставляет наполовину примененную схему. Скопируйте
`fumox.db` (и соседей `-wal` / `-shm`) из тома перед рестартом, например через
`podman volume mount fumox-data` и `cp`.

С образами из GHCR (способ 1 из «Подготовки»):

```sh
podman pull ghcr.io/viktor45/fumox:latest
podman tag ghcr.io/viktor45/fumox:latest localhost/fumox:local
systemctl --user restart fumox-pod.service        # вариант B: fumox.service
systemctl --user restart fumox-worker-pod.service  # вариант B: тот же юнит
```

Если юниты ссылаются прямо на GHCR-образ (без перетегирования), достаточно
pull и рестарта:

```sh
podman pull ghcr.io/viktor45/fumox:0.2.0
systemctl --user restart fumox-pod.service
```

С локально собранными:

```sh
git pull
podman build -t localhost/fumox:local .
systemctl --user restart fumox-pod.service        # вариант B: fumox.service
systemctl --user restart fumox-worker-pod.service  # вариант B: тот же юнит
```

(Обертку `fumox-meow` обновляют так же, когда нужен более свежий релиз
meow-rs.)

## Rootful (системный podman)

Те же файлы кладутся в `/etc/containers/systemd/`; `%h` тогда разворачивается
в `/root` (поправьте `EnvironmentFile=` и пути volume на системные), в
`[Install]` замените `default.target` на `multi-user.target`, управление:
`systemctl daemon-reload && systemctl start fumox-pod` (без `--user`).
