# Fumox

*English version: [README.md](./README.md)*

Fumox забирает списки прокси из многих источников, фильтрует и очищает их на лету и отдаёт клиентам чистые, структурированные подписки.

## Быстрый старт

**Самый быстрый старт: готовые образы из GHCR** (мультиарх `linux/amd64` + `linux/arm64`, с аттестацией происхождения сборки):

```bash
cp .env.example .env   # задайте настоящий FUMOX_ADMIN__TOKEN
docker compose up -d   # тянет образы и поднимает весь стек
```

Подписки: `http://<host>:8080/sub/{id}` · админ-панель: <http://127.0.0.1:8081/admin> (вход по токену).

**Предпочитаете сборку из исходников?** Добавьте `--build`, чтобы собрать образы локально, или запустите бинарники без контейнеров:

```bash
docker compose up -d --build

cargo build                 # тесты: cargo test
cargo run -p fumox-server   # сервер подписок + админка (http://127.0.0.1:8081/admin)
cargo run -p fumox-probe    # демон проверки живучести прокси
```

На Podman используйте `podman-compose up -d` с теми же Compose-файлами или разверните стек как podman-под под управлением systemd (quadlet-юниты либо kube-play манифест) — см. [`docker/README.ru.md`](./docker/README.ru.md).
Конфигурация: [`config/app.toml`](./config/app.toml); все ключи имеют дефолты и переопределяются через окружение: `FUMOX_SECTION__KEY` (например, `FUMOX_ADMIN__TOKEN=secret`).

## Гео-обогащение

Гео-обогащение использует базы MaxMind GeoLite2 (`.mmdb`, в репозиторий не входят), и **сервер скачивает их сам**: при старте он проверяет `[geo].db_dir` (по умолчанию `config/`) и подтягивает отсутствующую, битую или старше месяца базу, ожидая не дольше `[geo].startup_download_budget_secs` (60 с); более медленная загрузка продолжается в фоне и вступает в силу со следующего старта.

Чтобы положить свои файлы (например, со своей лицензией MaxMind — регистрация на <https://www.maxmind.com/en/geolite2/signup>), положите `GeoLite2-City.mmdb` (факты о стране/городе) и `GeoLite2-ASN.mmdb` (номера/организации автономных систем) в `[geo].db_dir`; `GeoLite2-Country.mmdb` не читается. **Поставляемый Compose-стек переопределяет каталог на `/shared/geo`** (`FUMOX_GEO__DB_DIR`), поэтому копируйте файлы в volume `fumox-geo` (`docker compose cp GeoLite2-City.mmdb server:/shared/geo/`) либо уберите override и задайте `[geo].db_dir`.

Без файла гео-обогащение автоматически отключается (предупреждение в логе), сервер продолжает работать. Подробности — [раздел 11 руководства пользователя](./USERGUIDE.ru.md#11-гео-обогащение).

## Безопасность

- `[admin].token` — единственный критичный секрет «из коробки»: поменяйте его, прежде чем открывать админку наружу с loopback.
- **За reverse-proxy** задайте `[server].trust_proxy_ips` / `[admin].trust_proxy_ips` равными CIDR прокси и `[server].allowed_hosts` / `[admin].allowed_hosts` — вашему публичному домену. Без них per-IP rate limit схлопывается в один бюджет на IP прокси, а подделанный `Host` может подставить чужие URL в админку и ссылки экспорта. Оба списка по умолчанию `[]` — для прямого подключения.
- `[admin].secure_cookies` (или `FUMOX_ADMIN__SECURE_COOKIES`): оставляйте `false` для plain HTTP (`http://127.0.0.1:8081`), потому что браузеры отбрасывают `Secure`-cookie на `http://`. Ставьте `true`, только если TLS терминируется на прокси. В файле дефолт `false`, но `docker-compose.yml` ставит ENV-переменной `true`, поэтому для plain-HTTP установки Compose задайте `FUMOX_ADMIN__SECURE_COOKIES=false` в `.env`.

Полный список — в [контрольном списке продакшена](./USERGUIDE.ru.md#13-продакшен--контрольный-список).

## Документация

Начните с **[руководства пользователя](./USERGUIDE.ru.md)**: развертывание (Docker Compose, контейнерный образ, сборка из исходников), справочник конфигурации, подписки, админ-панель и решение проблем. Английская версия: [USERGUIDE.md](./USERGUIDE.md).

## License

This project is licensed under the MIT License — see the LICENSE file for details.

All trademarks are the property of their respective owners.

- [meow-rs](https://github.com/meow-rs/meow-rs) — a high-performance Rust implementation of the mihomo (Clash Meta) proxy kernel.

Database Copyright (c) [MaxMind](https://www.maxmind.com/), Inc.
- [GeoLite2 End User License Agreement](https://www.maxmind.com/en/geolite2/eula)
- [GeoIP2 End User License Agreement](https://www.maxmind.com/en/end-user-license-agreement)
- [Creative Commons Corporation Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/)
