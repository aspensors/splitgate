# SplitGate — руководство (Этап 1 MVP)

Лёгкий кроссплатформенный шлюз на **Go** (`CGO_ENABLED=0`, один бинарник) для раздельной маршрутизации (`direct` / `upstream` / `block`) и точного учёта квоты трафика по доменам и дням.

## Установка из релиза и проверка

Скачайте бинарник для вашей платформы (`windows-amd64`, `linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`) и `checksums.txt` из [GitHub Releases](https://github.com/aspensors/splitgate/releases):

```bash
# Проверка контрольной суммы SHA-256
sha256sum -c checksums.txt --ignore-missing

# Проверка GitHub build provenance аттестации
gh attestation verify splitgate-linux-amd64 -R aspensors/splitgate
```

На Windows (PowerShell):

```powershell
Get-FileHash .\splitgate-windows-amd64.exe -Algorithm SHA256
gh attestation verify .\splitgate-windows-amd64.exe -R aspensors/splitgate
```

## Быстрый старт

```bash
go build ./cmd/splitgate

# Создаёт config.json и rules.txt в пользовательской папке настроек (права 0700/0600)
./splitgate init

# Проверка, куда пойдёт домен или IP
./splitgate check example.com

# Запуск локального SOCKS5 (127.0.0.1:1080) и HTTP (127.0.0.1:8080) прокси
./splitgate run

# Статистика за сегодня и расчётный период + топ-15 доменов
./splitgate status --top 15
```

## Как работают правила (`rules.txt`)

Приоритет проверки: `SSRF-guard -> block -> direct -> upstream -> rules.default_action`.

```text
# Точное совпадение домена
direct example.org

# Суффикс (совпадает и сам домен example.net, и все поддомены)
upstream *.example.net

# Подсеть CIDR или одиночный IP
block 198.51.100.0/24
```

Файл `rules.txt` перечитывается автоматически при изменении; если при правке допущена синтаксическая ошибка, в работе остаётся предыдущая валидная версия.

## Безопасность и приватность

- По умолчанию прокси слушает только `127.0.0.1`. Для не-loopback адреса требуется одновременно `listen.allow_non_loopback: true` и логин/пароль (`listen.auth`).
- Пароли рекомендуется передавать через переменные окружения (`password_env`), чтобы не хранить их в `config.json`. На Windows для секретов следует использовать именно `password_env` (DPAPI не включён в Этапе 1; проверки прав `0600`/`0700` применяются только на non-Windows системах).
- **SSRF-guard** по умолчанию запрещает проксирование на loopback, RFC 1918, CGNAT, link-local/metadata (`169.254.169.254`), multicast, reserved и zoned IPv6. Проверка всех IP после DNS-резолвинга (защита от DNS rebinding) выполняется **только на `direct`**; для `upstream`-маршрутов локально проверяется сам `host`/IP-литерал, а разрешение DNS происходит на стороне upstream-прокси.
- Для полного отключения сохранения доменов включите `privacy.aggregate_only: true`. Старые записи удаляются автоматически через `privacy.retention_days`.

- **Userspace WireGuard inbound & outbound (Этапы 2A/2B; inbound выключен по умолчанию: `wg.enabled: false`)**:
  - Работает целиком в userspace (`CGO_ENABLED=0`, `wireguard-go` + `gvisor/netstack`) без `wg-quick`, `shell`, правки маршрутов ОС или `nftables`.
  - Встроенный DNS (`10.66.0.1:53`) блокирует `block`/SSRF-домены ответом `NXDOMAIN` (с учётом в `blocked`), ограничивает число одновременных forward-запросов (`64`, при переполнении возвращает `SERVFAIL`), пересылает разрешённые запросы на `wg.upstream_dns` и заполняет ограниченный LRU TTL-кэш с изоляцией по `peerIP`.
  - На TCP/443 пассивный read-only SNI peek (без TLS MITM и буфера >16 KiB) выполняется даже при попадании в DNS-кэш: валидный не-ECH SNI приоритетнее кэша; при ECH (`0xFE0D`), не-TLS или отсутствии SNI используется fallback `DNSCache -> dstIP` (или `"unknown"`). CIDR-правила всегда проверяются по `dstIP` для TCP и UDP.
  - Управление устройствами: `splitgate peer add <name> --endpoint host:port [--dns 10.66.0.1] [--qr] [--out file.conf]`, `splitgate peer list`, `splitgate peer revoke <name>`. Приватный ключ клиента выдаётся **один раз** при создании и **не хранится** в `peers.json`. Парсер `.conf` проверяет лимит `64 KiB`, ровно по одной секции `[Interface]` и `[Peer]`, запрещает дубликаты и любые скриптовые/неизвестные ключи (`PostUp`, `PreDown`, `SaveConfig`).
  - `upstream.type: "wireguard"` использует `upstream.wg_config_file` и передаёт через туннель и TCP, и UDP/QUIC (с проверкой целевого `dstIP` через SSRF-guard). Если в `.conf` не указан `DNS =`, `DialResolved` передаёт `dstIP` напрямую вместо удалённого DNS-резолвинга. Для `socks5`/`http`/`none` upstream UDP закрывается (fail-closed, без утечки в `direct`).
- **Loopback Web UI и диагностика (Этап 3; Web UI выключен по умолчанию: `webui.enabled: false`)**:
  - Слушает строго loopback (`127.0.0.1` / `::1` / `localhost`, по умолчанию `127.0.0.1:0`), статика встроена через `//go:embed` (чистый HTML/CSS/vanilla JS без CDN, фреймворков, `innerHTML`, `eval` и inline-скриптов/стилей).
  - При каждом запуске генерируется 32-байтный CSPRNG-токен (`/?token=...` -> мгновенный `303`-редирект с установкой `HttpOnly; SameSite=Strict` cookie и очисткой URL), проверяются `Host` (защита от DNS rebinding), `Origin`/`Sec-Fetch-Site` (CSRF), строгий CSP и `Cache-Control: no-store` на `/api/*`.
  - Доступны: карточка месячной квоты, суточный SVG-барчарт + таблица, топ доменов с быстрым переводом в `direct`/`upstream`/`block`, управление устройствами (одноразовая модалка с PNG QR и скачиванием `.conf`, отзыв пиров).
  - `splitgate doctor [--config PATH] [--json]` проверяет `config.json`/права/`password_env`, `rules.txt`, доступность портов, SQLite WAL, upstream (TCP/WG `.conf`/отсутствие `DNS =`/DDNS), входящий WireGuard (UDP bind, предупреждение про NAT/CGNAT, probe `upstream_dns`). Код выхода `0` для OK/WARN, `1` для FAIL.

## systemd и rootless Docker

- **systemd (системный юнит):** [packaging/systemd/splitgate.service](../packaging/systemd/splitgate.service) — непривилегированный пользователь `splitgate`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/splitgate`, пустой `CapabilityBoundingSet=` (используйте порты `>= 1024`). Изменяемые файлы (`storage.db_path`, `rules.file`, `wg.peers_file`, `wg.server_private_key_file`) удобно держать в `/var/lib/splitgate/`, чтобы `/etc/splitgate` оставался read-only.
- **systemd (user-юнит):** [packaging/systemd/splitgate-user.service](../packaging/systemd/splitgate-user.service) — использует `%h/.config/splitgate/config.json`.
- **Docker / rootless Docker:** сборка через [Dockerfile](../Dockerfile) (`golang:1.27.5-alpine` → `alpine:3.22`, non-root `USER splitgate`) и пример [packaging/docker-compose.example.yml](../packaging/docker-compose.example.yml) (`read_only: true`, `no-new-privileges:true`, `cap_drop: ["ALL"]`, `tmpfs /tmp`).

## Совместимость со сторонними клиентами

- **Клиенты с локальным SOCKS5/HTTP-прокси** (например Happ, INCY, Cloudflare WARP в режиме Proxy `127.0.0.1:40000`) подключаются через `upstream.type: "socks5"` или `"http"` — поддерживается TCP; UDP/QUIC с WireGuard-пиров остаётся fail-closed.
- **Стандартный WireGuard `.conf`** подключается через `upstream.type: "wireguard"` (TCP + UDP/QUIC); строгий парсер отклоняет нестандартные поля (`Reserved`, расширения AmneziaWG, `PostUp`/`PreDown`/`SaveConfig`).
- **Пакетные перехватчики уровня ядра** (`nfqueue` / `WinDivert`) не интегрируются, так как у них нет прокси-порта и они противоречат модели single-binary без root, драйверов и правки фаервола.

*Примечание:* опциональное поле `wg.peers_file` (по умолчанию `"peers.json"`, разрешается относительно каталога `config.json`) позволяет вынести `peers.json` в отдельный записываемый каталог (например `/var/lib/splitgate/peers.json`) при read-only `/etc/splitgate`.

## Ограничения и топологии

- Схемы развёртывания (один ПК, дом с белым IP/IPv6, дом за CGNAT) разобраны в [TOPOLOGIES_RU.md](TOPOLOGIES_RU.md) (EN: [TOPOLOGIES.md](TOPOLOGIES.md)).
- **ECH (`0xFE0D`)**: внешнее cover-имя намеренно игнорируется; используется fallback `DNSCache -> dstIP` (или `"unknown"`).
- **Raw QUIC/UDP без попадания в DNS-кэш**: имя домена пассивно не определяется, трафик честно маркируется IP (или `"unknown"`).
- **IPv4-only WireGuard-туннель**: выдаются только IPv4-адреса (`10.66.0.0/24`), IPv6-туннель не реализован.
- **Windows-секреты**: используйте `password_env` (DPAPI не включён; предупреждения про права `0600`/`0700` применяются только на non-Windows системах).
- **DDNS endpoint**: hostname в `Endpoint` upstream WireGuard `.conf` разрешается один раз при старте.
- **Ключ сервера до включения WG**: `POST /api/peers` (Web UI) и `splitgate peer add` создают `wg_server.key` (`0600`), если его ещё нет, даже при `wg.enabled: false`.
- **SSRF-проверка после DNS**: выполняется только на `direct` (и при hostname-резолве через `wireguard` upstream); для `socks5`/`http` DNS разрешается на upstream-прокси.
- Свой VPN-протокол, TLS MITM, обход DPI/биллинга и зашитые списки стран не планируются.
